//go:build cgo && !xpki_without_pkcs11

package crypto11

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"io"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	pkcs11 "github.com/miekg/pkcs11"
)

// PKCS11PrivateKeyECDSA contains a reference to a loaded PKCS#11 ECDSA private key object.
type PKCS11PrivateKeyECDSA struct {
	key *PKCS11PrivateKey
	lib *PKCS11Lib
	// ref is the identity used to refresh the handle after a logout; nil
	// for a key without CKA_ID (XPKI-110)
	ref *objectRef
}

// Information about an Elliptic Curve
type curveInfo struct {
	// ASN.1 marshaled OID
	oid []byte

	// Curve definition in Go form
	curve elliptic.Curve
}

// ASN.1 marshal some value and panic on error
func mustMarshal(val any) []byte {
	if b, err := asn1.Marshal(val); err != nil {
		panic(err)
	} else {
		return b
	}
}

// Note: some of these are outside what crypto/elliptic currently
// knows about. So I'm making a (reasonable) assumption about what
// they will be called if they are either added or if someone
// specifies them explicitly.
//
// For public key export, the curve has to be a known one, otherwise
// you're stuffed. This is probably better fixed by adding well-known
// curves to crypto/elliptic rather than having a private copy here.
var wellKnownCurves = map[string]curveInfo{
	"P-192": {
		mustMarshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 1}),
		nil,
	},
	"P-224": {
		mustMarshal(asn1.ObjectIdentifier{1, 3, 132, 0, 33}),
		elliptic.P224(),
	},
	"P-256": {
		mustMarshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}),
		elliptic.P256(),
	},
	"P-384": {
		mustMarshal(asn1.ObjectIdentifier{1, 3, 132, 0, 34}),
		elliptic.P384(),
	},
	"P-521": {
		mustMarshal(asn1.ObjectIdentifier{1, 3, 132, 0, 35}),
		elliptic.P521(),
	},

	"K-163": {
		mustMarshal(asn1.ObjectIdentifier{1, 3, 132, 0, 1}),
		nil,
	},
	"K-233": {
		mustMarshal(asn1.ObjectIdentifier{1, 3, 132, 0, 26}),
		nil,
	},
	"K-283": {
		mustMarshal(asn1.ObjectIdentifier{1, 3, 132, 0, 16}),
		nil,
	},
	"K-409": {
		mustMarshal(asn1.ObjectIdentifier{1, 3, 132, 0, 36}),
		nil,
	},
	"K-571": {
		mustMarshal(asn1.ObjectIdentifier{1, 3, 132, 0, 38}),
		nil,
	},

	"B-163": {
		mustMarshal(asn1.ObjectIdentifier{1, 3, 132, 0, 15}),
		nil,
	},
	"B-233": {
		mustMarshal(asn1.ObjectIdentifier{1, 3, 132, 0, 27}),
		nil,
	},
	"B-283": {
		mustMarshal(asn1.ObjectIdentifier{1, 3, 132, 0, 17}),
		nil,
	},
	"B-409": {
		mustMarshal(asn1.ObjectIdentifier{1, 3, 132, 0, 37}),
		nil,
	},
	"B-571": {
		mustMarshal(asn1.ObjectIdentifier{1, 3, 132, 0, 39}),
		nil,
	},
}

func marshalEcParams(c elliptic.Curve) ([]byte, error) {
	if ci, ok := wellKnownCurves[c.Params().Name]; ok {
		return ci.oid, nil
	}
	// TODO use ANSI X9.62 ECParameters representation instead
	return nil, errors.WithStack(errUnsupportedEllipticCurve)
}

func unmarshalEcParams(b []byte) (elliptic.Curve, error) {
	// See if it's a well-known curve
	for _, ci := range wellKnownCurves {
		if bytes.Equal(b, ci.oid) {
			if ci.curve != nil {
				return ci.curve, nil
			}
			return nil, errors.WithStack(errUnsupportedEllipticCurve)
		}
	}
	// TODO try ANSI X9.62 ECParameters representation
	return nil, errors.WithStack(errUnsupportedEllipticCurve)
}

// parseUncompressedECPublicKeyFromDER parses a PKCS#11 CKA_EC_POINT value,
// which is a DER OCTET STRING wrapping an uncompressed SEC1 public key,
// and returns the parsed ECDSA public key.
func parseUncompressedECPublicKeyFromDER(b []byte, c elliptic.Curve) (*ecdsa.PublicKey, error) {
	size := len(b)
	if size < 2 {
		return nil, errors.WithStack(errMalformedDER)
	}
	// Decoding an octet string in isolation seems to be too hard
	// with encoding.asn1, so we do it manually. Look away now.
	if b[0] != 4 {
		return nil, errors.WithStack(errMalformedDER)
	}
	var l, r int
	if b[1] < 128 {
		l = int(b[1])
		r = 2
	} else {
		ll := int(b[1] & 127)
		// require at least one length byte and at most two (PKCS#11 points are small)
		if ll == 0 || ll > 2 {
			return nil, errors.WithStack(errMalformedDER)
		}
		// ensure there are enough bytes for the length itself
		if size < 2+ll {
			return nil, errors.WithStack(errMalformedDER)
		}
		l = 0
		for i := 0; i < ll; i++ {
			l = 256*l + int(b[2+i])
		}
		r = ll + 2
	}
	// ensure total length fits in the buffer
	if r < 0 || l < 0 || r > size || r+l > size {
		return nil, errors.WithStack(errMalformedDER)
	}
	pointBytes := b[r:]
	pub, err := ecdsa.ParseUncompressedPublicKey(c, pointBytes)
	if err != nil {
		return nil, errors.WithStack(errMalformedPoint)
	}
	return pub, nil
}

// Export the public key corresponding to a private ECDSA key.
func (lib *PKCS11Lib) exportECDSAPublicKey(session pkcs11.SessionHandle, pubHandle pkcs11.ObjectHandle) (crypto.PublicKey, error) {
	var err error
	var attributes []*pkcs11.Attribute
	var curve elliptic.Curve
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, nil),
		pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil),
	}
	if attributes, err = lib.Ctx.GetAttributeValue(session, pubHandle, template); err != nil {
		return nil, errors.WithStack(err)
	}
	if curve, err = unmarshalEcParams(attributes[0].Value); err != nil {
		return nil, errors.WithStack(err)
	}
	parsedPub, err := parseUncompressedECPublicKeyFromDER(attributes[1].Value, curve)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return parsedPub, nil
}

// GenerateECDSAKeyPair creates an ECDSA private key using curve c.
//
// The key will have a random label and ID.
//
// Only a limited set of named elliptic curves are supported.
// The underlying PKCS#11 implementation may impose further restrictions.
func (lib *PKCS11Lib) GenerateECDSAKeyPair(ctx context.Context, c elliptic.Curve) (*PKCS11PrivateKeyECDSA, error) {
	return lib.GenerateECDSAKeyPairOnSlot(ctx, lib.Slot.id, nil, nil, c)
}

// GenerateECDSAKeyPairWithLabel creates an ECDSA private key using curve c.
//
// The key will have a random  ID.
//
// Only a limited set of named elliptic curves are supported.
// The underlying PKCS#11 implementation may impose further restrictions.
func (lib *PKCS11Lib) GenerateECDSAKeyPairWithLabel(ctx context.Context, label string, c elliptic.Curve) (*PKCS11PrivateKeyECDSA, error) {
	return lib.GenerateECDSAKeyPairOnSlot(ctx, lib.Slot.id, nil, []byte(label), c)
}

// GenerateECDSAKeyPairOnSlot creates an ECDSA private key using curve c, on a specified slot.
//
// label and/or id can be nil, in which case a random values will be generated.
//
// Only a limited set of named elliptic curves are supported.
// The underlying PKCS#11 implementation may impose further restrictions.
// ctx bounds the wait for a session.
func (lib *PKCS11Lib) GenerateECDSAKeyPairOnSlot(ctx context.Context, slot uint, id []byte, label []byte, c elliptic.Curve) (*PKCS11PrivateKeyECDSA, error) {
	var k *PKCS11PrivateKeyECDSA
	var err error
	err = lib.withSessionCtx(ctx, slot, func(session pkcs11.SessionHandle) error {
		k, err = lib.generateECDSAKeyPairOnSession(session, slot, id, label, c)
		return err
	})
	return k, unwrapNoRetry(err)
}

// GenerateECDSAKeyPairOnSession creates an ECDSA private key using curve c, using a specified session.
//
// label and/or id can be nil, in which case a random values will be generated.
//
// Only a limited set of named elliptic curves are supported. The
// underlying PKCS#11 implementation may impose further restrictions.
// session is owned by the caller; after Close it returns errClosed.
func (lib *PKCS11Lib) GenerateECDSAKeyPairOnSession(session pkcs11.SessionHandle, slot uint, id []byte, label []byte, c elliptic.Curve) (*PKCS11PrivateKeyECDSA, error) {
	if err := lib.enter(); err != nil {
		return nil, err
	}
	defer lib.exit()
	k, err := lib.generateECDSAKeyPairOnSession(session, slot, id, label, c)
	return k, moduleAnswer(unwrapNoRetry(err))
}

func (lib *PKCS11Lib) generateECDSAKeyPairOnSession(session pkcs11.SessionHandle, slot uint, id []byte, label []byte, c elliptic.Curve) (*PKCS11PrivateKeyECDSA, error) {
	var err error
	var parameters []byte
	var pub crypto.PublicKey

	if len(label) == 0 {
		if label, err = lib.generateKeyLabel(session); err != nil {
			return nil, errors.WithStack(err)
		}
	}
	if len(id) == 0 {
		if id, err = lib.generateKeyID(session); err != nil {
			return nil, errors.WithStack(err)
		}
	}
	if parameters, err = marshalEcParams(c); err != nil {
		return nil, errors.WithStack(err)
	}

	publicKeyTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_EC),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, parameters),
	}
	privateKeyTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
		//pkcs11.NewAttribute(pkcs11.CKA_UNWRAP, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
	}
	mech := []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA_KEY_PAIR_GEN, nil)}
	pubHandle, privHandle, err := lib.Ctx.GenerateKeyPair(session,
		mech,
		publicKeyTemplate,
		privateKeyTemplate)
	if err != nil {
		logger.KV(xlog.ERROR, "reason", "GenerateKeyPair", "err", err)
		return nil, errors.WithStack(err)
	}
	// The pair now exists on the token: a failure from here on must not
	// make withSession run the generation again (noRetry), and the pair
	// is destroyed so the attempt leaves no orphan.
	if pub, err = lib.exportECDSAPublicKey(session, pubHandle); err != nil {
		logger.KV(xlog.ERROR, "reason", "exportECDSAPublicKey", "err", err)
		lib.discardGeneratedPair(session, pubHandle, privHandle)
		return nil, noRetry(errors.WithStack(err))
	}
	obj, ref, err := lib.newPrivateKeyObject(session, privHandle, slot, id)
	if err != nil {
		lib.discardGeneratedPair(session, pubHandle, privHandle)
		return nil, noRetry(err)
	}
	priv := PKCS11PrivateKeyECDSA{
		key: &PKCS11PrivateKey{obj, pub},
		lib: lib,
		ref: ref,
	}
	return &priv, nil
}

// Sign signs a message using an ECDSA key.
//
// This completes the implementation of crypto.Signer for PKCS11PrivateKeyECDSA.
//
// PKCS#11 expects to pick its own random data where necessary for signatures, so the rand argument is ignored.
//
// The return value is a DER-encoded byteblock. Sign is SignContext with
// context.Background().
func (priv *PKCS11PrivateKeyECDSA) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return priv.SignContext(context.Background(), rand, digest, opts)
}

// SignContext is Sign with ctx bounding the wait for a pooled session
// (cryptoprov.ContextSigner).
func (priv *PKCS11PrivateKeyECDSA) SignContext(ctx context.Context, _ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	return priv.lib.dsaGeneric(ctx, &priv.key.PKCS11Object, priv.ref, pkcs11.CKM_ECDSA, digest)
}

// Public returns the public half of a private key.
//
// This partially implements the go.crypto.Signer and go.crypto.Decrypter interfaces for
// PKCS11PrivateKey. (The remains of the implementation is in the
// key-specific types.)
func (priv *PKCS11PrivateKeyECDSA) Public() crypto.PublicKey {
	return priv.key.PubKey
}
