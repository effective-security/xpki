package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"io"
	"math/big"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"
)

// rsaPublicExponent is the exponent of the RSA keys Go generates.
const rsaPublicExponent = 65537

// errNotSigned is the error of a tbsRecorder: the signature is not made.
var errNotSigned = errors.New("a preview is not signed")

// Preview returns the certificate that Sign would issue for raReq, or the
// error of the rule that refuses it, without a signature: the key of the CA
// is not used, only its public key.
//
// The certificate has what Sign gives it, every extension in its order
// included, but two things that Sign makes anew: the serial number, and the
// validity, which depends on the time of the call. Its Signature is empty,
// and so is the one in Raw: it shows what would be signed and is valid
// nowhere. To sign the certificate that was checked, use Prepare. An error the
// request causes is csr.ErrInvalidRequest for errors.Is, as with Sign.
func (ca *Issuer) Preview(raReq csr.SignRequest) (*x509.Certificate, error) {
	prepared, err := ca.Prepare(raReq)
	if err != nil {
		return nil, err
	}
	return prepared.Certificate(), nil
}

// PreviewRoot returns the certificate that NewRoot would create for req, or
// the error that refuses it, without a signature and without the key of the
// root: no provider is needed.
//
// It is as Issuer.Preview says, and as the key is not made yet, these are
// not the ones of the root either: PublicKey, which is a key of the algorithm
// and the size of req nobody has the private key of, the key identifiers,
// and the signature algorithm for a key of a provider that has one of its
// own (csr.SignatureAlgorithmer).
//
// An error that profile or req causes is csr.ErrInvalidRequest for errors.Is,
// one of cfg is not.
func PreviewRoot(profile string, cfg *Config, req *csr.CertificateRequest) (*x509.Certificate, error) {
	if err := validateRoot(cfg, req); err != nil {
		return nil, err
	}
	if req.KeyRequest == nil {
		return nil, refused(errors.New("invalid key request"))
	}
	pub, err := placeholderKey(req.KeyRequest)
	if err != nil {
		return nil, errors.WithMessage(err, "invalid key request")
	}

	// The CSR is the one of NewRoot but for its key: an ephemeral one signs
	// it, and the key of the root takes its place in the template.
	ephemeral, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	csrPEM, err := csr.NewProvider(nil).SignRequest(context.Background(), ephemeral, req)
	if err != nil {
		return nil, errors.WithMessage(err, "process request")
	}
	creq, err := csr.ParsePEM(csrPEM)
	if err != nil {
		return nil, errors.WithMessage(err, "process request")
	}
	creq.PublicKey = pub
	creq.PublicKeyAlgorithm = publicKeyAlgorithm(pub)

	issuer := rootIssuer(cfg,
		&tbsRecorder{
			pub: pub,
		},
		csr.SigAlgo(req.KeyRequest.Algo(), req.KeyRequest.Size()),
	)
	sreq := rootRequest(profile, req)
	name, certProfile, err := issuer.requestProfile(sreq)
	if err != nil {
		return nil, errors.WithMessage(err, "sign request")
	}
	template, err := issuer.certTemplate(creq, sreq, name, certProfile)
	if err != nil {
		return nil, errors.WithMessage(err, "sign request")
	}
	crt, err := issuer.preview(template, certProfile, asksValidity(sreq))
	if err != nil {
		return nil, errors.WithMessage(err, "sign request")
	}
	return crt, nil
}

// preview returns the certificate that sign would sign for template, made
// with profile. requested is the one of parentOf.
func (ca *Issuer) preview(template *x509.Certificate, profile *CertProfile, requested bool) (*x509.Certificate, error) {
	parent, err := ca.parentOf(template, profile, time.Now(), requested)
	if err != nil {
		return nil, err
	}
	crt, err := ca.unsigned(template, parent)
	if err != nil {
		return nil, ca.createError(err, template, parent, profile)
	}
	return crt, nil
}

// unsigned returns the certificate of template issued by parent, without a
// signature and without the CA key.
func (ca *Issuer) unsigned(template, parent *x509.Certificate) (*x509.Certificate, error) {
	recorder := &tbsRecorder{
		pub: ca.signer.Public(),
	}
	_, err := x509.CreateCertificate(rand.Reader, template, parent, template.PublicKey, recorder)
	if !errors.Is(err, errNotSigned) {
		return nil, errors.Wrap(err, "create certificate")
	}
	return unsignedCertificate(recorder.tbs)
}

// x509.CreateCertificate signs with crypto.SignMessage, which hands the whole
// message to a MessageSigner whatever the algorithm of the key.
var _ crypto.MessageSigner = (*tbsRecorder)(nil)

// tbsRecorder is a crypto.Signer that keeps the message it is asked to sign
// and does not sign it.
type tbsRecorder struct {
	pub crypto.PublicKey
	tbs []byte
}

// Public returns the key that would sign.
func (r *tbsRecorder) Public() crypto.PublicKey {
	return r.pub
}

// Sign refuses to sign.
func (r *tbsRecorder) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errNotSigned
}

// SignMessage keeps the message, which crypto/x509 gives to a
// crypto.MessageSigner in the place of its digest.
func (r *tbsRecorder) SignMessage(_ io.Reader, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
	r.tbs = bytes.Clone(msg)
	return nil, errNotSigned
}

// unsignedCertificate returns the certificate of a TBSCertificate, with an
// empty signature.
func unsignedCertificate(tbs []byte) (*x509.Certificate, error) {
	// the fields up to the signature algorithm, which is repeated outside
	var head struct {
		Version            int `asn1:"optional,explicit,default:0,tag:0"`
		SerialNumber       *big.Int
		SignatureAlgorithm asn1.RawValue
	}
	if _, err := asn1.Unmarshal(tbs, &head); err != nil {
		return nil, errors.Wrap(err, "failed to decode TBSCertificate")
	}
	der, err := asn1.Marshal(struct {
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm asn1.RawValue
		SignatureValue     asn1.BitString
	}{
		TBSCertificate:     asn1.RawValue{FullBytes: tbs},
		SignatureAlgorithm: head.SignatureAlgorithm,
	})
	if err != nil {
		return nil, errors.Wrap(err, "failed to encode certificate")
	}
	crt, err := x509.ParseCertificate(der)
	return crt, errors.WithStack(err)
}

// placeholderKey returns a public key of the algorithm and the size of the
// request.
func placeholderKey(req *csr.KeyRequest) (crypto.PublicKey, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	size := req.Size()
	switch {
	case strings.EqualFold(strings.TrimSpace(req.Algo()), csr.AlgoRSA):
		// not a product of two primes: to make those takes seconds
		modulus, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), uint(size)))
		if err != nil {
			return nil, errors.WithStack(err)
		}
		modulus.SetBit(modulus, size-1, 1)
		modulus.SetBit(modulus, 0, 1)
		return &rsa.PublicKey{
			N: modulus,
			E: rsaPublicExponent,
		}, nil
	case csr.IsPostQuantumAlgo(req.Algo()):
		params, err := cryptoprov.MLDSAParameters(size)
		if err != nil {
			return nil, err
		}
		key, err := mldsa.GenerateKey(params)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		return key.PublicKey(), nil
	default:
		curve, err := cryptoprov.ECDSACurve(size)
		if err != nil {
			return nil, err
		}
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		return &key.PublicKey, nil
	}
}

// publicKeyAlgorithm returns the X.509 algorithm of a placeholderKey.
func publicKeyAlgorithm(pub crypto.PublicKey) x509.PublicKeyAlgorithm {
	switch pub.(type) {
	case *rsa.PublicKey:
		return x509.RSA
	case *mldsa.PublicKey:
		return x509.MLDSA
	default:
		return x509.ECDSA
	}
}
