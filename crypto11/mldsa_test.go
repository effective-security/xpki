//go:build cgo && !xpki_without_pkcs11

package crypto11

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"os"
	"strings"
	"testing"
	"uuid"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// PKCS11V32ConfigEnv names the token config of another PKCS#11 v3.2 module
// with ML-DSA (for example Kryoptic). TestMLDSAOnPKCS11v32Token runs only when
// it is set: CI provisions SoftHSM alone, where TestMLDSAOnSoftHSM runs the
// same flow, so this test is opt-in and does not follow XPKI_INTEGRATION.
const PKCS11V32ConfigEnv = "XPKI_PKCS11_V32_CONFIG"

// TestMLDSAParameterSets round-trips the CKA_PARAMETER_SET values and
// rejects unknown and malformed ones.
func TestMLDSAParameterSets(t *testing.T) {
	t.Parallel()
	for set, params := range map[uint]mldsa.Parameters{
		ckpMLDSA44: mldsa.MLDSA44(),
		ckpMLDSA65: mldsa.MLDSA65(),
		ckpMLDSA87: mldsa.MLDSA87(),
	} {
		got, err := mldsaParameterSet(params)
		require.NoError(t, err)
		assert.Equal(t, set, got)
		back, err := mldsaParameters(UlongToBytes(set))
		require.NoError(t, err)
		assert.Equal(t, params, back)
	}

	_, err := mldsaParameters(UlongToBytes(4))
	require.ErrorIs(t, err, errUnsupportedMLDSAParameterSet)
	assert.EqualError(t, err, "CKA_PARAMETER_SET 4: crypto11/mldsa: unsupported ML-DSA parameter set")
	_, err = mldsaParameters([]byte{1, 2})
	require.ErrorIs(t, err, errMalformedUlong)
	_, err = mldsaParameterSet(mldsa.Parameters{})
	require.ErrorIs(t, err, errUnsupportedMLDSAParameterSet)

	assert.Equal(t, certutil.KeyTypeMLDSA, KeyTypeNames[ckkMLDSA])
}

// TestMLDSAPublicKeyDecode decodes a public key from the attribute values a
// token returns.
func TestMLDSAPublicKeyDecode(t *testing.T) {
	t.Parallel()
	for set, params := range map[uint]mldsa.Parameters{
		ckpMLDSA44: mldsa.MLDSA44(),
		ckpMLDSA65: mldsa.MLDSA65(),
		ckpMLDSA87: mldsa.MLDSA87(),
	} {
		key, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		pub, err := mldsaPublicKey(UlongToBytes(set), key.PublicKey().Bytes())
		require.NoError(t, err)
		assert.True(t, key.PublicKey().Equal(pub))

		_, err = mldsaPublicKey(UlongToBytes(set), key.PublicKey().Bytes()[1:])
		require.ErrorContains(t, err, "CKA_VALUE: ")
		_, err = mldsaPublicKey(UlongToBytes(7), key.PublicKey().Bytes())
		require.ErrorIs(t, err, errUnsupportedMLDSAParameterSet)
	}
}

// TestMLDSASignOptionsWithoutToken checks the option validation of
// PKCS11PrivateKeyMLDSA.Sign, which happens before any token call, and the
// key type plumbing (Public, ConvertToPublic).
func TestMLDSASignOptionsWithoutToken(t *testing.T) {
	t.Parallel()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	priv := &PKCS11PrivateKeyMLDSA{key: &PKCS11PrivateKey{PubKey: key.PublicKey()}}

	assert.Equal(t, key.PublicKey(), priv.Public())
	pub, err := ConvertToPublic(priv)
	require.NoError(t, err)
	assert.Equal(t, key.PublicKey(), pub)
	pub, err = ConvertToPublic(key)
	require.NoError(t, err)
	assert.Equal(t, key.Public(), pub)
	gen := &privateKeyGen{id: "id", label: "label", PKCS11PrivateKey: priv.key, PrivateKey: priv}
	pub, err = ConvertToPublic(gen)
	require.NoError(t, err)
	assert.Equal(t, key.PublicKey(), pub)

	for _, tc := range []struct {
		name string
		opts crypto.SignerOpts
		err  error
		text string
	}{
		{name: "digest", opts: crypto.SHA256, text: "ML-DSA signs a message, not a digest: unsupported signer options SHA-256"},
		{name: "mu", opts: crypto.MLDSAMu, err: errMLDSAExternalMu},
		{name: "context", opts: &mldsa.Options{Context: "xpki"}, err: errMLDSAContext},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := priv.Sign(rand.Reader, make([]byte, 64), tc.opts)
			require.Error(t, err)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
			} else {
				require.EqualError(t, err, tc.text)
			}
		})
	}
	// the privateKeyGen wrapper forwards the error
	_, err = gen.Sign(rand.Reader, make([]byte, 32), crypto.SHA256)
	require.ErrorContains(t, err, "ML-DSA signs a message")
}

// TestMLDSAOnSoftHSM runs the ML-DSA key flow on the SoftHSM fixture, a
// PKCS#11 v3.2 token since it is softhsm2pqc (SoftHSM 2.7), and checks what a
// key object that is not on the token returns.
func TestMLDSAOnSoftHSM(t *testing.T) {
	requireP11(t)
	testMLDSAKeyFlow(t, p11lib)

	// IdentifyKey of a stale ML-DSA object is a token error, not a panic
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	stale := &PKCS11PrivateKeyMLDSA{
		key: &PKCS11PrivateKey{PKCS11Object: PKCS11Object{Slot: p11lib.Slot.id}, PubKey: key.PublicKey()},
		lib: p11lib,
	}
	_, _, err = p11lib.IdentifyKey(t.Context(), stale)
	require.Error(t, err)
	_, err = stale.Sign(rand.Reader, []byte("message"), nil)
	require.Error(t, err)
	var p11Err pkcs11.Error
	require.ErrorAs(t, err, &p11Err, "a PKCS#11 error, not a Go one: %v", err)
}

// TestMLDSAOnPKCS11v32Token is the opt-in fixture test for another PKCS#11
// v3.2 module: it runs the ML-DSA key flow on the token that
// PKCS11V32ConfigEnv names, and skips unless the variable is set.
func TestMLDSAOnPKCS11v32Token(t *testing.T) {
	path := os.Getenv(PKCS11V32ConfigEnv)
	if path == "" {
		t.Skipf("%s is not set: no other PKCS#11 v3.2 token with ML-DSA", PKCS11V32ConfigEnv)
	}
	lib, err := ConfigureFromFile(path)
	require.NoError(t, err)
	defer closeLib(t, lib)

	testMLDSAKeyFlow(t, lib)
}

// keysLabeled lists the keys of the token of lib that have the label, with
// their metadata. The token evaluates an exact label, so the attributes of no
// other key are read: a listing by prefix reads those of every key, and
// fails when another test process destroys one of them meanwhile (XPKI-133).
func keysLabeled(t *testing.T, lib *PKCS11Lib, label string) []cryptoprov.KeyInfo {
	t.Helper()
	resp, err := lib.listKeysOnSlot(context.Background(), lib.Slot.id, &cryptoprov.ListKeysRequest{
		PageSize: cryptoprov.MaxPageSize,
		Filter: cryptoprov.KeyFilter{
			Label: label,
		},
		Fields: cryptoprov.KeyFieldMetadata,
	})
	require.NoError(t, err)
	require.Empty(t, resp.NextPageToken)
	return resp.Keys
}

// testMLDSAKeyFlow is the ML-DSA key flow on the token of lib: generate a key
// of every parameter set, find it by id and by label, sign and verify, read
// its information, list it, export the public key, and destroy it. The
// labels are unique, since the token may be one that other runs use.
func testMLDSAKeyFlow(t *testing.T, lib *PKCS11Lib) {
	t.Helper()
	message := []byte("signed by a PKCS#11 v3.2 token")
	suffix := "-" + uuid.NewV7().String()[24:]
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			label := "mldsa-" + strings.ToLower(params.String()) + suffix
			priv, err := lib.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
				Label: label,
				Type:  certutil.KeyTypeMLDSA,
				Size:  cryptoprov.MLDSASize(params),
			})
			require.NoError(t, err)
			keyID, gotLabel, err := lib.IdentifyKey(t.Context(), priv)
			require.NoError(t, err)
			assert.Equal(t, label, gotLabel)
			defer func() {
				require.NoError(t, lib.destroyKeyOnSlot(context.Background(), lib.Slot.id, keyID))
				assert.Empty(t, keysLabeled(t, lib, label), "the key is listed after it was destroyed")
				_, err := lib.keyInfoOnSlot(context.Background(), lib.Slot.id, keyID, 0)
				assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)
			}()

			signer := priv.(crypto.Signer)
			pub, ok := signer.Public().(*mldsa.PublicKey)
			require.True(t, ok, "%T", signer.Public())
			assert.Equal(t, params, pub.Parameters())

			sig, err := signer.Sign(rand.Reader, message, nil)
			require.NoError(t, err)
			require.NoError(t, mldsa.Verify(pub, message, sig, nil))

			byID, err := lib.FindKeyPair(t.Context(), keyID, "")
			require.NoError(t, err)
			found, ok := byID.(*PKCS11PrivateKeyMLDSA)
			require.True(t, ok, "%T", byID)
			assert.True(t, pub.Equal(found.Public()))
			sig, err = found.Sign(rand.Reader, message, crypto.Hash(0))
			require.NoError(t, err)
			require.NoError(t, mldsa.Verify(pub, message, sig, nil))

			byLabel, err := lib.FindKeyPair(t.Context(), "", label)
			require.NoError(t, err)
			assert.True(t, pub.Equal(byLabel.(*PKCS11PrivateKeyMLDSA).Public()))

			ki, err := lib.keyInfoOnSlot(t.Context(), lib.Slot.id, keyID, keyFieldsPublic)
			require.NoError(t, err)
			assert.Equal(t, certutil.KeyTypeMLDSA, ki.Type)
			assert.Contains(t, ki.PublicKey, "PUBLIC KEY")
			assert.Equal(t, params.String(), ki.Meta[cryptoprov.MetaParameterSet])

			listed := keysLabeled(t, lib, label)
			require.Len(t, listed, 1)
			assert.Equal(t, keyID, listed[0].ID)
			assert.Equal(t, certutil.KeyTypeMLDSA, listed[0].Type)
			assert.Equal(t, params.String(), listed[0].Meta[cryptoprov.MetaParameterSet])

			uri, _, err := lib.ExportKey(t.Context(), keyID)
			require.NoError(t, err)
			assert.Contains(t, uri, "id="+keyID)
		})
	}
	// a parameter set this package does not know is rejected before the
	// token is asked: by the request validation of GenerateKey, and by the
	// key pair helper, whose error is distinguishable from a token error
	_, err := lib.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
		Type: certutil.KeyTypeMLDSA,
		Size: cryptoprov.MLDSASize(mldsa.Parameters{}),
	})
	require.EqualError(t, err, "invalid ML-DSA parameter set (expected 44, 65 or 87): 0")
	_, err = lib.GenerateMLDSAKeyPairWithLabel(t.Context(), "", mldsa.Parameters{})
	require.ErrorIs(t, err, errUnsupportedMLDSAParameterSet)
	var p11Err pkcs11.Error
	assert.NotErrorAs(t, err, &p11Err, "not a token error")
}
