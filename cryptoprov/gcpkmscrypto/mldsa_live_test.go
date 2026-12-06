//go:build !xpki_without_gcp

package gcpkmscrypto_test

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// liveKMSKeyringEnv names the key ring
// (projects/P/locations/L/keyRings/R) of the real Cloud KMS that
// TestLiveKMSMLDSA runs against, with application default credentials. The
// test is opt-in and does not follow XPKI_INTEGRATION: it creates billable
// keys and schedules their versions for destruction.
const liveKMSKeyringEnv = "XPKI_LIVE_GCP_KMS_KEYRING"

// TestLiveKMSMLDSA confirms the ML-DSA request shapes against the real
// service: for every parameter set it creates a key (HSM protection,
// PQ_SIGN_ML_DSA_*_EXTERNAL_MU), reads the public key in the NIST_PQC format,
// signs a message, a μ and a message with a context, verifies each signature
// locally, reads the key back, and signs a CSR and a certificate.
func TestLiveKMSMLDSA(t *testing.T) {
	keyring := os.Getenv(liveKMSKeyringEnv)
	if keyring == "" {
		t.Skipf("%s is not set: no real Cloud KMS to run against", liveKMSKeyringEnv)
	}
	provider, err := gcpkmscrypto.KmsLoader(&mockTokenCfg{
		manufacturer: gcpkmscrypto.ProviderName,
		model:        "KMS",
		atts:         "Keyring=" + keyring,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, provider.(*gcpkmscrypto.Provider).Close())
	})
	manager := provider.(cryptoprov.KeyManager)

	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			label := "xpki-live-" + strings.ToLower(params.String())
			priv, err := provider.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
				Label: label,
				Type:  certutil.KeyTypeMLDSA,
				Size:  cryptoprov.MLDSASize(params),
			})
			if errors.Is(err, cryptoprov.ErrNotSupported) {
				// as on 2026-11-12: no ML-DSA algorithm at the HSM
				// protection level, which is the one genKey asks for
				t.Skipf("Cloud KMS does not offer %s for HSM keys in this key ring: %v", params, err)
			}
			require.NoError(t, err)
			keyID, _, err := provider.IdentifyKey(t.Context(), priv)
			require.NoError(t, err)
			t.Cleanup(func() {
				assert.NoError(t, manager.DestroyKey(context.Background(), keyID),
					"key %s is left in the key ring", keyID)
			})

			signer := priv.(crypto.Signer)
			pub, ok := signer.Public().(*mldsa.PublicKey)
			require.True(t, ok, "%T", signer.Public())
			assert.Equal(t, params, pub.Parameters())
			verifyLiveMLDSASigner(t, signer, pub)

			loaded, err := provider.GetKey(t.Context(), keyID)
			require.NoError(t, err)
			loadedSigner := loaded.(crypto.Signer)
			assert.True(t, pub.Equal(loadedSigner.Public()))
			sig, err := loadedSigner.Sign(rand.Reader, []byte(label), nil)
			require.NoError(t, err)
			require.NoError(t, mldsa.Verify(pub, []byte(label), sig, nil))

			info, err := manager.KeyInfo(t.Context(), keyID, keyFieldsPublic)
			require.NoError(t, err)
			assert.Equal(t, certutil.KeyTypeMLDSA, info.Type)
			assert.Equal(t, params.String(), info.Meta[cryptoprov.MetaParameterSet])
			assert.Contains(t, info.PublicKey, "PUBLIC KEY")
		})
	}
}

// verifyLiveMLDSASigner signs a message, a μ and a message with a context, and
// a CSR and a certificate, and verifies each locally.
func verifyLiveMLDSASigner(t *testing.T, signer crypto.Signer, pub *mldsa.PublicKey) {
	t.Helper()
	message := []byte("signed by a real KMS")

	sig, err := signer.Sign(rand.Reader, message, nil)
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(pub, message, sig, nil))

	mu, err := cryptoprov.MLDSAMu(pub, "", message)
	require.NoError(t, err)
	sig, err = signer.Sign(rand.Reader, mu, crypto.MLDSAMu)
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(pub, message, sig, nil))

	opts := &mldsa.Options{Context: "xpki"}
	sig, err = signer.Sign(rand.Reader, message, opts)
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(pub, message, sig, opts))

	subject := pkix.Name{CommonName: "xpki live KMS test"}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject}, signer)
	require.NoError(t, err)
	parsedCSR, err := x509.ParseCertificateRequest(csrDER)
	require.NoError(t, err)
	require.NoError(t, parsedCSR.CheckSignature())

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               subject,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, pub, signer)
	require.NoError(t, err)
	crt, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)
	require.NoError(t, crt.CheckSignatureFrom(crt))
}
