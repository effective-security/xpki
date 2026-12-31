//go:build !xpki_without_gcp

package gcpkmscrypto_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// liveKMSCredentialsEnv names a file with cryptoprov.Credentials as JSON.
const liveKMSCredentialsEnv = "XPKI_LIVE_GCP_KMS_CREDENTIALS"

// TestLiveKMSCredentials confirms the credentials of the file
// XPKI_LIVE_GCP_KMS_CREDENTIALS against the real KMS, in the key ring of
// XPKI_LIVE_GCP_KMS_KEYRING. It creates one billable HSM key and schedules its
// version for destruction; the version and the CryptoKey can be deleted only when
// the version is destroyed, after 30 days. It passed in us-central1 on 2026-12-31. It is opt-in
// and does not follow XPKI_INTEGRATION.
func TestLiveKMSCredentials(t *testing.T) {
	keyring, file := os.Getenv(liveKMSKeyringEnv), os.Getenv(liveKMSCredentialsEnv)
	if keyring == "" || file == "" {
		t.Skipf("%s and %s are not set: no real Cloud KMS to run against", liveKMSKeyringEnv, liveKMSCredentialsEnv)
	}
	data, err := os.ReadFile(file)
	require.NoError(t, err)
	var creds cryptoprov.Credentials
	require.NoError(t, json.Unmarshal(data, &creds))

	loaded, err := cryptoprov.LoadProviderWithCredentials(testTokenCfg(keyring), &creds)
	require.NoError(t, err)
	provider := loaded.(*gcpkmscrypto.Provider)
	t.Cleanup(func() {
		assert.NoError(t, provider.Close())
	})
	liveCredentialsFlow(t, provider)
}

// TestLiveKMSCredentialsOnFake runs the flow of TestLiveKMSCredentials on the
// in-process KMS, so that the live test is known to be right before it creates
// a billable key.
func TestLiveKMSCredentialsOnFake(t *testing.T) {
	t.Parallel()
	server := newFakeKMSServer()
	liveCredentialsFlow(t, grpcProvider(t, server))
	assert.Len(t, server.CreateIDs(), 1, "the live test creates one key")
}

// liveCredentialsFlow is the body of TestLiveKMSCredentials.
func liveCredentialsFlow(t *testing.T, provider *gcpkmscrypto.Provider) {
	label := "xpki-live-cred-" + strings.ToLower(certutil.RandomString(8))
	priv, err := provider.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
		Label: label,
		Type:  certutil.KeyTypeECDSA,
		Size:  256,
	})
	require.NoError(t, err)
	keyID, _, err := provider.IdentifyKey(t.Context(), priv)
	require.NoError(t, err)
	destroyed := false
	t.Cleanup(func() {
		if !destroyed {
			// the context of the test is done by now
			assert.NoError(t, provider.DestroyKey(context.Background(), keyID),
				"key %s is left in the key ring", keyID)
		}
	})

	loaded, err := provider.GetKey(t.Context(), keyID)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("signed by a real KMS"))
	sig, err := loaded.(crypto.Signer).Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	pub, ok := loaded.(crypto.Signer).Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, ecdsa.VerifyASN1(pub, digest[:], sig))

	bareID, _, _ := strings.Cut(keyID, "/cryptoKeyVersions/")
	keys := listAll(t, provider, &cryptoprov.ListKeysRequest{
		Filter: cryptoprov.KeyFilter{Label: label},
	})
	assert.Equal(t, []string{bareID}, listedIDs(keys))

	require.NoError(t, provider.DestroyKey(t.Context(), keyID))
	destroyed = true
	info, err := provider.KeyInfo(t.Context(), keyID, cryptoprov.KeyFieldState)
	require.NoError(t, err)
	assert.Equal(t, cryptoprov.KeyStatePendingDeletion, info.State)
}
