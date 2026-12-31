//go:build !xpki_without_aws

package awskmscrypto_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// liveKMSCredentialsEnv names a file with cryptoprov.Credentials as JSON.
const liveKMSCredentialsEnv = "XPKI_LIVE_AWS_KMS_CREDENTIALS"

const (
	// liveStateLag bounds the wait for KMS to find and list a key by its new alias,
	// and to show that it is scheduled for deletion, and liveStatePoll is the
	// pause between two attempts.
	liveStateLag  = 30 * time.Second
	liveStatePoll = 100 * time.Millisecond
)

// TestLiveKMSCredentials confirms the credentials of the file
// XPKI_LIVE_AWS_KMS_CREDENTIALS against the real KMS of
// XPKI_LIVE_AWS_KMS_REGION, with a provider that is confined to an alias prefix
// and a tag. A role that the process assumes has to pass CheckRoleExternalID
// first. It creates one billable key and schedules it for deletion. It passed in
// sa-east-1 on 2026-12-31. It is opt-in and does not follow XPKI_INTEGRATION.
func TestLiveKMSCredentials(t *testing.T) {
	region, file := os.Getenv(liveKMSRegionEnv), os.Getenv(liveKMSCredentialsEnv)
	if region == "" || file == "" {
		t.Skipf("%s and %s are not set: no real AWS KMS to run against", liveKMSRegionEnv, liveKMSCredentialsEnv)
	}
	data, err := os.ReadFile(file)
	require.NoError(t, err)
	var creds cryptoprov.Credentials
	require.NoError(t, json.Unmarshal(data, &creds))
	require.NotNil(t, creds.AWS)

	if !creds.AWS.HasAccessKey() {
		require.NoError(t, awskmscrypto.CheckRoleExternalID(t.Context(), tokenCfg("Region="+region), creds.AWS))
	}
	liveCredentialsFlow(t, func(attributes string) *awskmscrypto.Provider {
		p, err := cryptoprov.LoadProviderWithCredentials(tokenCfg("Region="+region+","+attributes), &creds)
		require.NoError(t, err)
		provider := p.(*awskmscrypto.Provider)
		t.Cleanup(func() {
			assert.NoError(t, provider.Close())
		})
		return provider
	})
}

// TestLiveKMSCredentialsOnFake runs the flow of TestLiveKMSCredentials on the
// fake KMS, so that the live test is known to be right before it creates a
// billable key.
func TestLiveKMSCredentialsOnFake(t *testing.T) {
	t.Parallel()
	client := newFakeKMS()
	liveCredentialsFlow(t, func(attributes string) *awskmscrypto.Provider {
		return confinedProvider(t, client, attributes)
	})
	assert.Equal(t, 1, client.keyCount(), "the live test creates one key")
}

// liveCredentialsFlow is the body of TestLiveKMSCredentials. load returns a
// provider with the attributes, for the same account each time.
func liveCredentialsFlow(t *testing.T, load func(attributes string) *awskmscrypto.Provider) {
	const label = "ca"
	run := "xpki-live-cred-" + strings.ToLower(certutil.RandomString(8))
	attributes := func(org string) string {
		return "AliasPrefix=" + run + "/" + org + "/,RequiredTags=live-test=" + run + ";live-org=" + org
	}
	own := load(attributes("own"))
	others := map[string]*awskmscrypto.Provider{
		"other prefix and tag": load(attributes("other")),
		"other prefix":         load("AliasPrefix=" + run + "/other/"),
		"other tag":            load("RequiredTags=live-org=other"),
	}

	// destroys the key when the test ends
	keyID := liveKey(t, own, label, nil)
	alias := "alias/" + run + "/own/" + label
	// GenerateKey waits until KMS lists the alias, and not until it finds the key by it
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		_, err := own.KeyInfo(t.Context(), alias, cryptoprov.KeyFieldState)
		require.NoError(c, err)
	}, liveStateLag, liveStatePoll)

	priv, err := own.GetKey(t.Context(), keyID)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("signed by a real KMS"))
	sig, err := priv.(crypto.Signer).Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	pub, ok := priv.(crypto.Signer).Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, ecdsa.VerifyASN1(pub, digest[:], sig))

	info, err := own.KeyInfo(t.Context(), keyID, cryptoprov.KeyFieldsAll)
	require.NoError(t, err)
	assert.Equal(t, keyID, info.ID)
	assert.Equal(t, label, info.Label)
	assert.Equal(t, cryptoprov.KeyStateEnabled, info.State)
	assert.Equal(t, run, info.Tags["live-test"])
	assert.Equal(t, "own", info.Tags["live-org"])
	// a listing reads all aliases of the account, which may show the key later
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		var ids []string
		for key, err := range cryptoprov.AllKeys(t.Context(), own, &cryptoprov.ListKeysRequest{}) {
			require.NoError(c, err)
			ids = append(ids, key.ID)
		}
		assert.Equal(c, []string{keyID}, ids)
	}, liveStateLag, liveStatePoll)

	for name, other := range others {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			for _, id := range []string{keyID, info.Name, alias} {
				_, err := other.GetKey(ctx, id)
				require.ErrorIs(t, err, awskmscrypto.ErrKeyOutOfScope, id)
				_, err = other.KeyInfo(ctx, id, cryptoprov.KeyFieldsAll)
				require.ErrorIs(t, err, awskmscrypto.ErrKeyOutOfScope, id)
				_, _, err = other.ExportKey(ctx, id)
				require.ErrorIs(t, err, awskmscrypto.ErrKeyOutOfScope, id)
				require.ErrorIs(t, other.DestroyKey(ctx, id), awskmscrypto.ErrKeyOutOfScope, id)
			}
			assert.NotContains(t, listedIDs(t, other, &cryptoprov.ListKeysRequest{}), keyID)
		})
	}

	require.NoError(t, own.DestroyKey(t.Context(), keyID))
	// KMS is eventually consistent; the cleanup of liveKey reads the state too
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		info, err := own.KeyInfo(t.Context(), keyID, cryptoprov.KeyFieldState)
		require.NoError(c, err)
		assert.Equal(c, cryptoprov.KeyStatePendingDeletion, info.State)
	}, liveStateLag, liveStatePoll)
}
