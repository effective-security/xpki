//go:build xpki_without_gcp

package gcpkmscrypto_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	// registers the in-memory loader, the default provider of a Load below
	_ "github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
)

// excludedError is the error of every load in a build with xpki_without_gcp.
const excludedError = "GCPKMS: build tag xpki_without_gcp: provider is excluded from this build"

// TestExcluded checks the stub the package is with xpki_without_gcp: the
// loader stays registered under the provider name and fails with
// cryptoprov.ErrProviderExcluded.
func TestExcluded(t *testing.T) {
	t.Parallel()

	assert.Contains(t, cryptoprov.Registered(), gcpkmscrypto.ProviderName)
	assert.Equal(t, "build tag xpki_without_gcp", gcpkmscrypto.ExcludedReason())

	prov, err := gcpkmscrypto.KmsLoader(nil)
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, excludedError)
	assert.Nil(t, prov)

	kmsConfig := filepath.Join(t.TempDir(), "gcp-kms.yaml")
	body := "manufacturer: " + gcpkmscrypto.ProviderName + "\n" +
		"model: unittest\n" +
		"attributes: Keyring=projects/p/locations/l/keyRings/r\n"
	require.NoError(t, os.WriteFile(kmsConfig, []byte(body), 0600))

	prov, err = cryptoprov.LoadProvider(kmsConfig)
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, excludedError)
	assert.Nil(t, prov)

	// with credentials
	cfg, err := cryptoprov.LoadTokenConfig(kmsConfig)
	require.NoError(t, err)
	prov, err = cryptoprov.LoadProviderWithCredentials(cfg, &cryptoprov.Credentials{
		GCP: &cryptoprov.GCPCredentials{ServiceAccountKey: "{}"},
	})
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, excludedError)
	assert.Nil(t, prov)

	// as the default provider and as an additional one
	c, err := cryptoprov.Load(kmsConfig, nil)
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.Nil(t, c)

	c, err = cryptoprov.Load("inmem", []string{kmsConfig})
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.Nil(t, c)
}
