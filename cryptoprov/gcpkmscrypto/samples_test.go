//go:build !xpki_without_gcp

package gcpkmscrypto_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

const (
	sampleAccount = "xpki-kms@my-project.iam.gserviceaccount.com"
	sampleKeyring = "projects/my-project/locations/us-central1/keyRings/my-keyring"
)

// readCredentials returns the credentials of a sample.
func readCredentials(t *testing.T, path string) *cryptoprov.Credentials {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	creds := new(cryptoprov.Credentials)
	require.NoError(t, yaml.Unmarshal(data, creds), path)
	return creds
}

// TestSamples_Config checks that the three formats of the token config are the
// same config, and one that loads.
func TestSamples_Config(t *testing.T) {
	var endpoint string
	swapFactory(t, func(e string) (gcpkmscrypto.KmsClient, error) {
		endpoint = e
		return nil, nil
	})
	for _, ext := range []string{"json", "yaml", "toml"} {
		path := "testdata/gcp-kms." + ext
		cfg, err := cryptoprov.LoadTokenConfig(path)
		require.NoError(t, err, path)
		assert.Equal(t, "Keyring="+sampleKeyring, cfg.Attributes(), path)

		p, err := cryptoprov.LoadProvider(path)
		require.NoError(t, err, path)
		assert.Equal(t, gcpkmscrypto.ProviderName, p.Manufacturer(), path)
		assert.Equal(t, "my-keyring", p.Model(), path)
		assert.Equal(t, "us-central1", p.Region(), path)
		assert.Empty(t, endpoint, path)
	}
}

// TestSamples_Credentials loads a provider with each credentials sample. A
// service account key gets a private key here, and is refused without one.
func TestSamples_Credentials(t *testing.T) {
	t.Parallel()

	samples := map[string]struct {
		hasKey      bool
		impersonate string
		delegates   []string
	}{
		"testdata/gcp-credentials-key.yaml": {
			hasKey: true,
		},
		"testdata/gcp-credentials-impersonate.yaml": {
			impersonate: sampleAccount,
			delegates:   []string{"org-1@app-project.iam.gserviceaccount.com"},
		},
		"testdata/gcp-credentials-impersonate-key.yaml": {
			hasKey:      true,
			impersonate: "kms-signer@my-project.iam.gserviceaccount.com",
		},
	}
	files, err := filepath.Glob("testdata/gcp-credentials-*")
	require.NoError(t, err)
	require.Len(t, files, len(samples), "a sample is not tested")

	cfg, err := cryptoprov.LoadTokenConfig("testdata/gcp-kms.yaml")
	require.NoError(t, err)
	for path, want := range samples {
		creds := readCredentials(t, path)
		require.NotNil(t, creds.GCP, path)
		assert.Equal(t, want.impersonate, creds.GCP.ImpersonateServiceAccount, path)
		assert.Equal(t, want.delegates, creds.GCP.Delegates, path)
		require.Equal(t, want.hasKey, creds.GCP.ServiceAccountKey != "", path)

		if want.hasKey {
			_, err = cryptoprov.LoadProviderWithCredentials(cfg, creds)
			require.ErrorIs(t, err, cryptoprov.ErrInvalidCredentials, path)
			require.ErrorContains(t, err, "gcp: the service account key has no private key", path)

			var key, generated map[string]string
			require.NoError(t, json.Unmarshal([]byte(creds.GCP.ServiceAccountKey), &key), path)
			assert.Equal(t, sampleAccount, key["client_email"], path)
			require.NoError(t, json.Unmarshal([]byte(keyFile(t, sampleAccount, nil)), &generated))
			key["private_key"] = generated["private_key"]
			data, err := json.Marshal(key)
			require.NoError(t, err)
			creds.GCP.ServiceAccountKey = string(data)
		}
		p, err := cryptoprov.LoadProviderWithCredentials(cfg, creds)
		require.NoError(t, err, path)
		assert.Equal(t, "us-central1", p.Region(), path)
		require.NoError(t, p.(*gcpkmscrypto.Provider).Close(), path)
	}
}
