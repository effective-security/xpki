//go:build !xpki_without_aws && !xpki_without_gcp

package cryptoprov_test

import (
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gcpStubClient satisfies gcpkmscrypto.KmsClient; loading a provider does
// not call the client.
type gcpStubClient struct {
	gcpkmscrypto.KmsClient
}

// TestLoad_KMSProviders loads the self-registered AWS and GCP KMS loaders by
// manufacturer from token configs, without contacting KMS: the AWS client is
// created lazily and the GCP client factory is replaced (XPKI-099).
func TestLoad_KMSProviders(t *testing.T) {
	original := gcpkmscrypto.KmsClientFactory
	t.Cleanup(func() { gcpkmscrypto.KmsClientFactory = original })
	gcpkmscrypto.KmsClientFactory = func(string) (gcpkmscrypto.KmsClient, error) {
		return gcpStubClient{}, nil
	}

	gcpCfg := writeTokenConfig(t, gcpkmscrypto.ProviderName, "unittest", "Keyring=projects/p/locations/l/keyRings/r")
	cp, err := cryptoprov.Load("", []string{
		"awskmscrypto/testdata/aws-dev-kms.json",
		gcpCfg,
	})
	require.NoError(t, err)
	assert.Equal(t, inmemcrypto.ProviderName, cp.Default().Manufacturer())

	aws, err := cp.ByManufacturer(awskmscrypto.ProviderName, "14555")
	require.NoError(t, err)
	assert.IsType(t, &awskmscrypto.Provider{}, aws)

	gcp, err := cp.ByManufacturer(gcpkmscrypto.ProviderName, "unittest")
	require.NoError(t, err)
	require.IsType(t, &gcpkmscrypto.Provider{}, gcp)
	assert.Equal(t, gcpStubClient{}, gcp.(*gcpkmscrypto.Provider).KmsClient)

	// a second AWS config with the same manufacturer and model is rejected
	_, err = cryptoprov.Load("", []string{
		"awskmscrypto/testdata/aws-dev-kms.json",
		writeTokenConfig(t, awskmscrypto.ProviderName, "14555"),
	})
	assertIs(t, err, cryptoprov.ErrDuplicateProvider)
}
