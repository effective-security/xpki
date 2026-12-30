//go:build xpki_without_aws

package awskmscrypto_test

import (
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	// registers the in-memory loader, the default provider of a Load below
	_ "github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
)

// kmsConfig names the AWSKMS manufacturer; it is never connected to here.
const kmsConfig = "testdata/aws-dev-kms.json"

// excludedError is the error of every load in a build with xpki_without_aws.
const excludedError = "AWSKMS: build tag xpki_without_aws: provider is excluded from this build"

// TestExcluded checks the stub the package is with xpki_without_aws: the
// loader stays registered under the provider name and fails with
// cryptoprov.ErrProviderExcluded.
func TestExcluded(t *testing.T) {
	t.Parallel()

	assert.Contains(t, cryptoprov.Registered(), awskmscrypto.ProviderName)
	assert.Equal(t, "build tag xpki_without_aws", awskmscrypto.ExcludedReason())

	prov, err := awskmscrypto.KmsLoader(nil)
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, excludedError)
	assert.Nil(t, prov)

	prov, err = cryptoprov.LoadProvider(kmsConfig)
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, excludedError)
	assert.Nil(t, prov)

	// with credentials
	cfg, err := cryptoprov.LoadTokenConfig(kmsConfig)
	require.NoError(t, err)
	prov, err = cryptoprov.LoadProviderWithCredentials(cfg, &cryptoprov.Credentials{
		AWS: &cryptoprov.AWSCredentials{
			AccessKeyID:     "AKID",
			SecretAccessKey: "secret",
		},
	})
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, excludedError)
	assert.Nil(t, prov)

	err = awskmscrypto.CheckRoleExternalID(t.Context(), cfg, &cryptoprov.AWSCredentials{
		RoleARN:    "arn:aws:iam::123456789012:role/kms",
		ExternalID: "id",
	})
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, excludedError)
	assert.NotErrorIs(t, err, awskmscrypto.ErrRoleDenied)
	assert.NotErrorIs(t, err, awskmscrypto.ErrExternalIDNotRequired)
	assert.NotErrorIs(t, err, awskmscrypto.ErrKeyOutOfScope)

	// as the default provider and as an additional one
	c, err := cryptoprov.Load(kmsConfig, nil)
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.Nil(t, c)

	c, err = cryptoprov.Load("inmem", []string{kmsConfig})
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.Nil(t, c)
}
