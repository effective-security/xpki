//go:build xpki_without_aws

package loader_test

import (
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLoad_AWSExcluded loads the AWS configuration of testdata in a build
// without the AWS provider: the load fails with ErrProviderExcluded.
func TestLoad_AWSExcluded(t *testing.T) {
	t.Parallel()
	crypto, err := loader.Load("testdata/providers.yaml")
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, "unable to load crypto providers of testdata/providers.yaml: "+
		"AWSKMS: build tag xpki_without_aws: provider is excluded from this build")
	assert.Nil(t, crypto)

	aws := loader.Providers()[1]
	assert.Equal(t, cryptoprov.ProviderTypeAWS, aws.Type)
	assert.False(t, aws.Built())
	assert.Equal(t, "build tag xpki_without_aws", aws.Excluded)
}
