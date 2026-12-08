//go:build !xpki_without_aws

package loader_test

import (
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"github.com/effective-security/xpki/v2/internal/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// awsRegion is the Region attribute of testdata/aws-local-kms{1,2}.yaml.
	awsRegion = "us-west-2"
	// localKMS is the fixture name of the local-kms containers.
	localKMS = "local-kms"
)

// TestLoad_AWS loads testdata/providers.{json,yaml}: two AWS KMS providers
// whose token configs are named relative to the configuration, one per
// local-kms container. Loading makes no request (the AWS client is lazy);
// a listing of each provider then needs the containers.
func TestLoad_AWS(t *testing.T) {
	t.Parallel()

	type description struct {
		model  string
		typ    cryptoprov.ProviderType
		region string
		addr   string
	}
	want := []description{
		{model: "14555", typ: cryptoprov.ProviderTypeAWS, region: awsRegion, addr: "localhost:14555"},
		{model: "14556", typ: cryptoprov.ProviderTypeAWS, region: awsRegion, addr: "localhost:14556"},
	}

	for _, file := range []string{
		"testdata/providers.json",
		"testdata/providers.yaml",
	} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()
			crypto, err := loader.Load(file)
			require.NoError(t, err)

			providers := crypto.Providers()
			require.Len(t, providers, len(want))
			for i, p := range providers {
				assert.Equal(t, awskmscrypto.ProviderName, p.Manufacturer())
				assert.Equal(t, want[i].model, p.Model())
				assert.Equal(t, want[i].typ, p.Type())
				assert.Equal(t, want[i].region, p.Region())
			}

			for i, p := range providers {
				testenv.RequireTCP(t, localKMS, want[i].addr)
				km, ok := p.(cryptoprov.KeyManager)
				require.True(t, ok)
				_, err := km.ListKeys(t.Context(), &cryptoprov.ListKeysRequest{PageSize: 1})
				require.NoError(t, err, "provider %s", want[i].model)
			}
		})
	}
}
