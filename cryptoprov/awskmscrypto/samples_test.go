//go:build !xpki_without_aws

package awskmscrypto_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

const (
	sampleKeyID  = "AKIAIOSFODNN7EXAMPLE"
	sampleSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	sampleRole   = "arn:aws:iam::123456789012:role/xpki-kms"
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

// TestSamples_Credentials loads a provider with each credentials sample.
func TestSamples_Credentials(t *testing.T) {
	t.Parallel()

	samples := map[string]*cryptoprov.AWSCredentials{
		"testdata/aws-credentials-access-key.yaml": {
			AccessKeyID:     sampleKeyID,
			SecretAccessKey: sampleSecret,
		},
		"testdata/aws-credentials-role.yaml": {
			RoleARN:    sampleRole,
			ExternalID: "org-1-external-id",
		},
		"testdata/aws-credentials-role-access-key.yaml": {
			AccessKeyID:     sampleKeyID,
			SecretAccessKey: sampleSecret,
			RoleARN:         sampleRole,
		},
	}
	files, err := filepath.Glob("testdata/aws-credentials-*")
	require.NoError(t, err)
	require.Len(t, files, len(samples), "a sample is not tested")

	cfg, err := cryptoprov.LoadTokenConfig("testdata/aws-real-kms.yaml")
	require.NoError(t, err)
	for path, want := range samples {
		creds := readCredentials(t, path)
		assert.Equal(t, &cryptoprov.Credentials{AWS: want}, creds, path)
		p, err := cryptoprov.LoadProviderWithCredentials(cfg, creds)
		require.NoError(t, err, path)
		assert.Equal(t, "us-west-2", p.Region(), path)
	}
}
