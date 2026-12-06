//go:build !xpki_without_aws

package jwt_test

import (
	"context"
	"crypto"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/internal/testenv"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	// registers the AWSKMS loader
	_ "github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
)

// kmsConfig and localKMSAddr are the local-kms fixture (make start-local-kms)
// used by Test_SignPrivateKMS; the endpoint is the one in kmsConfig.
const (
	kmsConfig    = "../cryptoprov/awskmscrypto/testdata/aws-dev-kms.json"
	localKMSAddr = "localhost:14555"
)

func Test_SignPrivateKMS(t *testing.T) {
	testenv.RequireTCP(t, "local-kms", localKMSAddr)
	ctx := context.Background()
	cryptoProv, err := cryptoprov.Load(kmsConfig, nil)
	require.NoError(t, err)

	prov := cryptoProv.Default()
	pvk, err := prov.GenerateKey(ctx, &cryptoprov.GenerateKeyRequest{
		Label: "Test_SignPrivateKMS",
		Type:  certutil.KeyTypeECDSA,
		Size:  256,
	})
	require.NoError(t, err)

	id, _, err := prov.IdentifyKey(ctx, pvk)
	require.NoError(t, err)
	url, _, err := prov.ExportKey(ctx, id)
	require.NoError(t, err)
	/*
		assert.NotEmpty(t, url)
		assert.NotEmpty(t, b)

		prov, pvk, err = crypto.LoadPrivateKey([]byte(url))
	*/

	p, err := jwt.NewProvider(ctx, &jwt.ProviderConfig{
		Issuer:     "trusty.com",
		PrivateKey: url,
	}, cryptoProv)
	require.NoError(t, err)

	std := jwt.CreateClaims("", "denis@ekspand.com", p.Issuer(), []string{"trusty.com"}, time.Minute, nil)
	token, err := p.Sign(ctx, std)
	require.NoError(t, err)

	cfg := &jwt.VerifyConfig{
		ExpectedSubject:  "denis@ekspand.com",
		ExpectedAudience: []string{"trusty.com"},
	}
	claims, err := p.ParseToken(ctx, token, cfg)
	require.NoError(t, err)
	assert.Equal(t, std, claims)

	opt := jwt.WithHeaders(map[string]any{
		"typ": "custom",
	})
	p, err = jwt.NewProviderFromCryptoSigner(pvk.(crypto.Signer), opt)
	require.NoError(t, err)

	std = jwt.CreateClaims("", "denis@ekspand.com", p.Issuer(), []string{"trusty.com"}, time.Minute, nil)
	token, err = p.Sign(ctx, std)
	require.NoError(t, err)
	assert.NotNil(t, p.PublicKey())

	claims, err = p.ParseToken(ctx, token, cfg)
	require.NoError(t, err)
	assert.Equal(t, std, claims)
}
