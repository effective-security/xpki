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

// Test_SignPrivateKMS signs tokens with a key in local-kms, a classical one
// and an ML-DSA one: through a provider configured with the key URI, and
// through a provider on the signer itself.
func Test_SignPrivateKMS(t *testing.T) {
	testenv.RequireTCP(t, "local-kms", localKMSAddr)
	ctx := context.Background()
	cryptoProv, err := cryptoprov.Load(kmsConfig, nil)
	require.NoError(t, err)
	prov := cryptoProv.Default()

	for _, tc := range []struct {
		alg     string
		keyType string
		size    int
	}{
		{
			alg:     "ES256",
			keyType: certutil.KeyTypeECDSA,
			size:    256,
		},
		{
			alg:     "ML-DSA-65",
			keyType: certutil.KeyTypeMLDSA,
			size:    cryptoprov.MLDSA65,
		},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			pvk, err := prov.GenerateKey(ctx, &cryptoprov.GenerateKeyRequest{
				Label: "Test_SignPrivateKMS_" + tc.alg,
				Type:  tc.keyType,
				Size:  tc.size,
			})
			require.NoError(t, err)

			id, _, err := prov.IdentifyKey(ctx, pvk)
			require.NoError(t, err)
			t.Cleanup(func() {
				assert.NoError(t, prov.(cryptoprov.KeyManager).DestroyKey(context.Background(), id))
			})
			url, _, err := prov.ExportKey(ctx, id)
			require.NoError(t, err)

			p, err := jwt.NewProvider(ctx, &jwt.ProviderConfig{
				Issuer:     "trusty.com",
				PrivateKey: url,
			}, cryptoProv)
			require.NoError(t, err)

			std := jwt.CreateClaims("", "denis@ekspand.com", p.Issuer(), []string{"trusty.com"}, time.Minute, nil)
			token, err := p.Sign(ctx, std)
			require.NoError(t, err)
			assert.Equal(t, tc.alg, tokenHeader(t, token)["alg"])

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
			header := tokenHeader(t, token)
			assert.Equal(t, tc.alg, header["alg"])
			assert.Equal(t, "custom", header["typ"])

			claims, err = p.ParseToken(ctx, token, cfg)
			require.NoError(t, err)
			assert.Equal(t, std, claims)
		})
	}
}
