//go:build !xpki_without_aws

package certutil_test

import (
	"crypto"
	"testing"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/internal/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	// registers the AWSKMS loader
	_ "github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
)

// localKMSAddr is the local-kms container that aws-dev-kms.yaml points to.
const localKMSAddr = "localhost:14556"

// TestKeyInfoKMS is an integration test: it needs local-kms (make
// start-local-kms) and may create its keys there, an ECDSA and an ML-DSA one,
// each named by the test and its type.
func TestKeyInfoKMS(t *testing.T) {
	testenv.RequireTCP(t, "local-kms", localKMSAddr)
	prov, err := cryptoprov.Load("../cryptoprov/awskmscrypto/testdata/aws-dev-kms.yaml", nil)
	require.NoError(t, err)
	kms := prov.Default()

	for _, tc := range []struct {
		keyType string
		size    int
		hash    crypto.Hash
	}{
		{
			keyType: certutil.KeyTypeECDSA,
			size:    256,
			hash:    crypto.SHA256,
		},
		{
			// an ML-DSA key signs the message: no hash
			keyType: certutil.KeyTypeMLDSA,
			size:    cryptoprov.MLDSA65,
		},
	} {
		t.Run(tc.keyType, func(t *testing.T) {
			label := "TestKeyInfoKMS_" + tc.keyType
			pvk, err := kms.GetKey(t.Context(), label)
			if err != nil || pvk == nil {
				pvk, err = kms.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
					Label: label,
					Type:  tc.keyType,
					Size:  tc.size,
				})
				require.NoError(t, err)
			}
			signer, ok := pvk.(crypto.Signer)
			require.True(t, ok)

			ki, err := certutil.NewKeyInfo(pvk)
			require.NoError(t, err)
			assert.Equal(t, tc.keyType, ki.Type)
			assert.Equal(t, tc.size, ki.KeySize)
			assert.Equal(t, tc.hash, ki.Hash)
			assert.False(t, ki.IsPrivate)
			assert.Equal(t, pvk, ki.Key)

			ki, err = certutil.NewKeyInfo(signer.Public())
			require.NoError(t, err)
			assert.Equal(t, tc.keyType, ki.Type)
			assert.Equal(t, tc.size, ki.KeySize)
			assert.Equal(t, signer.Public(), ki.Key)
		})
	}
}
