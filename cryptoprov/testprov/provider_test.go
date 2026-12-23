package testprov

import (
	"crypto"
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_InitProvider(t *testing.T) {
	p, err := Init()
	require.NoError(t, err)
	assert.NotNil(t, p)
	assert.NotNil(t, p.inMemProv)
	assert.NotNil(t, p.rsaKeyGenerator)
	assert.NotNil(t, p.ecdsaKeyGenerator)

	assert.Equal(t, cryptoprov.ProviderTypeInMemory, p.Type())
	assert.Equal(t, cryptoprov.RegionLocal, p.Region())
}

func Test_GenerateKeys(t *testing.T) {
	p, err := Init()
	require.NoError(t, err)
	assert.NotNil(t, p)
	assert.NotNil(t, p.inMemProv)
	assert.NotNil(t, p.rsaKeyGenerator)
	assert.NotNil(t, p.ecdsaKeyGenerator)

	priv, err := p.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
		Label: "inmemoryECDSA",
		Type:  certutil.KeyTypeECDSA,
		Size:  256,
	})
	require.NoError(t, err)
	assert.NotNil(t, priv)

	keyID1, label, err := p.IdentifyKey(t.Context(), priv)
	require.NoError(t, err)
	assert.Equal(t, "inmemoryECDSA", label)

	l := len(p.inMemProv.keyIDToPvk)
	assert.Equal(t, 1, l)
	keyURI, keyBytes, err := p.ExportKey(t.Context(), keyID1)
	require.NoError(t, err)
	assert.Nil(t, keyBytes)
	expectedURI := fmt.Sprintf("pkcs11:manufacturer=testprov;model=inmem;serial=20764350726;token=inmemoryECDSA;id=%s;type=private", keyID1)
	assert.Equal(t, expectedURI, keyURI)

	s, err := p.GetKey(t.Context(), keyID1)
	require.NoError(t, err)
	si, ok := s.(*provImpl)
	assert.True(t, ok)
	assert.NotNil(t, si.Public())

	pvk, err := p.GetKey(t.Context(), keyID1)
	require.NoError(t, err)
	assert.NotNil(t, pvk)

	priv, err = p.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
		Label: "inmemoryRSA",
		Type:  certutil.KeyTypeRSA,
		Size:  4096,
	})
	require.NoError(t, err)
	assert.NotNil(t, priv)

	keyID2, label, err := p.IdentifyKey(t.Context(), priv)
	require.NoError(t, err)
	assert.Equal(t, "inmemoryRSA", label)

	l = len(p.inMemProv.keyIDToPvk)
	assert.Equal(t, 2, l)
	keyURI, _, err = p.ExportKey(t.Context(), keyID2)
	require.NoError(t, err)
	expectedURI = fmt.Sprintf("pkcs11:manufacturer=testprov;model=inmem;serial=20764350726;token=inmemoryRSA;id=%s;type=private", keyID2)
	assert.Equal(t, expectedURI, keyURI)

	s, err = p.GetKey(t.Context(), keyID2)
	require.NoError(t, err)
	si, ok = s.(*provImpl)
	assert.True(t, ok)
	assert.NotNil(t, si.Public())

	pvk, err = p.GetKey(t.Context(), keyID2)
	require.NoError(t, err)
	assert.NotNil(t, pvk)
}

func Test_SignECDSA(t *testing.T) {
	p, err := Init()
	require.NoError(t, err)
	assert.NotNil(t, p)
	assert.NotNil(t, p.inMemProv)
	assert.NotNil(t, p.rsaKeyGenerator)
	assert.NotNil(t, p.ecdsaKeyGenerator)

	priv, err := p.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
		Label: "inmemoryECDSA",
		Type:  certutil.KeyTypeECDSA,
		Size:  256,
	})
	require.NoError(t, err)
	assert.NotNil(t, priv)

	keyID, label, err := p.IdentifyKey(t.Context(), priv)
	require.NoError(t, err)
	assert.Equal(t, "inmemoryECDSA", label)

	l := len(p.inMemProv.keyIDToPvk)
	assert.Equal(t, 1, l)
	keyURI, _, err := p.ExportKey(t.Context(), keyID)
	require.NoError(t, err)

	expectedURI := fmt.Sprintf("pkcs11:manufacturer=testprov;model=inmem;serial=20764350726;token=inmemoryECDSA;id=%s;type=private", keyID)
	assert.Equal(t, expectedURI, keyURI)

	signer, ok := priv.(crypto.Signer)
	require.True(t, ok)

	digest := certutil.SHA1([]byte(keyID))
	_, err = signer.Sign(rand.Reader, digest, crypto.SHA1)
	require.NoError(t, err)
}

func Test_SignRSA(t *testing.T) {
	p, err := Init()
	require.NoError(t, err)
	assert.NotNil(t, p)
	assert.NotNil(t, p.inMemProv)
	assert.NotNil(t, p.rsaKeyGenerator)
	assert.NotNil(t, p.ecdsaKeyGenerator)

	priv, err := p.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
		Label: "inmemoryRSA",
		Type:  certutil.KeyTypeRSA,
		Size:  1024,
	})
	require.NoError(t, err)
	assert.NotNil(t, priv)

	keyID, label, err := p.IdentifyKey(t.Context(), priv)
	require.NoError(t, err)
	assert.Equal(t, "inmemoryRSA", label)

	l := len(p.inMemProv.keyIDToPvk)
	assert.Equal(t, 1, l)
	keyURI, _, err := p.ExportKey(t.Context(), keyID)
	require.NoError(t, err)

	expectedURI := fmt.Sprintf("pkcs11:manufacturer=testprov;model=inmem;serial=20764350726;token=inmemoryRSA;id=%s;type=private", keyID)
	assert.Equal(t, expectedURI, keyURI)

	signer, ok := priv.(crypto.Signer)
	require.True(t, ok)

	digest := certutil.SHA1([]byte(keyID))
	_, err = signer.Sign(rand.Reader, digest, crypto.SHA1)
	require.NoError(t, err)
}

// TestExportKey_EscapedURI checks that a label with characters that are not
// allowed in a URI is percent-encoded in the key URI (XPKI-137).
func TestExportKey_EscapedURI(t *testing.T) {
	t.Parallel()

	const label = "a;b?c 100%20"
	p, err := Init()
	require.NoError(t, err)
	priv, err := p.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
		Label: label,
		Type:  certutil.KeyTypeECDSA,
		Size:  256,
	})
	require.NoError(t, err)
	keyID, _, err := p.IdentifyKey(t.Context(), priv)
	require.NoError(t, err)

	uri, _, err := p.ExportKey(t.Context(), keyID)
	require.NoError(t, err)
	assert.Equal(t, "pkcs11:manufacturer=testprov;model=inmem;serial=20764350726;token=a%3Bb%3Fc%20100%2520;id="+keyID+";type=private", uri)

	parsed, err := cryptoprov.ParsePrivateKeyURI(uri)
	require.NoError(t, err)
	assert.Equal(t, label, parsed.TokenLabel())
	assert.Equal(t, keyID, parsed.ID())
}
