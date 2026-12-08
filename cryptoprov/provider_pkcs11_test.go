//go:build cgo && !xpki_without_pkcs11

package cryptoprov_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"strings"
	"testing"

	"uuid"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/crypto11"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/testprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests of this file and of loader_test.go need the PKCS#11 provider,
// so they are not in a build with xpki_without_pkcs11 or without cgo.

// closeProvider closes p when it implements Close() error, such as a
// PKCS#11 library.
func closeProvider(t *testing.T, p cryptoprov.Provider) {
	t.Helper()
	if closer, ok := p.(interface{ Close() error }); ok {
		assert.NoError(t, closer.Close())
	}
}

// loadP11Provider loads the SoftHSM token until the end of t; it skips or
// fails t as testenv.RequireFile does when the token is not configured.
func loadP11Provider(t *testing.T) cryptoprov.Provider {
	requireSoftHSM(t)
	p11, err := crypto11.ConfigureFromFile(SoftHSMConfig)
	require.NoError(t, err)
	t.Cleanup(func() { closeProvider(t, p11) })

	prov, supported := any(p11).(cryptoprov.Provider)
	require.True(t, supported)

	mgr, supported := any(p11).(cryptoprov.KeyManager)
	require.True(t, supported)
	assert.NotNil(t, mgr.ListKeys)

	return prov
}

func Test_P11(t *testing.T) {
	prov := loadP11Provider(t)

	inm, err := testprov.Init()
	require.NoError(t, err)

	cp, err := cryptoprov.New(prov, []cryptoprov.Provider{inm})
	require.NoError(t, err)

	err = cp.Add(prov)
	assert.NoError(t, err)
	err = cp.Add(prov)
	assert.NoError(t, err)

	d := cp.Default()
	assert.NotEmpty(t, d.Manufacturer())
	assert.NotNil(t, d.Model())
	assert.Equal(t, cryptoprov.ProviderTypePKCS11, d.Type())
	assert.Equal(t, cryptoprov.RegionLocal, d.Region())
	// the default was added twice more, and is listed once
	assertProviders(t, []cryptoprov.Provider{prov, inm}, cp.Providers())

	_, err = cp.ByManufacturer(prov.Manufacturer(), prov.Model())
	assert.NoError(t, err)
	_, err = cp.ByManufacturer("NetHSM", "")
	assert.Error(t, err)
	assert.Equal(t, "provider for \"NetHSM\" and model \"\" not found", err.Error())

	keyURI, keyBytes, err := d.ExportKey(t.Context(), "test")
	assert.Error(t, err)
	assert.Empty(t, keyURI)
	assert.Nil(t, keyBytes)

	t.Run("RSA-sign", func(t *testing.T) {
		rsaKeyLabel := "rsa" + uuid.NewV7().String()
		key, err := d.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
			Label: rsaKeyLabel,
			Type:  certutil.KeyTypeRSA,
			Size:  1024,
		})
		require.NoError(t, err)

		keyID, keyLabel, err := d.IdentifyKey(t.Context(), key)
		require.NoError(t, err)
		assert.NotEmpty(t, keyID)
		assert.Equal(t, rsaKeyLabel, keyLabel)

		keyURI, keyBytes, err := d.ExportKey(t.Context(), keyID)
		assert.NoError(t, err)
		assert.NotEmpty(t, keyURI)
		assert.Nil(t, keyBytes)

		pvkURI, err := cryptoprov.ParsePrivateKeyURI(keyURI)
		require.NoError(t, err)
		assert.Equal(t, "SoftHSM", pvkURI.Manufacturer())
		assert.Equal(t, keyID, pvkURI.ID())

		_, pvk, err := cp.LoadPrivateKey(t.Context(), []byte(keyURI))
		require.NoError(t, err)

		message := []byte("To Be Signed")
		hashed := sha256.Sum256(message)

		signer, ok := pvk.(crypto.Signer)
		assert.True(t, ok, "crypto.Signer not supported")
		signature, err := signer.Sign(rand.Reader, hashed[:], crypto.SHA256)
		require.NoError(t, err)

		err = rsa.VerifyPKCS1v15(signer.Public().(*rsa.PublicKey), crypto.SHA256, hashed[:], signature)
		require.NoError(t, err)
	})

	t.Run("RSA-encrypt", func(t *testing.T) {
		rsaKeyLabel := "rsa" + uuid.NewV7().String()
		key, err := d.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
			Label: rsaKeyLabel,
			Type:  certutil.KeyTypeRSA,
			Size:  1024,
			Usage: cryptoprov.KeyUsageEncrypt,
		})
		require.NoError(t, err)

		keyID, keyLabel, err := d.IdentifyKey(t.Context(), key)
		require.NoError(t, err)
		assert.NotEmpty(t, keyID)
		assert.Equal(t, rsaKeyLabel, keyLabel)

		keyURI, keyBytes, err := d.ExportKey(t.Context(), keyID)
		assert.NoError(t, err)
		assert.NotEmpty(t, keyURI)
		assert.Nil(t, keyBytes)

		pvkURI, err := cryptoprov.ParsePrivateKeyURI(keyURI)
		require.NoError(t, err)
		assert.Equal(t, "SoftHSM", pvkURI.Manufacturer())
		assert.Equal(t, keyID, pvkURI.ID())

		_, pvk, err := cp.LoadPrivateKey(t.Context(), []byte(keyURI))
		require.NoError(t, err)

		message := []byte("To Be Encrypted")

		decryptor, ok := pvk.(crypto.Decrypter)
		assert.True(t, ok, "crypto.Decrypter not supported")

		// SoftHSM2 only implements OAEP with SHA-1/MGF1-SHA1
		encrypted, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, decryptor.Public().(*rsa.PublicKey), message, nil)
		require.NoError(t, err)

		decrypted, err := decryptor.Decrypt(rand.Reader, encrypted, &rsa.OAEPOptions{Hash: crypto.SHA1})
		require.NoError(t, err)
		assert.Equal(t, message, decrypted)
	})

	t.Run("ECDSA", func(t *testing.T) {
		ecdsaKeyLabel := "ecdsa" + uuid.NewV7().String()
		rsa, err := d.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
			Label: ecdsaKeyLabel,
			Type:  certutil.KeyTypeECDSA,
			Size:  256,
		})
		require.NoError(t, err)

		keyID, keyLabel, err := d.IdentifyKey(t.Context(), rsa)
		require.NoError(t, err)
		assert.NotEmpty(t, keyID)
		assert.Equal(t, ecdsaKeyLabel, keyLabel)

		keyURI, keyBytes, err := d.ExportKey(t.Context(), keyID)
		assert.NoError(t, err)
		assert.NotEmpty(t, keyURI)
		assert.Nil(t, keyBytes)

		pvkURI, err := cryptoprov.ParsePrivateKeyURI(keyURI)
		require.NoError(t, err)
		assert.Equal(t, "SoftHSM", pvkURI.Manufacturer())
		assert.Equal(t, keyID, pvkURI.ID())

		_, _, err = cp.LoadPrivateKey(t.Context(), []byte(keyURI))
		require.NoError(t, err)
	})
}

func Test_LoadSigner_P11(t *testing.T) {
	prov := loadP11Provider(t)
	cp, err := cryptoprov.New(prov, nil)
	require.NoError(t, err)

	pvk, err := prov.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
		Label: "",
		Type:  certutil.KeyTypeRSA,
		Size:  1024,
	})
	require.NoError(t, err)

	keyID, _, err := prov.IdentifyKey(t.Context(), pvk)
	require.NoError(t, err)

	uri, _, err := prov.ExportKey(t.Context(), keyID)
	require.NoError(t, err)

	loadedProv, loaded, err := cp.LoadPrivateKey(t.Context(), []byte(uri))
	require.NoError(t, err)
	assert.Same(t, prov, loadedProv)
	signSHA1(t, loaded)

	_, _, err = cp.LoadPrivateKey(t.Context(), []byte("pkcs11:manufacturer=SoftHSM;model="+prov.Model()+";id=123;type=private;serial=123"))
	require.Error(t, err)
	assert.True(t, strings.HasPrefix(err.Error(), "unable to get key: 123"), err.Error())
}
