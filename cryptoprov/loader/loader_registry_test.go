package loader_test

import (
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// registryVendor is a name that the tests register in a registry of their own
// only, so nothing has to unregister it.
const registryVendor = "xpki-loader-test-registry"

func TestRegisterPKCS11With(t *testing.T) {
	t.Parallel()

	r, other := cryptoprov.NewRegistry(), cryptoprov.NewRegistry()
	require.NoError(t, loader.RegisterPKCS11With(r, registryVendor, softHSM))
	require.NoError(t, loader.RegisterPKCS11With(r, registryVendor), "a name that is registered keeps its loader")
	assert.Contains(t, r.Registered(), registryVendor)
	assert.NotContains(t, other.Registered(), registryVendor)
	assert.NotContains(t, cryptoprov.Registered(), registryVendor)

	// an invalid name registers nothing
	err := loader.RegisterPKCS11With(other, registryVendor, "AWSKMS")
	assert.EqualError(t, err, "manufacturer AWSKMS is not a PKCS#11 provider")
	assert.NotContains(t, other.Registered(), registryVendor)

	assert.EqualError(t, loader.RegisterPKCS11With(nil, registryVendor), "loader registry is nil")
}

// TestFromConfigWith checks that the vendor names of the configuration are
// registered in the given registry only, and that its loaders load the
// providers.
func TestFromConfigWith(t *testing.T) {
	t.Parallel()

	r := cryptoprov.NewRegistry()
	crypto, err := loader.FromConfigWith(r, &loader.CryptoConfig{
		Default:             "inmem",
		PKCS11Manufacturers: []string{registryVendor},
	})
	require.NoError(t, err)
	assert.Equal(t, inmemcrypto.ProviderName, crypto.Default().Manufacturer())
	assert.Contains(t, r.Registered(), registryVendor)
	assert.NotContains(t, cryptoprov.Registered(), registryVendor)

	// a loader that only this registry has
	const vendor = registryVendor + "-own"
	token := writeFile(t, t.TempDir(), "token.yaml", "manufacturer: "+vendor+"\n")
	cfg := &loader.CryptoConfig{Default: token}
	inmem, err := cryptoprov.LoadProvider("inmem")
	require.NoError(t, err)
	require.NoError(t, r.Register(vendor, func(cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		return inmem, nil
	}))
	crypto, err = loader.FromConfigWith(r, cfg)
	require.NoError(t, err)
	assert.Same(t, inmem, crypto.Default())
	_, err = loader.FromConfig(cfg)
	assert.EqualError(t, err, "provider not registered: "+vendor)

	crypto, err = loader.FromConfigWith(r, nil)
	assert.EqualError(t, err, "crypto config is nil")
	assert.Nil(t, crypto)
	crypto, err = loader.FromConfigWith(nil, cfg)
	assert.EqualError(t, err, "loader registry is nil")
	assert.Nil(t, crypto)
}
