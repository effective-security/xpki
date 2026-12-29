//go:build cgo && !xpki_without_pkcs11

package loader_test

import (
	"encoding/json"
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"github.com/effective-security/xpki/v2/internal/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// vendorHSM is the manufacturer name under which TestLoad_SoftHSM loads the
// SoftHSM token, as an application loads the token of an HSM vendor. The
// loader registry is process-global, so the name is the test's own.
const vendorHSM = "xpki-loader-test-vendor-hsm"

// closeProviders closes the providers of crypto that implement Close() error,
// such as a PKCS#11 library.
func closeProviders(t *testing.T, crypto *cryptoprov.Crypto) {
	t.Helper()
	for _, p := range crypto.Providers() {
		if closer, ok := p.(interface{ Close() error }); ok {
			assert.NoError(t, closer.Close())
		}
	}
}

// TestLoad_SoftHSM loads the SoftHSM token of `make hsmconfig` twice from
// one configuration in a temporary directory: as the default provider under
// a vendor name that only pkcs11_manufacturers registers, from a token
// config next to the configuration, and under its own name "SoftHSM" from
// the absolute path of the fixture; the in-memory provider comes last.
func TestLoad_SoftHSM(t *testing.T) {
	softHSMConfig := testenv.RequireSoftHSM(t)
	tc, err := cryptoprov.LoadTokenConfig(softHSMConfig)
	require.NoError(t, err)

	// the token config of the fixture under the vendor name; the PIN is the
	// one LoadTokenConfig read, so a relative pin file needs no resolving
	token, err := json.Marshal(map[string]string{
		"Manufacturer": vendorHSM,
		"Model":        tc.Model(),
		"Path":         tc.Path(),
		"TokenSerial":  tc.TokenSerial(),
		"TokenLabel":   tc.TokenLabel(),
		"Pin":          tc.Pin(),
		"Attributes":   tc.Attributes(),
	})
	require.NoError(t, err)
	dir := t.TempDir()
	vendorConfig := writeFile(t, dir, "vendor-hsm.json", string(token))
	path := writeFile(t, dir, "crypto.yaml", "default: vendor-hsm.json\n"+
		"providers:\n"+
		"  - "+softHSMConfig+"\n"+
		"  - inmem\n"+
		"pkcs11_manufacturers:\n"+
		"  - "+vendorHSM+"\n"+
		"  - "+softHSM+"\n")

	// before the configuration registers the vendor, its token has no loader
	_, err = cryptoprov.LoadProvider(vendorConfig)
	require.EqualError(t, err, "provider not registered: "+vendorHSM)

	crypto, err := loader.Load(path)
	unregisterAtCleanup(t, vendorHSM)
	require.NoError(t, err)
	t.Cleanup(func() { closeProviders(t, crypto) })

	type description struct {
		manufacturer string
		typ          cryptoprov.ProviderType
		region       string
	}
	var listed []description
	for _, p := range crypto.Providers() {
		listed = append(listed, description{
			manufacturer: p.Manufacturer(),
			typ:          p.Type(),
			region:       p.Region(),
		})
	}
	assert.Equal(t, []description{
		{manufacturer: vendorHSM, typ: cryptoprov.ProviderTypePKCS11, region: cryptoprov.RegionLocal},
		{manufacturer: softHSM, typ: cryptoprov.ProviderTypePKCS11, region: cryptoprov.RegionLocal},
		{manufacturer: inmemcrypto.ProviderName, typ: cryptoprov.ProviderTypeInMemory, region: cryptoprov.RegionLocal},
	}, listed)

	// both PKCS#11 providers are logged in to the token of the fixture
	for _, manufacturer := range []string{vendorHSM, softHSM} {
		p, err := crypto.ByManufacturer(manufacturer, tc.Model())
		require.NoError(t, err)
		tm, ok := p.(cryptoprov.TokenManager)
		require.True(t, ok)
		tokens, err := tm.ListTokens(t.Context())
		require.NoError(t, err)
		var current []string
		for _, token := range tokens {
			if token.Current {
				current = append(current, token.Label)
			}
		}
		assert.Equal(t, []string{tc.TokenLabel()}, current, manufacturer)
	}
}

// TestFromConfigWith_SoftHSM loads the SoftHSM token under a vendor name that
// only the registry of the test has.
func TestFromConfigWith_SoftHSM(t *testing.T) {
	tc, err := cryptoprov.LoadTokenConfig(testenv.RequireSoftHSM(t))
	require.NoError(t, err)

	const vendor = registryVendor + "-hsm"
	token, err := json.Marshal(map[string]string{
		"Manufacturer": vendor,
		"Path":         tc.Path(),
		"TokenSerial":  tc.TokenSerial(),
		"TokenLabel":   tc.TokenLabel(),
		"Pin":          tc.Pin(),
	})
	require.NoError(t, err)
	cfg := &loader.CryptoConfig{
		Default:             writeFile(t, t.TempDir(), "vendor-hsm.json", string(token)),
		PKCS11Manufacturers: []string{vendor},
	}

	crypto, err := loader.FromConfigWith(cryptoprov.NewRegistry(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { closeProviders(t, crypto) })
	assert.Equal(t, vendor, crypto.Default().Manufacturer())
	assert.Equal(t, cryptoprov.ProviderTypePKCS11, crypto.Default().Type())

	assert.NotContains(t, cryptoprov.Registered(), vendor)
	_, err = cryptoprov.LoadProvider(cfg.Default)
	assert.EqualError(t, err, "provider not registered: "+vendor)
}
