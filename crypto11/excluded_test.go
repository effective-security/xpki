//go:build !cgo || xpki_without_pkcs11

package crypto11_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/xpki/v2/crypto11"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	// registers the in-memory loader, the default provider of a Load below
	_ "github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
)

const (
	// softHSM is the manufacturer name the package registers.
	softHSM = "SoftHSM"
	// otherHSM is a name an application registers the loader under. The
	// registry is process-global, so the name is the test's own.
	otherHSM = "xpki-excluded-test-hsm"
	// excludedSuffix ends the error of every load in a build without PKCS#11.
	excludedSuffix = ": " + wantReason + ": provider is excluded from this build"
)

// tokenConfig writes a token config of the manufacturer; the module path is
// never opened.
func tokenConfig(t *testing.T, manufacturer string) string {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "token.yaml")
	body := "manufacturer: " + manufacturer + "\n" +
		"path: /usr/lib/softhsm/libsofthsm2.so\n" +
		"token_label: excluded\n"
	require.NoError(t, os.WriteFile(cfg, []byte(body), 0600))
	return cfg
}

// TestExcluded checks the stub the package is with xpki_without_pkcs11 or
// without cgo: the loader stays registered and fails with
// cryptoprov.ErrProviderExcluded, with the reason of this build.
func TestExcluded(t *testing.T) {
	assert.Contains(t, cryptoprov.Registered(), softHSM)
	assert.Equal(t, softHSM, crypto11.ProviderName)
	assert.Equal(t, wantReason, crypto11.ExcludedReason())

	prov, err := crypto11.LoadProvider(nil)
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, softHSM+excludedSuffix)
	assert.Nil(t, prov)

	cfg := tokenConfig(t, softHSM)
	prov, err = cryptoprov.LoadProvider(cfg)
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, softHSM+excludedSuffix)
	assert.Nil(t, prov)

	// as the default provider and as an additional one
	c, err := cryptoprov.Load(cfg, nil)
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.Nil(t, c)

	c, err = cryptoprov.Load("inmem", []string{cfg})
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.Nil(t, c)

	// an application loads tokens of other manufacturers with the same
	// loader; the error names the manufacturer of the configuration
	require.NoError(t, cryptoprov.Register(otherHSM, crypto11.LoadProvider))
	t.Cleanup(func() {
		_, err := cryptoprov.Unregister(otherHSM)
		assert.NoError(t, err)
	})
	prov, err = cryptoprov.LoadProvider(tokenConfig(t, otherHSM))
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, otherHSM+excludedSuffix)
	assert.Nil(t, prov)

	// the tokens of a module are not listed: no module is loaded
	const module = "/usr/lib/softhsm/libsofthsm2.so"
	tokens, err := crypto11.ListModuleTokens(t.Context(), module)
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, "PKCS#11 module "+module+excludedSuffix)
	assert.Nil(t, tokens)
}
