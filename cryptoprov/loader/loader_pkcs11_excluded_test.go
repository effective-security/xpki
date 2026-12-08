//go:build !cgo || xpki_without_pkcs11

package loader_test

import (
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLoad_PKCS11Excluded lists a PKCS#11 manufacturer in a build without
// the PKCS#11 provider: the name is registered with the stub loader, and a
// token of that manufacturer fails with ErrProviderExcluded, named by the
// manufacturer of its configuration.
func TestLoad_PKCS11Excluded(t *testing.T) {
	t.Parallel()
	const vendor = "xpki-loader-test-excluded-hsm"
	dir := t.TempDir()
	writeFile(t, dir, "hsm.yaml", "manufacturer: "+vendor+"\n"+
		"path: /usr/lib/softhsm/libsofthsm2.so\n"+
		"token_label: excluded\n")
	path := writeFile(t, dir, "crypto.yaml", "default: hsm.yaml\n"+
		"pkcs11_manufacturers: ["+vendor+"]\n")

	crypto, err := loader.Load(path)
	unregisterAtCleanup(t, vendor)
	require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.ErrorContains(t, err, ": "+vendor+": ")
	assert.Nil(t, crypto)
	assert.Contains(t, cryptoprov.Registered(), vendor)
}
