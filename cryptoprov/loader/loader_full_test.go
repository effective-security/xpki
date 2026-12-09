//go:build cgo && !xpki_without_pkcs11 && !xpki_without_aws && !xpki_without_gcp

package loader_test

import (
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"github.com/stretchr/testify/assert"
)

// TestProviders_Full checks that a build with cgo and no tag has every
// provider of the module.
func TestProviders_Full(t *testing.T) {
	t.Parallel()
	for _, p := range loader.Providers() {
		assert.True(t, p.Built(), p.Manufacturer)
		assert.Empty(t, p.Excluded, p.Manufacturer)
	}
}
