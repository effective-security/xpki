//go:build cgo && !xpki_without_pkcs11

package crypto11_test

import (
	"testing"

	"github.com/effective-security/xpki/v2/crypto11"
	"github.com/stretchr/testify/assert"
)

// TestIncluded checks that a build with cgo and without the tag has the
// provider.
func TestIncluded(t *testing.T) {
	t.Parallel()
	assert.Empty(t, crypto11.ExcludedReason())
	assert.Equal(t, "SoftHSM", crypto11.ProviderName)
}
