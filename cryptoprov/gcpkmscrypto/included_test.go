//go:build !xpki_without_gcp

package gcpkmscrypto_test

import (
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/stretchr/testify/assert"
)

// TestIncluded checks that a build without xpki_without_gcp has the
// provider.
func TestIncluded(t *testing.T) {
	t.Parallel()
	assert.Empty(t, gcpkmscrypto.ExcludedReason())
}
