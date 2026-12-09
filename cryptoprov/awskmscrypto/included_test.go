//go:build !xpki_without_aws

package awskmscrypto_test

import (
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/stretchr/testify/assert"
)

// TestIncluded checks that a build without xpki_without_aws has the
// provider.
func TestIncluded(t *testing.T) {
	t.Parallel()
	assert.Empty(t, awskmscrypto.ExcludedReason())
}
