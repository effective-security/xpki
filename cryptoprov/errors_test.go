package cryptoprov_test

import (
	stderrors "errors"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lockedPIN is a PKCS11Error of a provider that needs no cgo.
type lockedPIN struct{}

func (lockedPIN) Error() string      { return "locked" }
func (lockedPIN) PKCS11Code() uint   { return 0xA4 }
func (lockedPIN) PKCS11Name() string { return "CKR_PIN_LOCKED" }

// TestPKCS11Error looks for the answer of a module in the errors a provider
// returns, in a build that may have no PKCS#11 provider.
func TestPKCS11Error(t *testing.T) {
	t.Parallel()

	err := cryptoprov.MarkError(errors.WithMessage(errors.WithStack(lockedPIN{}), "login"), cryptoprov.ErrKeyNotFound)
	for name, as := range map[string]func(error, any) bool{
		"cockroachdb": errors.As,
		"standard":    stderrors.As,
	} {
		var answer cryptoprov.PKCS11Error
		require.True(t, as(err, &answer), name)
		assert.Equal(t, uint(0xA4), answer.PKCS11Code(), name)
		assert.Equal(t, "CKR_PIN_LOCKED", answer.PKCS11Name(), name)

		answer = nil
		assert.False(t, as(errors.WithStack(cryptoprov.ErrKeyNotFound), &answer), name)
	}
}
