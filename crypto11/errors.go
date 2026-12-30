//go:build cgo && !xpki_without_pkcs11

package crypto11

import (
	"fmt"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	pkcs11 "github.com/miekg/pkcs11"
)

// unnamedErrors are the standard codes that the message of a pkcs11.Error has no
// name for. miekg/pkcs11 does not define those of PKCS#11 v3; their values are the
// ones of pkcs11t.h of PKCS#11 v3.2.
var unnamedErrors = map[pkcs11.Error]string{
	pkcs11.CKR_ACTION_PROHIBITED:       "CKR_ACTION_PROHIBITED",
	pkcs11.CKR_CURVE_NOT_SUPPORTED:     "CKR_CURVE_NOT_SUPPORTED",
	pkcs11.CKR_EXCEEDED_MAX_ITERATIONS: "CKR_EXCEEDED_MAX_ITERATIONS",
	pkcs11.CKR_FIPS_SELF_TEST_FAILED:   "CKR_FIPS_SELF_TEST_FAILED",
	pkcs11.CKR_LIBRARY_LOAD_FAILED:     "CKR_LIBRARY_LOAD_FAILED",
	pkcs11.CKR_PIN_TOO_WEAK:            "CKR_PIN_TOO_WEAK",
	pkcs11.CKR_PUBLIC_KEY_INVALID:      "CKR_PUBLIC_KEY_INVALID",

	0x042: "CKR_AEAD_DECRYPT_FAILED",
	0x201: "CKR_TOKEN_RESOURCE_EXCEEDED",
	0x202: "CKR_OPERATION_CANCEL_FAILED",
	0x203: "CKR_KEY_EXHAUSTED",
	0x204: "CKR_PENDING",
	0x205: "CKR_SESSION_ASYNC_NOT_SUPPORTED",
	0x206: "CKR_SEED_RANDOM_REQUIRED",
	0x207: "CKR_OPERATION_NOT_VALIDATED",
	0x208: "CKR_TOKEN_NOT_INITIALIZED",
	0x209: "CKR_PARAMETER_SET_NOT_SUPPORTED",
}

// moduleError is an error that wraps a pkcs11.Error, as a
// cryptoprov.PKCS11Error: a caller that is also built without cgo can not name
// the type of the wrapped one. It has the message and the causes of err.
type moduleError struct {
	err  error
	code pkcs11.Error
}

var _ cryptoprov.PKCS11Error = (*moduleError)(nil)

func (e *moduleError) Error() string { return e.err.Error() }
func (e *moduleError) Unwrap() error { return e.err }

// Format prints the details of err for %+v.
func (e *moduleError) Format(s fmt.State, verb rune) { errors.FormatError(e, s, verb) }

// PKCS11Code returns the CK_RV value.
func (e *moduleError) PKCS11Code() uint { return uint(e.code) }

// PKCS11Name returns the CKR_ name, or the code in hexadecimal when it has none
// here.
func (e *moduleError) PKCS11Name() string {
	// "pkcs11: 0xA4: CKR_PIN_LOCKED"; the table of the names is not exported
	msg := e.code.Error()
	if i := strings.Index(msg, "CKR_"); i >= 0 {
		return msg[i:]
	}
	if name, ok := unnamedErrors[e.code]; ok {
		return name
	}
	return fmt.Sprintf("0x%X", uint(e.code))
}

// moduleAnswer returns err as a cryptoprov.PKCS11Error when it wraps a
// pkcs11.Error, the first one of joined errors, and any other error as it is.
// Each exported operation of this package returns its errors through it, most
// of them by withSessionCtx.
func moduleAnswer(err error) error {
	var code pkcs11.Error
	if err == nil || !errors.As(err, &code) {
		return err
	}
	// joined errors may have several answers, and only a later one marked
	var known cryptoprov.PKCS11Error
	if errors.As(err, &known) && known.PKCS11Code() == uint(code) {
		return err
	}
	return &moduleError{
		err:  err,
		code: code,
	}
}
