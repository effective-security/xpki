package cryptoprov

// markedError is an error with a sentinel as an additional identity.
type markedError struct {
	err      error
	sentinel error
}

func (e *markedError) Error() string { return e.err.Error() }

// Unwrap returns the marked error, so errors.As still finds its causes.
func (e *markedError) Unwrap() error { return e.err }

// Is reports whether target is the sentinel.
func (e *markedError) Is(target error) bool { return target == e.sentinel }

// MarkError returns err with sentinel as an additional identity:
// errors.Is(result, sentinel) is true, with the standard library as with
// cockroachdb/errors, the message is that of err, and errors.As still finds
// the causes of err. A provider uses it to report a backend error, such as
// the "not found" of a KMS, as ErrKeyNotFound without losing the service
// error. A nil err stays nil.
func MarkError(err, sentinel error) error {
	if err == nil {
		return nil
	}
	return &markedError{
		err:      err,
		sentinel: sentinel,
	}
}

// PKCS11Error is an error with the answer of a PKCS#11 module. errors.As finds
// it in an error of a PKCS#11 provider and its signers, and a caller needs
// neither cgo nor the provider to look for it:
//
//	var refusal cryptoprov.PKCS11Error
//	if errors.As(err, &refusal) && refusal.PKCS11Name() == "CKR_PIN_LOCKED" {
//		// lasts until somebody unlocks the PIN
//	}
//
// Which codes are a refusal that lasts, and which are a failure that may pass,
// is for the caller to decide. An error that is not an answer of the module,
// such as ErrKeyNotFound or the end of a context, has none.
type PKCS11Error interface {
	error
	// PKCS11Code returns the CK_RV value, such as 0xA4.
	PKCS11Code() uint
	// PKCS11Name returns the CKR_ name of the code, such as CKR_PIN_LOCKED. A
	// code without a known name, as one that a vendor defines, is returned in
	// hexadecimal, such as 0x80000001.
	PKCS11Name() string
}
