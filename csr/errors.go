package csr

import (
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
)

// ErrInvalidRequest is what errors.Is reports for an error that the request
// causes and its sender can fix: a CSR that does not parse, a name, a key, an
// extension or a validity that is invalid or that the profile refuses, or a
// profile the issuer does not have. The functions of this package that check
// a request return it, and so do Issuer.Sign, Issuer.Prepare, Issuer.Preview,
// PreviewRoot and NewRoot of the authority package. The error has the message
// of its cause, not the one of ErrInvalidRequest.
//
// A failure of the key, of its provider or of the configuration of the issuer
// never matches it, whatever its message says.
var ErrInvalidRequest = errors.New("the certificate request is invalid or refused")

// invalidRequest returns err as an ErrInvalidRequest with the message of err.
func invalidRequest(err error) error {
	return errors.WithStack(cryptoprov.MarkError(err, ErrInvalidRequest))
}
