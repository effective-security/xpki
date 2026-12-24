package authority

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
)

// refused returns err as an error the request causes: csr.ErrInvalidRequest
// for errors.Is, with the message of err. Only the code that knows where a
// value came from can tell, since the same check applies to one of the
// request and to one of the profile.
func refused(err error) error {
	return errors.WithStack(cryptoprov.MarkError(err, csr.ErrInvalidRequest))
}

// notRequested returns err as no error of a request, with its message: the
// issuer itself made the request that was refused, or the value is of its
// configuration. An error that is not csr.ErrInvalidRequest is unchanged.
//
// Only the message of a refused request is kept: errors.Handled hides every
// cause from errors.Is and errors.As, not csr.ErrInvalidRequest alone. No cause
// is lost that a caller could act on, since a failure of a key, a provider or a
// context is never csr.ErrInvalidRequest and passes unchanged.
func notRequested(err error) error {
	if errors.Is(err, csr.ErrInvalidRequest) {
		return errors.Handled(err)
	}
	return err
}

// ownsExtension reports whether the extension of a template with the
// identifier is the one of the profile, whatever the request has.
func (p *CertProfile) ownsExtension(id asn1.ObjectIdentifier) bool {
	switch {
	case p.FindExtension(id) != nil:
		return true
	case id.Equal(oid.ExtensionCertificatePolicies):
		return len(p.Policies) > 0
	case id.Equal(oid.OCSPNoCheck):
		return p.OCSPNoCheck
	}
	return false
}

// extensionError returns the error of an extension of a template: the
// request causes it unless the profile owns the extension.
func (p *CertProfile) extensionError(id asn1.ObjectIdentifier, err error) error {
	if p.ownsExtension(id) {
		return err
	}
	return refused(err)
}

// createError returns err, the error of creating the certificate of template
// under parent or of reading it back, as one of the request when the request
// causes it. The errors of parentOf are not for it: they say whose they are.
//
// crypto/x509 does not tell a value it cannot encode or parse from a key that
// does not sign, so the certificate is made again without the key: the request
// causes the error when that fails, and works without the values of the
// request. When the issuer or the profile is at fault too, the error is not the
// request's: a client that corrects the request still gets no certificate.
func (ca *Issuer) createError(err error, template, parent *x509.Certificate, profile *CertProfile) error {
	if _, unsignedErr := ca.unsigned(template, parent); unsignedErr == nil {
		// only the key is left
		return err
	}

	own := *template
	own.Subject = pkix.Name{}
	own.DNSNames, own.EmailAddresses, own.IPAddresses, own.URIs = nil, nil, nil, nil
	own.ExtraExtensions = nil
	for _, ext := range template.ExtraExtensions {
		if profile.ownsExtension(ext.Id) {
			own.ExtraExtensions = append(own.ExtraExtensions, ext)
		}
	}
	if parent == template {
		// self-signed
		parent = &own
	}
	if _, ownErr := ca.unsigned(&own, parent); ownErr != nil {
		return err
	}
	return refused(err)
}
