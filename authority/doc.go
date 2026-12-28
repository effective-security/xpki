// Package authority implements an in-process Certification Authority.
//
// LoadConfig reads issuers and certificate profiles from YAML, JSON or TOML
// (ParseConfig reads them from content that is in memory), NewAuthority builds Issuer objects whose signers come from cryptoprov and
// whose chains are verified with certutil, and Issuer.Sign issues X.509
// certificates from PEM CSRs according to a named profile. Issuers also sign
// OCSP responses (directly or through a delegated responder) and NewRoot
// bootstraps a self-signed root. Issuer.Preview and PreviewRoot return the
// certificate that Sign and NewRoot would make, without a signature.
//
// Issuer.Prepare is for an application that checks a certificate before it is
// signed: the one it returns is the one that is signed, once and within
// MaxPreparedAge.
//
//	prepared, err := issuer.Prepare(req)
//	if err != nil {
//		return nil, err
//	}
//	if err := check(prepared.Certificate()); err != nil {
//		return nil, err
//	}
//	_, certPEM, err := prepared.Sign(ctx)
//
// An error that the request causes, and its sender can fix, is
// csr.ErrInvalidRequest; one of the CA key, of its provider or of the
// configuration is not:
//
//	crt, certPEM, err := issuer.Sign(ctx, req)
//	if errors.Is(err, csr.ErrInvalidRequest) {
//		return badRequest(err.Error())
//	}
//	if err != nil {
//		return internalError(err)
//	}
//
// These errors name the profile. An application that registers its profiles
// under internal names sets CertProfile.DisplayName to the one its clients
// know.
package authority
