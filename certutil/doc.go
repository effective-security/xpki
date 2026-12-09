// Package certutil provides utilities to work with certificates.
//
// A Bundler builds and verifies certificate chains. It trusts only the roots
// it is given, plus the platform trust store when WithSystemRoots(true) is
// set; without trust roots it defaults to Force, which checks signatures
// only. AIA downloads (WithAIA) are bounded by the WithHTTPClient timeout
// and the context given to BundleContext. One Bundler can be shared by
// goroutines; intermediates it learns over AIA are reused by later calls:
//
//	b, err := certutil.NewBundler(nil, intermediates,
//		certutil.WithSystemRoots(true),
//		certutil.WithAIA(true),
//	)
//	if err != nil {
//		return err
//	}
//	chain, err := b.BundleContext(ctx, []*x509.Certificate{leaf}, nil)
//
// CheckOCSP and CheckCRL ask the OCSP responder or the CRL distribution
// point of a certificate for its revocation status and verify the answer
// against the issuer; FetchCRL downloads and parses a CRL. They take a
// context and an HTTP client, and bound the time and the size of a
// response:
//
//	status, der, err := certutil.CheckOCSP(ctx, client, leaf, issuer, leaf.OCSPServer[0])
//	if err == nil && status == ocsp.Revoked {
//		// ...
//	}
package certutil
