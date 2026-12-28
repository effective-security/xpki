package authority_test

import (
	"context"
	"crypto/x509"

	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/csr"
)

// The sample of doc.go: a certificate that cannot be stored is not signed.
func ExampleIssuer_Prepare() {
	issue := func(ctx context.Context, issuer *authority.Issuer, req csr.SignRequest, check func(*x509.Certificate) error) ([]byte, error) {
		prepared, err := issuer.Prepare(req)
		if err != nil {
			return nil, err
		}
		if err := check(prepared.Certificate()); err != nil {
			return nil, err
		}
		_, certPEM, err := prepared.Sign(ctx)
		return certPEM, err
	}
	_ = issue
}
