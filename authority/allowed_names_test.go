package authority

import (
	"cmp"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// commonNames returns the values of every common name of a subject, in its
// order.
func commonNames(subject pkix.Name) []string {
	var names []string
	for _, attr := range subject.Names {
		if attr.Type.Equal(oid.NameCN) {
			names = append(names, attr.Value.(string))
		}
	}
	return names
}

// TestAllowedNames checks AllowedNames against every common name that is
// signed: pkix.Name.CommonName has the last one of a subject only.
func TestAllowedNames(t *testing.T) {
	t.Parallel()

	const (
		good  = "a.good.example"
		good2 = "b.good.example"
		bad   = "a.bad.example"
		// emptyName is the error for a common name without a value
		emptyName = "CommonName does not match allowed list: "
	)
	organization := &csr.X509Subject{Names: []csr.X509Name{{Organization: "org"}}}

	for _, tc := range []struct {
		name string
		// csr has the common names of the CSR
		csr     []any
		subject *csr.X509Subject
		// names is the pattern, or empty for the one of good.example
		names string
		// refused is the end of the error, or empty for a signed request
		refused string
		// signed has the common names of the certificate
		signed []string
	}{
		{name: "one that matches", csr: []any{good}, signed: []string{good}},
		{name: "one that does not", csr: []any{bad}, refused: bad},
		{name: "first does not match", csr: []any{bad, good}, refused: bad},
		{name: "last does not match", csr: []any{good, bad}, refused: bad},
		{name: "middle does not match", csr: []any{good, bad, good2}, refused: bad},
		{name: "two that match", csr: []any{good, good2}, signed: []string{good, good2}},
		{name: "no common name"},
		{name: "no common name with a subject of the request", subject: organization},
		// an empty common name is signed too
		{name: "empty first", csr: []any{"", good}, refused: emptyName},
		{name: "empty last", csr: []any{good, ""}, refused: emptyName},
		{name: "only an empty one", csr: []any{""}, refused: emptyName},
		// the certificate would have only the first common name of the CSR;
		// CommonName has the last one, which has to match all the same
		{name: "first does not match with a subject of the request", csr: []any{bad, good}, subject: organization, refused: bad},
		{name: "last does not match with a subject of the request", csr: []any{good, bad}, subject: organization, refused: bad},
		// the common name of the request replaces those of the CSR
		{name: "replaced", csr: []any{bad, bad}, subject: &csr.X509Subject{CommonName: good}, signed: []string{good}},
		{name: "replaced by one that does not match", csr: []any{good}, subject: &csr.X509Subject{CommonName: bad}, refused: bad},
		// an INTEGER, which pkix.Name.CommonName does not have
		{name: "not a string", csr: []any{123}, names: "^123$", refused: "CommonName is not a string"},
		{name: "not a string next to one that matches", csr: []any{123, good}, refused: "CommonName is not a string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			issuer, entity := ocspTestIssuer(t)
			profile := &CertProfile{
				Expiry:       csr.Duration(time.Hour),
				Usage:        []string{"digital signature"},
				AllowedNames: cmp.Or(tc.names, `^.*\.good\.example$`),
			}
			require.NoError(t, profile.Validate())
			issuer.AddProfile("names", profile)

			subject := pkix.Name{Organization: []string{"csr"}}
			for _, name := range tc.csr {
				subject.ExtraNames = append(subject.ExtraNames, pkix.AttributeTypeAndValue{
					Type:  oid.NameCN,
					Value: name,
				})
			}
			req := csr.SignRequest{
				Profile: "names",
				Request: testCSR(t, entity.PrivateKey, &x509.CertificateRequest{Subject: subject}),
				Subject: tc.subject,
			}

			crt, _, err := issuer.Sign(t.Context(), req)
			preview, previewErr := issuer.Preview(req)
			prepared, prepareErr := issuer.Prepare(req)
			if tc.refused != "" {
				want := tc.refused
				if !strings.HasPrefix(want, "CommonName") {
					want = "CommonName does not match allowed list: " + want
				}
				assertRequestError(t, true, err, want)
				assertRequestError(t, true, previewErr, want)
				assertRequestError(t, true, prepareErr, want)
				return
			}
			require.NoError(t, err)
			require.NoError(t, previewErr)
			require.NoError(t, prepareErr)
			assert.Equal(t, tc.signed, commonNames(crt.Subject))
			assert.Equal(t, tc.signed, commonNames(preview.Subject))
			assert.Equal(t, tc.signed, commonNames(prepared.Certificate().Subject))
		})
	}
}
