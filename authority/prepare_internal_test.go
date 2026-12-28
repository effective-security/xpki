package authority

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The issuer of a root signs its own certificate, with the template as the
// parent. Only NewRoot makes such an issuer.
func TestIssuerPrepareSelfSigned(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	issuer := rootIssuer(&Config{
		Profiles: map[string]*CertProfile{
			"ca": {
				Expiry:       csr.Duration(48 * time.Hour),
				Usage:        []string{"cert sign", "crl sign"},
				CAConstraint: CAConstraint{IsCA: true, MaxPathLen: 1},
			},
		},
	}, key, x509.ECDSAWithSHA256)

	prepared, err := issuer.Prepare(csr.SignRequest{
		Request: policyCSR(t, key, nil),
		Profile: "ca",
	})
	require.NoError(t, err)
	root, _, err := prepared.Sign(t.Context())
	require.NoError(t, err)
	assert.Equal(t, prepared.Certificate().RawTBSCertificate, root.RawTBSCertificate)
	require.NoError(t, root.CheckSignatureFrom(root))
}
