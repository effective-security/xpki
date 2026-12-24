package csr_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/url"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errBackend has the words of a refused request and is not one.
var errBackend = errors.New("invalid CSR: not allowed by the key provider")

// brokenSigner is a key whose provider fails.
type brokenSigner struct {
	crypto.Signer
}

// Sign fails.
func (brokenSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errBackend
}

// brokenProvider is a provider that makes no key.
type brokenProvider struct {
	cryptoprov.Provider
}

// GenerateKey fails.
func (brokenProvider) GenerateKey(context.Context, *cryptoprov.GenerateKeyRequest) (crypto.PrivateKey, error) {
	return nil, errBackend
}

func TestErrInvalidRequest(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	require.NoError(t, err)
	der[len(der)-1] ^= 1

	sign := func(req csr.CertificateRequest) error {
		_, err := csr.NewProvider(nil).SignRequest(t.Context(), key, &req)
		return err
	}
	generate := func(prov cryptoprov.Provider, req *csr.CertificateRequest) error {
		_, _, _, err := csr.NewProvider(prov).GenerateKeyAndRequest(t.Context(), req)
		return err
	}
	parse := func(data []byte) error {
		_, err := csr.ParsePEM(data)
		return err
	}
	_, sanErr := csr.ParseSAN([]string{"a..b"})

	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"PEM", parse([]byte("text")), "unable to parse PEM"},
		{"PEM type", parse(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE"})), "unsupported type in PEM: CERTIFICATE"},
		{"DER", parse(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST"})), "failed to parse"},
		{"signature", parse(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), "key mismatch"},
		{"SAN", sanErr, `invalid SAN "a..b": empty DNS label`},
		{"classified SAN", (&csr.SAN{URIs: []*url.URL{{}}}).Validate(), `invalid SAN "": URI has no scheme`},
		{"applied SAN", csr.ApplySAN(&x509.Certificate{}, []string{""}), `invalid SAN "": empty name`},
		{"empty name", (&csr.CertificateRequest{Names: []csr.X509Name{{}}}).Validate(), "empty name"},
		{"key size", csr.NewKeyRequest(nil, "", "RSA", 1024, csr.SigningKey).Validate(), "validate RSA key: RSA key is too weak: 1024"},
		{"no key request", generate(inmemcrypto.NewProvider(), &csr.CertificateRequest{}), "invalid key request"},
		{"key algorithm", generate(inmemcrypto.NewProvider(), &csr.CertificateRequest{
			KeyRequest: csr.NewKeyRequest(nil, "", "DSA", 1024, csr.SigningKey),
		}), "generate key: invalid algorithm: DSA"},
		{"SAN of a request", sign(csr.CertificateRequest{SAN: []string{""}}), `invalid SAN "": empty name`},
		{"extension", sign(csr.CertificateRequest{
			Extensions: []csr.X509Extension{{ID: csr.OID{1, 2, 3}}},
		}), "invalid extensions: extension 1.2.3: value or content is required"},
		{"extension identifier", sign(csr.CertificateRequest{
			Extensions: []csr.X509Extension{{ID: csr.OID{9, 99}, Value: "hex:0500"}},
		}), "create CSR"},
		{"subject encoding", sign(csr.CertificateRequest{CommonName: "\xff"}), "create CSR"},
	} {
		assert.ErrorIs(t, tc.err, csr.ErrInvalidRequest, tc.name)
		assert.True(t, errors.Is(tc.err, csr.ErrInvalidRequest), tc.name)
		assert.ErrorContains(t, tc.err, tc.want, tc.name)
		assert.NotContains(t, tc.err.Error(), csr.ErrInvalidRequest.Error(), tc.name)
	}

	_, signErr := csr.NewProvider(nil).SignRequest(t.Context(), brokenSigner{key}, &csr.CertificateRequest{CommonName: "leaf"})
	_, valueErr := csr.X509Extension{ID: csr.OID{1, 2, 3}}.GetValue()
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"signer", signErr},
		{"key generation", generate(brokenProvider{inmemcrypto.NewProvider()}, &csr.CertificateRequest{
			KeyRequest: csr.NewKeyRequest(nil, "", "ECDSA", 256, csr.SigningKey),
		})},
		// the extension may be the one of a profile
		{"extension value", valueErr},
		{"no template", csr.ApplySAN(nil, []string{"a"})},
		{"same words", errBackend},
	} {
		require.Error(t, tc.err, tc.name)
		assert.NotErrorIs(t, tc.err, csr.ErrInvalidRequest, tc.name)
		assert.False(t, errors.Is(tc.err, csr.ErrInvalidRequest), tc.name)
	}
	assert.ErrorIs(t, signErr, errBackend)
}
