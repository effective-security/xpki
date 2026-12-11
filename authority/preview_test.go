package authority_test

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lockedSigner has the public key of a signer and fails the test when it
// is asked to sign.
type lockedSigner struct {
	crypto.Signer
	t *testing.T
}

// Sign fails the test.
func (s *lockedSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	s.t.Error("a preview must not sign")
	return nil, errors.New("locked")
}

// assertPreview checks that got is what was signed as want, but for the
// values each certificate has of its own.
func assertPreview(t *testing.T, want, got *x509.Certificate) {
	t.Helper()
	assert.Empty(t, got.Signature)
	assert.NotEmpty(t, got.SerialNumber)
	assert.NotEqual(t, want.SerialNumber, got.SerialNumber)
	// the minute may end between the two
	assert.WithinDuration(t, want.NotBefore, got.NotBefore, time.Minute)
	assert.WithinDuration(t, want.NotAfter, got.NotAfter, time.Minute)

	w, g := *want, *got
	for _, c := range []*x509.Certificate{&w, &g} {
		c.Raw, c.RawTBSCertificate, c.Signature = nil, nil, nil
		c.SerialNumber = nil
		c.NotBefore, c.NotAfter = time.Time{}, time.Time{}
	}
	assert.Equal(t, w, g)
}

// previewProfiles are the profiles of the tests of a preview.
func previewProfiles(t *testing.T) map[string]*authority.CertProfile {
	t.Helper()
	profiles := map[string]*authority.CertProfile{
		"default": {
			Expiry: csr.Duration(24 * time.Hour),
			Usage:  []string{"digital signature", "server auth"},
		},
		"full": {
			Expiry:            csr.Duration(24 * time.Hour),
			Usage:             []string{"digital signature", "server auth"},
			AllowedExtensions: []csr.OID{{1, 2, 3, 4}, {1, 2, 3, 5}},
			Policies: []csr.CertificatePolicy{
				{ID: csr.OID{2, 23, 140, 1, 2, 1}},
			},
			Extensions: []csr.X509Extension{
				csr.NewExtension(oid.ExtensionTLSFeature, false, &oid.TLSFeatures{oid.TLSFeatureStatusRequest}),
				{ID: csr.OID{1, 2, 3, 4, 5}, Critical: true, Value: "hex:0500"},
			},
		},
		"ca": {
			Expiry:       csr.Duration(48 * time.Hour),
			Usage:        []string{"cert sign", "crl sign"},
			CAConstraint: authority.CAConstraint{IsCA: true, MaxPathLen: 1},
		},
		"names": {
			Expiry:       csr.Duration(time.Hour),
			Usage:        []string{"digital signature"},
			AllowedNames: "^only$",
		},
		// outlives every issuer
		"long": {
			Expiry: csr.Duration(100 * 365 * 24 * time.Hour),
			Usage:  []string{"digital signature"},
		},
	}
	for name, p := range profiles {
		require.NoError(t, p.Validate(), name)
	}
	return profiles
}

func TestIssuerPreview(t *testing.T) {
	t.Parallel()

	for _, key := range []struct {
		algo string
		size int
	}{
		{csr.AlgoRSA, 2048},
		{csr.AlgoECDSA, csr.CurveP256},
		{csr.AlgoECDSA, csr.CurveP384},
		{csr.AlgoMLDSA, csr.MLDSA65},
	} {
		t.Run(csr.SigAlgo(key.algo, key.size).String(), func(t *testing.T) {
			t.Parallel()

			rootPEM, rootKey := newRootWithKey(t, key.algo, key.size)
			newIssuer := func(signer crypto.Signer) *authority.Issuer {
				issuer, err := authority.CreateIssuer(&authority.IssuerConfig{
					Label: "CA",
					AIA: &authority.AIAConfig{
						AiaURL:  "http://ca/cert/${ISSUER_ID}",
						OcspURL: "http://ca/ocsp",
						CrlURL:  "http://ca/crl/:ISSUER_ID",
					},
					Profiles: previewProfiles(t),
				}, rootPEM, nil, nil, signer)
				require.NoError(t, err)
				return issuer
			}
			issuer := newIssuer(rootKey)
			locked := newIssuer(&lockedSigner{Signer: rootKey, t: t})

			der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				Subject: pkix.Name{
					CommonName:   "leaf",
					Organization: []string{"Example"},
				},
				DNSNames: []string{"leaf.example.com"},
				ExtraExtensions: []pkix.Extension{
					{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{5, 0}},
				},
			}, rootKey)
			require.NoError(t, err)
			withExtension := string(pem.EncodeToMemory(&pem.Block{
				Type:  "CERTIFICATE REQUEST",
				Bytes: der,
			}))
			plain := csrFor(t, rootKey)

			for name, req := range map[string]csr.SignRequest{
				"default profile": {
					Request: plain,
				},
				"subject and SAN of the request": {
					Request: plain,
					Profile: "default",
					SAN:     []string{"other.example.com", "10.0.0.1"},
					Subject: &csr.X509Subject{
						CommonName: "other",
					},
				},
				"extensions": {
					Request: withExtension,
					Profile: "full",
					Extensions: []csr.X509Extension{
						{ID: csr.OID{1, 2, 3, 5}, Value: "hex:0500"},
					},
				},
				"CA": {
					Request: plain,
					Profile: "ca",
				},
				"capped validity": {
					Request: plain,
					Profile: "long",
				},
			} {
				crt, _, err := issuer.Sign(t.Context(), req)
				require.NoError(t, err, name)
				preview, err := locked.Preview(req)
				require.NoError(t, err, name)
				assertPreview(t, crt, preview)
				assert.Error(t, preview.CheckSignatureFrom(issuer.Bundle().Cert), name)
			}

			// what is refused, is refused with the same error
			tooEarly := time.Now().Add(-24 * time.Hour)
			for name, req := range map[string]csr.SignRequest{
				"profile":   {Request: plain, Profile: "missing"},
				"CSR":       {Request: "not a CSR"},
				"name":      {Request: plain, Profile: "names"},
				"extension": {Request: withExtension, Profile: "default"},
				"validity":  {Request: plain, NotBefore: tooEarly},
				"SAN":       {Request: plain, SAN: []string{"not valid"}},
			} {
				_, _, err := issuer.Sign(t.Context(), req)
				require.Error(t, err, name)
				preview, perr := locked.Preview(req)
				require.Error(t, perr, name)
				assert.Nil(t, preview, name)
				if name != "validity" {
					assert.EqualError(t, perr, err.Error(), name)
				}
			}
		})
	}
}

func TestPreviewRoot(t *testing.T) {
	t.Parallel()

	cfg := &authority.Config{
		Profiles: previewProfiles(t),
	}
	newRequest := func(algo string, size int) *csr.CertificateRequest {
		return &csr.CertificateRequest{
			CommonName: "[TEST] Root",
			Names: []csr.X509Name{
				{
					Country:      "US",
					Organization: "Example",
				},
			},
			SAN:        []string{"root.example.com"},
			KeyRequest: csr.NewKeyRequest(nil, "root", algo, size, csr.SigningKey),
		}
	}

	for _, key := range []struct {
		algo string
		size int
	}{
		{"rsa", 2048},
		{" RSA ", 4096},
		{"ecdsa", csr.CurveP256},
		{"ECDSA", csr.CurveP521},
		{"mldsa", csr.MLDSA44},
		{"ML-DSA", csr.MLDSA87},
	} {
		t.Run(csr.SigAlgo(key.algo, key.size).String(), func(t *testing.T) {
			t.Parallel()

			preview, err := authority.PreviewRoot("ca", cfg, newRequest(key.algo, key.size))
			require.NoError(t, err)

			certPEM, _, _, err := authority.NewRoot(t.Context(), "ca", cfg, inmemcrypto.NewProvider(), newRequest(key.algo, key.size))
			require.NoError(t, err)
			root, err := certutil.ParseFromPEM(certPEM)
			require.NoError(t, err)

			wantKey, err := certutil.NewKeyInfo(root.PublicKey)
			require.NoError(t, err)
			gotKey, err := certutil.NewKeyInfo(preview.PublicKey)
			require.NoError(t, err)
			assert.Equal(t, wantKey.Type, gotKey.Type)
			assert.Equal(t, wantKey.KeySize, gotKey.KeySize)
			assert.Equal(t, root.SignatureAlgorithm, preview.SignatureAlgorithm)
			assert.Len(t, preview.SubjectKeyId, len(root.SubjectKeyId))

			// the key and its identifier are of a key that is not made yet
			require.Len(t, preview.Extensions, len(root.Extensions))
			for i, ext := range root.Extensions {
				got := preview.Extensions[i]
				assert.Equal(t, ext.Id, got.Id)
				assert.Equal(t, ext.Critical, got.Critical)
				if !ext.Id.Equal(oid.ExtensionSubjectKeyID) && !ext.Id.Equal(oid.ExtensionAuthorityKeyID) {
					assert.Equal(t, ext.Value, got.Value, ext.Id.String())
				}
			}
			for _, crt := range []*x509.Certificate{root, preview} {
				crt.PublicKey, crt.RawSubjectPublicKeyInfo = nil, nil
				crt.SubjectKeyId, crt.AuthorityKeyId = nil, nil
				crt.Extensions = nil
			}
			assertPreview(t, root, preview)
		})
	}

	ecdsaRequest := newRequest("ECDSA", csr.CurveP256)
	t.Run("nil", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			cfg *authority.Config
			req *csr.CertificateRequest
			err string
		}{
			{cfg: cfg, err: "invalid request: not provided"},
			{req: ecdsaRequest, err: "invalid configuration: not provided"},
		} {
			crt, err := authority.PreviewRoot("ca", tc.cfg, tc.req)
			assert.EqualError(t, err, tc.err)
			assert.Nil(t, crt)

			certPEM, csrPEM, key, err := authority.NewRoot(t.Context(), "ca", tc.cfg, inmemcrypto.NewProvider(), tc.req)
			assert.EqualError(t, err, tc.err)
			assert.Nil(t, certPEM)
			assert.Nil(t, csrPEM)
			assert.Nil(t, key)
		}
	})
	for _, tc := range []struct {
		name    string
		profile string
		cfg     *authority.Config
		req     func(*csr.CertificateRequest)
		err     string
	}{
		{name: "profile", profile: "missing", err: "sign request: unsupported profile: missing"},
		{name: "not a CA", profile: "default", err: "sign request: CA template is not specified"},
		{name: "name", profile: "names", err: "sign request: CommonName does not match allowed list: [TEST] Root"},
		{
			name:    "configuration",
			profile: "ca",
			cfg: &authority.Config{
				Profiles: map[string]*authority.CertProfile{
					"ca": {},
				},
			},
			err: "invalid configuration: invalid ca profile: no expiry set",
		},
		{
			name:    "subject",
			profile: "ca",
			req: func(r *csr.CertificateRequest) {
				r.CommonName, r.Names = "", []csr.X509Name{{}}
			},
			err: "invalid request: empty name",
		},
		{
			name:    "no key",
			profile: "ca",
			req: func(r *csr.CertificateRequest) {
				r.KeyRequest = nil
			},
			err: "invalid key request",
		},
		{
			name:    "key size",
			profile: "ca",
			req: func(r *csr.CertificateRequest) {
				r.KeyRequest = csr.NewKeyRequest(nil, "", "RSA", 1024, csr.SigningKey)
			},
			err: "invalid key request: validate RSA key: RSA key is too weak: 1024",
		},
		{
			name:    "extension",
			profile: "ca",
			req: func(r *csr.CertificateRequest) {
				r.Extensions = []csr.X509Extension{{ID: csr.OID{1, 2, 3}}}
			},
			err: "process request: invalid extensions: extension 1.2.3: value or content is required",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := *ecdsaRequest
			if tc.req != nil {
				tc.req(&req)
			}
			c := tc.cfg
			if c == nil {
				c = cfg
			}
			crt, err := authority.PreviewRoot(tc.profile, c, &req)
			assert.EqualError(t, err, tc.err)
			assert.Nil(t, crt)
		})
	}
}
