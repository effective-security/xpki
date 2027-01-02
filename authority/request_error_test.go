package authority

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// badDER is a NULL, which is no value of the extensions it is given to.
	badDER = "hex:0500"
	// requestErrorProfile is the registered name of the profile of the tests.
	requestErrorProfile = "1006@1794204553931"
)

// testCSR returns the PEM of a request signed by key.
func testCSR(t *testing.T, key crypto.Signer, template *x509.CertificateRequest) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: der,
	}))
}

// assertRequestError checks whether err is one the request causes, with the
// errors packages a caller may use.
func assertRequestError(t *testing.T, want bool, err error, msg string) {
	t.Helper()
	require.Error(t, err)
	assert.ErrorContains(t, err, msg)
	assert.Equal(t, want, errors.Is(err, csr.ErrInvalidRequest), err.Error())
	if want {
		assert.ErrorIs(t, err, csr.ErrInvalidRequest)
		assert.NotContains(t, err.Error(), csr.ErrInvalidRequest.Error())
	} else {
		assert.NotErrorIs(t, err, csr.ErrInvalidRequest)
	}
}

// TestRequestErrors has each refusal of a request, and each failure of the
// issuer that reads like one.
func TestRequestErrors(t *testing.T) {
	t.Parallel()

	_, entity := ocspTestIssuer(t)
	pqKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	extensionID := csr.OID{1, 2, 3, 4}

	plain := testCSR(t, entity.PrivateKey, &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "leaf",
		},
	})
	named := testCSR(t, entity.PrivateKey, &x509.CertificateRequest{
		DNSNames:       []string{"leaf.example.com"},
		EmailAddresses: []string{"leaf@example.com"},
		URIs:           []*url.URL{{Scheme: "spiffe", Host: "leaf"}},
	})
	pq := testCSR(t, pqKey, &x509.CertificateRequest{})
	now := time.Now()

	for _, tc := range []struct {
		name string
		// request is whether the request causes the error
		request bool
		profile func(*CertProfile)
		issuer  func(*Issuer)
		req     csr.SignRequest
		want    string
	}{
		{
			name:    "unknown profile",
			request: true,
			req:     csr.SignRequest{Request: plain, Profile: "missing"},
			want:    "unsupported profile: missing",
		},
		{
			name:    "CSR",
			request: true,
			req:     csr.SignRequest{Request: "not a CSR"},
			want:    "failed to parse CSR: unable to parse PEM",
		},
		{
			name:    "key algorithm",
			request: true,
			profile: func(p *CertProfile) { p.AllowedKeyAlgorithms = []string{"rsa"} },
			req:     csr.SignRequest{Request: plain},
			want:    "public key algorithm ECDSA is not allowed by profile " + requestErrorProfile,
		},
		{
			name:    "name of the CSR",
			request: true,
			req: csr.SignRequest{Request: testCSR(t, entity.PrivateKey, &x509.CertificateRequest{
				DNSNames: []string{"a..b"},
			})},
			want: `CSR: invalid SAN "a..b": empty DNS label`,
		},
		{
			name:    "name of the request",
			request: true,
			req:     csr.SignRequest{Request: plain, SAN: []string{"a..b"}},
			want:    `invalid SAN "a..b": empty DNS label`,
		},
		{
			name:    "common name",
			request: true,
			profile: func(p *CertProfile) { p.AllowedNames = "^only$" },
			req:     csr.SignRequest{Request: plain},
			want:    "CommonName does not match allowed list: leaf",
		},
		{
			name:    "DNS name",
			request: true,
			profile: func(p *CertProfile) { p.AllowedDNS = "^only$" },
			req:     csr.SignRequest{Request: named},
			want:    "DNS Name does not match allowed list: leaf.example.com",
		},
		{
			name:    "email",
			request: true,
			profile: func(p *CertProfile) { p.AllowedEmail = "^only$" },
			req:     csr.SignRequest{Request: named},
			want:    "Email does not match allowed list: leaf@example.com",
		},
		{
			name:    "URI",
			request: true,
			profile: func(p *CertProfile) { p.AllowedURI = "^only$" },
			req:     csr.SignRequest{Request: named},
			want:    "URI does not match allowed list: spiffe://leaf",
		},
		{
			name:    "extension of the request",
			request: true,
			profile: func(p *CertProfile) { p.AllowedExtensions = []csr.OID{{1, 2, 3}} },
			req: csr.SignRequest{Request: plain, Extensions: []csr.X509Extension{
				{ID: extensionID, Value: badDER},
			}},
			want: "extension not allowed: 1.2.3.4",
		},
		{
			name:    "extension of the CSR",
			request: true,
			req: csr.SignRequest{Request: testCSR(t, entity.PrivateKey, &x509.CertificateRequest{
				ExtraExtensions: []pkix.Extension{
					{Id: asn1.ObjectIdentifier(extensionID), Value: []byte{5, 0}},
				},
			})},
			want: "extension not allowed: 1.2.3.4",
		},
		{
			name:    "extension without a value",
			request: true,
			req: csr.SignRequest{Request: plain, Extensions: []csr.X509Extension{
				{ID: extensionID},
			}},
			want: "extension 1.2.3.4: value or content is required",
		},
		{
			name:    "extension identifier",
			request: true,
			req: csr.SignRequest{Request: plain, Extensions: []csr.X509Extension{
				{ID: csr.OID{9, 99}, Value: badDER},
			}},
			want: "create certificate",
		},
		{
			name:    "extended key usage of the request",
			request: true,
			req: csr.SignRequest{Request: plain, Extensions: []csr.X509Extension{
				{ID: csr.OID(oid.ExtensionExtendedKeyUsage), Value: badDER},
			}},
			want: "failed to populate template: invalid extended key usage extension",
		},
		{
			name:    "basic constraints of the request",
			request: true,
			req: csr.SignRequest{Request: plain, Extensions: []csr.X509Extension{
				{ID: csr.OID(oid.ExtensionBasicConstraints), Value: badDER},
			}},
			want: "x509: invalid basic constraints",
		},
		{
			name:    "subject encoding",
			request: true,
			req:     csr.SignRequest{Request: plain, Subject: &csr.X509Subject{CommonName: "\xff"}},
			want:    "create certificate",
		},
		{
			name:    "NotBefore too early",
			request: true,
			req:     csr.SignRequest{Request: plain, NotBefore: now.Add(-time.Hour)},
			want:    "is earlier than allowed",
		},
		{
			name:    "NotAfter before NotBefore",
			request: true,
			req:     csr.SignRequest{Request: plain, NotAfter: now.Add(-time.Hour)},
			want:    "invalid validity",
		},
		{
			name:    "validity too long",
			request: true,
			req:     csr.SignRequest{Request: plain, NotAfter: now.Add(2 * time.Hour)},
			want:    "exceeds profile expiry 1h0m0s",
		},
		{
			name:    "NotBefore after the end of the CA",
			request: true,
			req:     csr.SignRequest{Request: plain, NotBefore: entity.Certificate.NotAfter.Add(time.Hour)},
			want:    "is not before issuer NotAfter",
		},
		{
			name:    "key usage of an ML-DSA key",
			request: true,
			profile: func(p *CertProfile) { p.Usage = []string{"key encipherment"} },
			req:     csr.SignRequest{Request: pq},
			want:    "profile " + requestErrorProfile + ": key usage not allowed for an ML-DSA key: key encipherment",
		},
		{
			name:    "key usage extension of the request",
			request: true,
			req: csr.SignRequest{Request: pq, Extensions: []csr.X509Extension{
				{ID: csr.OID(oid.ExtensionKeyUsage), Value: badDER},
			}},
			want: "invalid key usage extension",
		},

		{
			name:    "profile without expiry",
			profile: func(p *CertProfile) { p.Expiry = 0 },
			req:     csr.SignRequest{Request: plain},
			want:    "expiry is not set",
		},
		{
			name:    "profile with a negative expiry",
			profile: func(p *CertProfile) { p.Expiry = csr.Duration(-time.Hour) },
			req:     csr.SignRequest{Request: plain, NotBefore: now},
			want:    "invalid expiry: -1h0m0s",
		},
		{
			name:    "profile without usages",
			profile: func(p *CertProfile) { p.Usage = nil },
			req:     csr.SignRequest{Request: plain},
			want:    "invalid profile: no key usages",
		},
		{
			name: "policies of the profile",
			profile: func(p *CertProfile) {
				p.Policies = []csr.CertificatePolicy{{ID: csr.OID{9}}}
			},
			req:  csr.SignRequest{Request: plain},
			want: "invalid profile policies",
		},
		{
			name: "repeated extension of the profile",
			profile: func(p *CertProfile) {
				p.Extensions = []csr.X509Extension{
					{ID: extensionID, Value: badDER},
					{ID: extensionID, Value: badDER},
				}
			},
			req:  csr.SignRequest{Request: plain},
			want: "duplicate profile extension: 1.2.3.4",
		},
		{
			name: "extension of the profile without a value",
			profile: func(p *CertProfile) {
				p.Extensions = []csr.X509Extension{{ID: extensionID}}
			},
			req:  csr.SignRequest{Request: plain},
			want: "extension 1.2.3.4: value or content is required",
		},
		{
			name: "extended key usage of the profile",
			profile: func(p *CertProfile) {
				p.Extensions = []csr.X509Extension{
					{ID: csr.OID(oid.ExtensionExtendedKeyUsage), Value: badDER},
				}
			},
			// the one of the request is not used
			req: csr.SignRequest{Request: plain, Extensions: []csr.X509Extension{
				{ID: csr.OID(oid.ExtensionExtendedKeyUsage), Value: badDER},
			}},
			want: "invalid extended key usage extension",
		},
		{
			name: "key usage extension of the profile",
			profile: func(p *CertProfile) {
				p.Extensions = []csr.X509Extension{
					{ID: csr.OID(oid.ExtensionKeyUsage), Value: badDER},
				}
			},
			req:  csr.SignRequest{Request: pq},
			want: "invalid key usage extension",
		},
		{
			name: "basic constraints of the profile",
			profile: func(p *CertProfile) {
				p.Extensions = []csr.X509Extension{
					{ID: csr.OID(oid.ExtensionBasicConstraints), Value: badDER},
				}
			},
			// a good extension of the request does not make it the request's
			req: csr.SignRequest{Request: plain, Extensions: []csr.X509Extension{
				{ID: extensionID, Value: badDER},
			}},
			want: "x509: invalid basic constraints",
		},
		{
			name:   "signature algorithm of the issuer",
			issuer: func(ca *Issuer) { ca.sigAlgo = x509.SHA256WithRSA },
			req:    csr.SignRequest{Request: plain},
			want:   "create certificate",
		},
		{
			name: "expired CA",
			issuer: func(ca *Issuer) {
				expired := *ca.bundle.Cert
				expired.NotAfter = now.Add(-time.Hour)
				ca.bundle.Cert = &expired
			},
			req:  csr.SignRequest{Request: plain, NotBefore: now},
			want: "is not before issuer NotAfter",
		},

		// the request is not valid either, but another one fails as well
		{
			name: "expired CA and subject encoding",
			issuer: func(ca *Issuer) {
				expired := *ca.bundle.Cert
				expired.NotAfter = now.Add(-time.Hour)
				ca.bundle.Cert = &expired
			},
			req:  csr.SignRequest{Request: plain, Subject: &csr.X509Subject{CommonName: "\xff"}},
			want: "is not before issuer NotAfter",
		},
		{
			name:   "signature algorithm of the issuer and subject encoding",
			issuer: func(ca *Issuer) { ca.sigAlgo = x509.SHA256WithRSA },
			req:    csr.SignRequest{Request: plain, Subject: &csr.X509Subject{CommonName: "\xff"}},
			want:   "create certificate",
		},
		{
			name: "basic constraints of the profile and extension identifier",
			profile: func(p *CertProfile) {
				p.Extensions = []csr.X509Extension{
					{ID: csr.OID(oid.ExtensionBasicConstraints), Value: badDER},
				}
			},
			req: csr.SignRequest{Request: plain, Extensions: []csr.X509Extension{
				{ID: csr.OID{9, 99}, Value: badDER},
			}},
			want: "create certificate",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			issuer, _ := ocspTestIssuer(t)
			profile := &CertProfile{
				Expiry: csr.Duration(time.Hour),
				Usage:  []string{"digital signature"},
			}
			if tc.profile != nil {
				tc.profile(profile)
			}
			if profile.AllowedExtensions == nil {
				for _, ext := range tc.req.Extensions {
					profile.AllowedExtensions = append(profile.AllowedExtensions, ext.ID)
				}
			}
			// compiles the expressions; some of the profiles are invalid
			_ = profile.Validate()
			if tc.issuer != nil {
				tc.issuer(issuer)
			}
			req := tc.req
			if req.Profile == "" {
				req.Profile = requestErrorProfile
			}
			issuer.AddProfile(requestErrorProfile, profile)

			_, _, err := issuer.Sign(t.Context(), req)
			assertRequestError(t, tc.request, err, tc.want)
			_, err = issuer.Preview(req)
			assertRequestError(t, tc.request, err, tc.want)
		})
	}
}

// TestRequestErrors_Signer checks that a failure of the key is never the
// request's, whatever it says.
func TestRequestErrors_Signer(t *testing.T) {
	t.Parallel()
	issuer, entity := ocspTestIssuer(t)
	signer := &countingSigner{Signer: entity.PrivateKey}
	issuer.signer = signer
	issuer.AddProfile(requestErrorProfile, &CertProfile{
		Expiry:            csr.Duration(time.Hour),
		Usage:             []string{"digital signature"},
		AllowedExtensions: []csr.OID{{1, 2, 3, 4}},
	})
	req := csr.SignRequest{
		Request: testCSR(t, entity.PrivateKey, &x509.CertificateRequest{}),
		Profile: requestErrorProfile,
		Extensions: []csr.X509Extension{
			{ID: csr.OID{1, 2, 3, 4}, Value: badDER},
		},
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err := issuer.Sign(ctx, req)
	assertRequestError(t, false, err, "create certificate")
	assert.ErrorIs(t, err, context.Canceled)

	signer.fail.Store(true)
	_, _, err = issuer.Sign(t.Context(), req)
	assertRequestError(t, false, err, "create certificate")
	assert.ErrorIs(t, err, errSignerUnavailable)
}

// TestRequestErrors_DelegatedOCSP checks that a profile that refuses the
// responder of the issuer is not an error of a request: nobody made one.
func TestRequestErrors_DelegatedOCSP(t *testing.T) {
	t.Parallel()
	issuer, _, _ := delegatedTestIssuer(t)
	name := issuer.cfg.AIA.DelegatedOCSPProfile
	profile := issuer.Profile(name).Copy()
	profile.AllowedNames = "^only$"
	profile.AllowedNamesRegex = nil
	require.NoError(t, profile.Validate())
	issuer.AddProfile(name, profile)

	_, err := issuer.newDelegatedResponder(t.Context())
	assertRequestError(t, false, err, "failed to sign OCSP responder: CommonName does not match allowed list: OCSP Responder")

	err = validateDelegatedOCSPKey(&AIAConfig{
		DelegatedOCSPProfile: name,
		DelegatedOCSPKeyAlgo: "RSA",
		DelegatedOCSPKeySize: 1024,
	})
	assertRequestError(t, false, err, "delegated_ocsp_key_algo: validate RSA key: RSA key is too weak: 1024")
}

// rootTestProvider makes the key of a root, or fails.
type rootTestProvider struct {
	cryptoprov.Provider
	key crypto.PrivateKey
}

// GenerateKey returns the key of the provider, or an error without one.
func (p *rootTestProvider) GenerateKey(context.Context, *cryptoprov.GenerateKeyRequest) (crypto.PrivateKey, error) {
	if p.key == nil {
		return nil, errors.WithStack(errSignerUnavailable)
	}
	return p.key, nil
}

// IdentifyKey names the key.
func (p *rootTestProvider) IdentifyKey(context.Context, crypto.PrivateKey) (keyID, label string, err error) {
	return "id", "label", nil
}

func TestRequestErrors_Root(t *testing.T) {
	t.Parallel()

	newConfig := func() *Config {
		return &Config{
			Profiles: map[string]*CertProfile{
				"ca": {
					Expiry:       csr.Duration(time.Hour),
					Usage:        []string{"cert sign"},
					CAConstraint: CAConstraint{IsCA: true},
				},
				"leaf": {
					Expiry: csr.Duration(time.Hour),
					Usage:  []string{"digital signature"},
				},
			},
		}
	}
	for _, tc := range []struct {
		name    string
		request bool
		profile string
		config  func(*Config)
		req     func(*csr.CertificateRequest)
	}{
		{name: "unknown profile", request: true, profile: "missing"},
		{name: "profile of a leaf", request: true, profile: "leaf"},
		{name: "subject", request: true, req: func(r *csr.CertificateRequest) {
			r.CommonName, r.Names = "", []csr.X509Name{{}}
		}},
		{name: "subject encoding", request: true, req: func(r *csr.CertificateRequest) { r.CommonName = "\xff" }},
		{name: "SAN", request: true, req: func(r *csr.CertificateRequest) { r.SAN = []string{"a..b"} }},
		{name: "extension", request: true, req: func(r *csr.CertificateRequest) {
			r.Extensions = []csr.X509Extension{{ID: csr.OID{1, 2, 3}}}
		}},
		{name: "extension identifier", request: true, req: func(r *csr.CertificateRequest) {
			r.Extensions = []csr.X509Extension{{ID: csr.OID{9, 99}, Value: badDER}}
		}},
		{name: "extension of the profile", config: func(c *Config) {
			c.Profiles["ca"].Extensions = []csr.X509Extension{
				{ID: csr.OID(oid.ExtensionKeyUsage), Value: badDER},
			}
		}},
		{name: "no key", request: true, req: func(r *csr.CertificateRequest) { r.KeyRequest = nil }},
		{name: "key size", request: true, req: func(r *csr.CertificateRequest) { r.KeyRequest.S = 1 }},
		{name: "configuration", config: func(c *Config) { c.Profiles["ca"].Expiry = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			prov := inmemcrypto.NewProvider()
			newRequest := func() *csr.CertificateRequest {
				req := &csr.CertificateRequest{
					CommonName: "root",
					KeyRequest: csr.NewKeyRequest(prov, "root", csr.AlgoECDSA, csr.CurveP256, csr.SigningKey),
				}
				if tc.req != nil {
					tc.req(req)
				}
				return req
			}
			cfg := newConfig()
			if tc.config != nil {
				tc.config(cfg)
			}
			profile := tc.profile
			if profile == "" {
				profile = "ca"
			}
			_, err := PreviewRoot(profile, cfg, newRequest())
			assertRequestError(t, tc.request, err, "")
			_, _, _, err = NewRoot(t.Context(), profile, cfg, prov, newRequest())
			assertRequestError(t, tc.request, err, "")
		})
	}

	_, err := PreviewRoot("ca", newConfig(), nil)
	assertRequestError(t, true, err, "invalid request: not provided")
	_, err = PreviewRoot("ca", nil, &csr.CertificateRequest{CommonName: "root"})
	assertRequestError(t, false, err, "invalid configuration: not provided")

	_, entity := ocspTestIssuer(t)
	broken := &countingSigner{Signer: entity.PrivateKey}
	broken.fail.Store(true)
	for name, key := range map[string]crypto.PrivateKey{
		"no key":         nil,
		"key that fails": broken,
	} {
		prov := &rootTestProvider{Provider: inmemcrypto.NewProvider(), key: key}
		_, _, _, err = NewRoot(t.Context(), "ca", newConfig(), prov, &csr.CertificateRequest{
			CommonName: "root",
			KeyRequest: csr.NewKeyRequest(prov, "root", csr.AlgoECDSA, csr.CurveP256, csr.SigningKey),
		})
		assertRequestError(t, false, err, "process request")
		assert.ErrorIs(t, err, errSignerUnavailable, name)
	}
}

func TestOwnsExtension(t *testing.T) {
	t.Parallel()
	extension := asn1.ObjectIdentifier{1, 2, 3}
	empty := &CertProfile{}
	profile := &CertProfile{
		Policies:    []csr.CertificatePolicy{{ID: csr.OID{1, 2}}},
		OCSPNoCheck: true,
		Extensions:  []csr.X509Extension{{ID: csr.OID(extension), Value: badDER}},
	}
	for _, id := range []asn1.ObjectIdentifier{extension, oid.ExtensionCertificatePolicies, oid.OCSPNoCheck} {
		assert.True(t, profile.ownsExtension(id), id.String())
		assert.False(t, empty.ownsExtension(id), id.String())
	}
	assert.False(t, profile.ownsExtension(oid.ExtensionKeyUsage))
}

func TestProfileDisplayName(t *testing.T) {
	t.Parallel()
	issuer, entity := ocspTestIssuer(t)
	pqKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	profile := (&CertProfile{
		DisplayName:          "server",
		Expiry:               csr.Duration(time.Hour),
		Usage:                []string{"key encipherment"},
		AllowedKeyAlgorithms: []string{"ml-dsa"},
	}).Copy()
	issuer.AddProfile(requestErrorProfile, profile)

	for _, tc := range []struct {
		key  crypto.Signer
		want string
	}{
		{entity.PrivateKey, "public key algorithm ECDSA is not allowed by profile server"},
		{pqKey, "profile server: key usage not allowed for an ML-DSA key: key encipherment"},
	} {
		_, _, err := issuer.Sign(t.Context(), csr.SignRequest{
			Request: testCSR(t, tc.key, &x509.CertificateRequest{}),
			Profile: requestErrorProfile,
		})
		assert.EqualError(t, err, tc.want)
	}

	cfg := &Config{
		Profiles: map[string]*CertProfile{
			requestErrorProfile: {DisplayName: "server"},
		},
	}
	// the operator knows the profile by the name in the configuration
	assert.EqualError(t, cfg.Validate(), "invalid "+requestErrorProfile+" profile: no expiry set")

	// a configuration file neither sets nor shows it
	js, err := json.Marshal(profile)
	require.NoError(t, err)
	assert.NotContains(t, string(js), "server")
	var decoded CertProfile
	require.NoError(t, json.Unmarshal([]byte(`{"DisplayName":"server","display_name":"server"}`), &decoded))
	assert.Empty(t, decoded.DisplayName)
}
