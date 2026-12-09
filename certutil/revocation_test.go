package certutil_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

// revocationServer serves OCSP responses and CRLs of a root and one leaf
// for CheckOCSP, CheckCRL and FetchCRL.
type revocationServer struct {
	root, leaf *testca.Entity
	server     *httptest.Server
	// paths maps a path to the body it serves with status 200; the OCSP
	// paths check the request first.
	paths map[string][]byte
	// requests counts the requests the server got.
	requests atomic.Int32
}

// newRevocationServer starts a server that answers for a leaf of a new root
// with status: the OCSP response at /ocsp and the CRL at /crl, which lists
// the leaf when status is ocsp.Revoked.
func newRevocationServer(t *testing.T, status int) *revocationServer {
	t.Helper()
	s := &revocationServer{
		root:  testca.NewEntity(testca.Subject(pkix.Name{CommonName: "Revocation root"}), testca.Authority, testca.KeyUsage(x509.KeyUsageCertSign|x509.KeyUsageCRLSign)),
		paths: map[string][]byte{},
	}
	s.leaf = s.root.Issue(testca.Subject(pkix.Name{CommonName: "Revocation leaf"}), testca.NotAfter(time.Now().Add(24*time.Hour)))
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests.Add(1)
		switch r.URL.Path {
		case "/status":
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		case "/large":
			_, _ = w.Write(bytes.Repeat([]byte{0}, certutil.MaxOCSPResponseSize+1))
			return
		case "/short":
			w.Header().Set("Content-Length", "1000")
			_, _ = w.Write([]byte("short"))
			return
		}
		body, ok := s.paths[r.URL.Path]
		if !ok {
			_, _ = w.Write([]byte("malformed response"))
			return
		}
		if r.Method == http.MethodPost {
			assert.Equal(t, "application/ocsp-request", r.Header.Get("Content-Type"))
			raw, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			req, err := ocsp.ParseRequest(raw)
			if assert.NoError(t, err) {
				assert.Equal(t, s.leaf.Certificate.SerialNumber, req.SerialNumber)
			}
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(s.server.Close)

	now := time.Now().UTC().Truncate(time.Second)
	response := ocsp.Response{
		Status:           status,
		SerialNumber:     s.leaf.Certificate.SerialNumber,
		ThisUpdate:       now.Add(-time.Minute),
		NextUpdate:       now.Add(time.Hour),
		RevokedAt:        now.Add(-time.Hour),
		RevocationReason: ocsp.KeyCompromise,
	}
	s.paths["/ocsp"] = s.ocspResponse(t, response)
	response.NextUpdate = now.Add(-time.Second)
	s.paths["/ocsp-expired"] = s.ocspResponse(t, response)

	list := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(time.Hour),
	}
	if status == ocsp.Revoked {
		list.RevokedCertificateEntries = []x509.RevocationListEntry{
			{
				SerialNumber:   s.leaf.Certificate.SerialNumber,
				RevocationTime: now.Add(-time.Hour),
				ReasonCode:     ocsp.KeyCompromise,
			},
		}
	}
	s.paths["/crl"] = createCRL(t, list, s.root)

	// the same name with another key, and another name
	sameName := testca.NewEntity(testca.Subject(pkix.Name{CommonName: "Revocation root"}), testca.Authority, testca.KeyUsage(x509.KeyUsageCertSign|x509.KeyUsageCRLSign))
	s.paths["/crl-forged"] = createCRL(t, list, sameName)
	other := testca.NewEntity(testca.Subject(pkix.Name{CommonName: "Other issuer"}), testca.Authority, testca.KeyUsage(x509.KeyUsageCertSign|x509.KeyUsageCRLSign))
	s.paths["/crl-other"] = createCRL(t, list, other)
	list.NextUpdate = now.Add(-time.Second)
	s.paths["/crl-expired"] = createCRL(t, list, s.root)
	return s
}

func (s *revocationServer) ocspResponse(t *testing.T, response ocsp.Response) []byte {
	t.Helper()
	der, err := ocsp.CreateResponse(s.root.Certificate, s.root.Certificate, response, s.root.PrivateKey)
	require.NoError(t, err)
	return der
}

func createCRL(t *testing.T, list *x509.RevocationList, issuer *testca.Entity) []byte {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, list, issuer.Certificate, issuer.PrivateKey)
	require.NoError(t, err)
	return der
}

func (s *revocationServer) url(path string) string {
	return s.server.URL + path
}

func TestCheckRevocation(t *testing.T) {
	t.Parallel()
	for _, status := range []int{ocsp.Good, ocsp.Revoked, ocsp.Unknown} {
		s := newRevocationServer(t, status)
		client := s.server.Client()
		client.Timeout = 5 * time.Second

		got, der, err := certutil.CheckOCSP(t.Context(), client, s.leaf.Certificate, s.root.Certificate, s.url("/ocsp"))
		require.NoError(t, err)
		assert.Equal(t, status, got)
		assert.Equal(t, s.paths["/ocsp"], der)

		want := ocsp.Good
		if status == ocsp.Revoked {
			want = ocsp.Revoked
		}
		got, der, err = certutil.CheckCRL(t.Context(), client, s.leaf.Certificate, s.root.Certificate, s.url("/crl"))
		require.NoError(t, err)
		assert.Equal(t, want, got)
		assert.Equal(t, s.paths["/crl"], der)

		crl, der, err := certutil.FetchCRL(t.Context(), client, s.url("/crl"))
		require.NoError(t, err)
		assert.Equal(t, s.paths["/crl"], der)
		assert.Equal(t, s.root.Certificate.RawSubject, crl.RawIssuer)
	}

	// a nil client is a client with the default timeout
	s := newRevocationServer(t, ocsp.Good)
	got, _, err := certutil.CheckOCSP(t.Context(), nil, s.leaf.Certificate, s.root.Certificate, s.url("/ocsp"))
	require.NoError(t, err)
	assert.Equal(t, ocsp.Good, got)
	got, _, err = certutil.CheckCRL(t.Context(), nil, s.leaf.Certificate, s.root.Certificate, s.url("/crl"))
	require.NoError(t, err)
	assert.Equal(t, ocsp.Good, got)
}

func TestCheckRevocation_Failures(t *testing.T) {
	t.Parallel()
	s := newRevocationServer(t, ocsp.Good)
	client := s.server.Client()
	client.Timeout = 5 * time.Second
	crt, issuer := s.leaf.Certificate, s.root.Certificate

	for _, tc := range []struct {
		path string
		want string
		der  bool
	}{
		{"/bad", "failed to parse OCSP", true},
		{"/ocsp-expired", "OCSP response is expired", true},
		{"/status", "unexpected HTTP status 503 from " + s.url("/status"), false},
		{"/large", "response from " + s.url("/large") + " exceeds 1048576 bytes", false},
		{"/short", "unable to download from " + s.url("/short"), false},
	} {
		status, der, err := certutil.CheckOCSP(t.Context(), client, crt, issuer, s.url(tc.path))
		require.ErrorContains(t, err, tc.want, tc.path)
		assert.Equal(t, ocsp.Unknown, status, tc.path)
		assert.Equal(t, tc.der, der != nil, tc.path)
	}

	for _, tc := range []struct {
		path string
		want string
		der  bool
	}{
		{"/bad", "failed to parse CRL from " + s.url("/bad"), true},
		{"/crl-other", `CRL issuer "CN=Other issuer" is not the issuer "CN=Revocation root"`, true},
		{"/crl-forged", "unable to verify CRL signature", true},
		{"/crl-expired", "CRL is expired since ", true},
		{"/status", "unexpected HTTP status 503 from " + s.url("/status"), false},
		{"/short", "unable to download from " + s.url("/short"), false},
	} {
		status, der, err := certutil.CheckCRL(t.Context(), client, crt, issuer, s.url(tc.path))
		require.ErrorContains(t, err, tc.want, tc.path)
		assert.Equal(t, ocsp.Unknown, status, tc.path)
		assert.Equal(t, tc.der, der != nil, tc.path)
	}
	_, _, err := certutil.FetchCRL(t.Context(), client, s.url("/status"))
	require.ErrorContains(t, err, "unexpected HTTP status 503")

	// no request for an invalid URL, a cancelled context or a nil input
	before := s.requests.Load()
	_, _, err = certutil.CheckOCSP(t.Context(), client, crt, issuer, "://invalid")
	require.ErrorContains(t, err, "unable to create request to ://invalid")
	_, _, err = certutil.CheckCRL(t.Context(), client, crt, issuer, "://invalid")
	require.ErrorContains(t, err, "unable to create request to ://invalid")

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err = certutil.CheckOCSP(cancelled, client, crt, issuer, s.url("/ocsp"))
	require.ErrorIs(t, err, context.Canceled)
	_, _, err = certutil.CheckCRL(cancelled, client, crt, issuer, s.url("/crl"))
	require.ErrorIs(t, err, context.Canceled)

	for _, tc := range []struct {
		name        string
		crt, issuer *x509.Certificate
		want        string
	}{
		{"nil issuer", crt, nil, "issuer certificate is nil"},
		{"nil certificate", nil, issuer, "certificate is nil"},
	} {
		status, der, err := certutil.CheckOCSP(t.Context(), client, tc.crt, tc.issuer, s.url("/ocsp"))
		require.EqualError(t, err, tc.want, tc.name)
		assert.Equal(t, ocsp.Unknown, status)
		assert.Nil(t, der)
		status, der, err = certutil.CheckCRL(t.Context(), client, tc.crt, tc.issuer, s.url("/crl"))
		require.EqualError(t, err, tc.want, tc.name)
		assert.Equal(t, ocsp.Unknown, status)
		assert.Nil(t, der)
	}
	// an issuer that did not sign the certificate
	_, _, err = certutil.CheckOCSP(t.Context(), client, crt, &x509.Certificate{}, s.url("/ocsp"))
	require.ErrorContains(t, err, "invalid chain")
	assert.Equal(t, before, s.requests.Load(), "no request was sent")
}

// TestCheckRevocation_Timeout checks that ctx bounds a request of a client
// without a Timeout: a server that does not answer ends the call when ctx
// does.
func TestCheckRevocation_Timeout(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() {
		close(release)
		server.Close()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, _, err := certutil.FetchCRL(ctx, &http.Client{}, server.URL)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// testDistributionPointName and testIssuingDistributionPoint encode the
// issuing distribution point extension of a CRL (RFC 5280, section 5.2.5).
type testDistributionPointName struct {
	FullName []asn1.RawValue `asn1:"optional,tag:0"`
}

type testIssuingDistributionPoint struct {
	DistributionPoint          testDistributionPointName `asn1:"optional,tag:0"`
	OnlyContainsUserCerts      bool                      `asn1:"optional,tag:1"`
	OnlyContainsCACerts        bool                      `asn1:"optional,tag:2"`
	OnlySomeReasons            asn1.BitString            `asn1:"optional,tag:3"`
	IndirectCRL                bool                      `asn1:"optional,tag:4"`
	OnlyContainsAttributeCerts bool                      `asn1:"optional,tag:5"`
}

func idpExtension(t *testing.T, idp testIssuingDistributionPoint) pkix.Extension {
	t.Helper()
	value, err := asn1.Marshal(idp)
	require.NoError(t, err)
	return pkix.Extension{
		Id:       asn1.ObjectIdentifier{2, 5, 29, 28},
		Critical: true,
		Value:    value,
	}
}

func uriName(uri string) asn1.RawValue {
	return asn1.RawValue{
		Class: asn1.ClassContextSpecific,
		Tag:   6,
		Bytes: []byte(uri),
	}
}

// TestCheckCRL_Scope checks that CheckCRL says good only for a complete CRL
// of the issuer of the certificate that covers it: the issuer must have
// issued the certificate, and a delta CRL, an indirect CRL, a CRL scoped to
// other certificates or reasons, and an unknown critical extension give
// ocsp.Unknown with an error (RFC 5280, sections 5.2, 5.3 and 6.3.3).
func TestCheckCRL_Scope(t *testing.T) {
	t.Parallel()
	var crls sync.Map
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if der, ok := crls.Load(r.URL.Path); ok {
			_, _ = w.Write(der.([]byte))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 5 * time.Second
	crlURL := server.URL + "/crl"

	usage := testca.KeyUsage(x509.KeyUsageCertSign | x509.KeyUsageCRLSign)
	root := testca.NewEntity(testca.Subject(pkix.Name{CommonName: "Scope root"}), testca.Authority, usage)
	leaf := root.Issue(testca.Subject(pkix.Name{CommonName: "Scope leaf"}), testca.CrlDpURL(crlURL))
	ca := root.Issue(testca.Subject(pkix.Name{CommonName: "Scope CA"}), testca.Authority, usage, testca.CrlDpURL(crlURL))
	require.True(t, ca.Certificate.IsCA)
	require.False(t, leaf.Certificate.IsCA)

	now := time.Now().UTC().Truncate(time.Second)
	crl := func(ext []pkix.Extension, entries ...x509.RevocationListEntry) []byte {
		return createCRL(t, &x509.RevocationList{
			Number:                    big.NewInt(2),
			ThisUpdate:                now.Add(-time.Minute),
			NextUpdate:                now.Add(time.Hour),
			ExtraExtensions:           ext,
			RevokedCertificateEntries: entries,
		}, root)
	}
	revoked := func(serial *big.Int, ext ...pkix.Extension) x509.RevocationListEntry {
		return x509.RevocationListEntry{
			SerialNumber:    serial,
			RevocationTime:  now.Add(-time.Hour),
			ExtraExtensions: ext,
		}
	}
	deltaIndicator, err := asn1.Marshal(big.NewInt(1))
	require.NoError(t, err)
	delta := pkix.Extension{
		Id:       asn1.ObjectIdentifier{2, 5, 29, 27},
		Critical: true,
		Value:    deltaIndicator,
	}
	issuerName, err := asn1.Marshal([]asn1.RawValue{uriName("https://other.example")})
	require.NoError(t, err)
	certificateIssuer := pkix.Extension{
		Id:       asn1.ObjectIdentifier{2, 5, 29, 29},
		Critical: true,
		Value:    issuerName,
	}
	unknown := pkix.Extension{
		Id:       asn1.ObjectIdentifier{1, 2, 3, 4},
		Critical: true,
		Value:    []byte{5, 0},
	}

	for _, tc := range []struct {
		name string
		crt  *x509.Certificate
		der  []byte
		want int
		err  string
	}{
		{name: "complete", crt: leaf.Certificate, der: crl(nil), want: ocsp.Good},
		{name: "complete revoked", crt: leaf.Certificate, der: crl(nil, revoked(leaf.Certificate.SerialNumber)), want: ocsp.Revoked},
		{name: "unknown extension, not critical", crt: leaf.Certificate, der: crl([]pkix.Extension{{Id: unknown.Id, Value: unknown.Value}}), want: ocsp.Good},
		// a delta CRL without new entries does not say that a certificate
		// revoked in its base CRL is good
		{name: "delta", crt: leaf.Certificate, der: crl([]pkix.Extension{delta}), want: ocsp.Unknown, err: "delta CRL is not supported"},
		{name: "unknown critical extension", crt: leaf.Certificate, der: crl([]pkix.Extension{unknown}), want: ocsp.Unknown, err: "unsupported critical CRL extension 1.2.3.4"},
		{name: "certificate issuer entry", crt: leaf.Certificate, der: crl(nil, revoked(big.NewInt(7), certificateIssuer)), want: ocsp.Unknown, err: "indirect CRL is not supported"},
		{name: "unknown critical entry extension", crt: leaf.Certificate, der: crl(nil, revoked(big.NewInt(7), unknown)), want: ocsp.Unknown, err: "unsupported critical extension 1.2.3.4 of the CRL entry 7"},
		{name: "idp indirect", crt: leaf.Certificate, der: crl([]pkix.Extension{idpExtension(t, testIssuingDistributionPoint{IndirectCRL: true})}), want: ocsp.Unknown, err: "indirect CRL is not supported"},
		{name: "idp some reasons", crt: leaf.Certificate, der: crl([]pkix.Extension{idpExtension(t, testIssuingDistributionPoint{OnlySomeReasons: asn1.BitString{Bytes: []byte{0x40}, BitLength: 2}})}), want: ocsp.Unknown, err: "CRL covers only some revocation reasons"},
		{name: "idp attribute certificates", crt: leaf.Certificate, der: crl([]pkix.Extension{idpExtension(t, testIssuingDistributionPoint{OnlyContainsAttributeCerts: true})}), want: ocsp.Unknown, err: "CRL covers only attribute certificates"},
		{name: "idp CA only, leaf", crt: leaf.Certificate, der: crl([]pkix.Extension{idpExtension(t, testIssuingDistributionPoint{OnlyContainsCACerts: true})}), want: ocsp.Unknown, err: "CRL covers only CA certificates"},
		{name: "idp CA only, CA", crt: ca.Certificate, der: crl([]pkix.Extension{idpExtension(t, testIssuingDistributionPoint{OnlyContainsCACerts: true})}), want: ocsp.Good},
		{name: "idp users only, CA", crt: ca.Certificate, der: crl([]pkix.Extension{idpExtension(t, testIssuingDistributionPoint{OnlyContainsUserCerts: true})}), want: ocsp.Unknown, err: "CRL covers only end entity certificates"},
		{name: "idp users only, leaf", crt: leaf.Certificate, der: crl([]pkix.Extension{idpExtension(t, testIssuingDistributionPoint{OnlyContainsUserCerts: true})}), want: ocsp.Good},
		{name: "idp distribution point of the certificate", crt: leaf.Certificate, der: crl([]pkix.Extension{idpExtension(t, testIssuingDistributionPoint{DistributionPoint: testDistributionPointName{FullName: []asn1.RawValue{uriName("https://other.example/crl"), uriName(crlURL)}}})}), want: ocsp.Good},
		{name: "idp another distribution point", crt: leaf.Certificate, der: crl([]pkix.Extension{idpExtension(t, testIssuingDistributionPoint{DistributionPoint: testDistributionPointName{FullName: []asn1.RawValue{uriName("https://other.example/crl")}}})}), want: ocsp.Unknown, err: "CRL distribution point is not one of the certificate"},
		{name: "idp malformed", crt: leaf.Certificate, der: crl([]pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: []byte{0x30, 0x03, 0x81, 0x01}}}), want: ocsp.Unknown, err: "invalid issuing distribution point of the CRL: asn1: syntax error: data truncated"},
		{name: "idp trailing data", crt: leaf.Certificate, der: crl([]pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: []byte{0x30, 0x00, 0x00}}}), want: ocsp.Unknown, err: "invalid issuing distribution point of the CRL: trailing data"},
	} {
		path := "/" + strings.ReplaceAll(tc.name, " ", "-")
		crls.Store(path, tc.der)
		status, der, err := certutil.CheckCRL(t.Context(), client, tc.crt, root.Certificate, server.URL+path)
		if tc.err == "" {
			require.NoError(t, err, tc.name)
		} else {
			require.EqualError(t, err, tc.err, tc.name)
		}
		assert.Equal(t, tc.want, status, tc.name)
		assert.Equal(t, tc.der, der, tc.name)
	}

	// An issuer that did not issue the certificate fails before the request,
	// although its own CRL, valid and without the certificate, would say good.
	other := testca.NewEntity(testca.Subject(pkix.Name{CommonName: "Unrelated CA"}), testca.Authority, usage)
	sameName := testca.NewEntity(testca.Subject(pkix.Name{CommonName: "Scope root"}), testca.Authority, usage)
	for _, tc := range []struct {
		issuer *testca.Entity
		err    string
	}{
		{issuer: other, err: "invalid chain: issuer does not match"},
		{issuer: sameName, err: "invalid chain: issuer did not sign the certificate"},
	} {
		crls.Store("/issuer", createCRL(t, &x509.RevocationList{
			Number:     big.NewInt(1),
			ThisUpdate: now.Add(-time.Minute),
			NextUpdate: now.Add(time.Hour),
		}, tc.issuer))
		before := requests.Load()
		status, der, err := certutil.CheckCRL(t.Context(), client, leaf.Certificate, tc.issuer.Certificate, server.URL+"/issuer")
		require.ErrorContains(t, err, tc.err)
		assert.Equal(t, ocsp.Unknown, status)
		assert.Nil(t, der)
		assert.Equal(t, before, requests.Load(), "no request was sent")
	}
}
