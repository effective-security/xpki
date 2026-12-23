//go:build !xpki_without_gcp

package gcpkmscrypto_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	podAccount    = "pod@pod-project.iam.gserviceaccount.com"
	orgAccount    = "kms@org-project.iam.gserviceaccount.com"
	targetAccount = "target@org-project.iam.gserviceaccount.com"
	delegate      = "org-1@pod-project.iam.gserviceaccount.com"

	tokenHost = "oauth2.googleapis.com"
	iamHost   = "iamcredentials.googleapis.com"
	kmsScope  = "https://www.googleapis.com/auth/cloudkms"
	iamScope  = "https://www.googleapis.com/auth/cloud-platform"
)

// tokenRequest is a request for a token: of the service account subject, and
// for an IAM request signed with the token bearer.
type tokenRequest struct {
	host      string
	subject   string
	scope     string
	bearer    string
	delegates []string
	quota     string
}

// fakeGoogle is the token server and the IAM Credentials API, reached through
// its RoundTrip whatever Google host a request names, and a KMS over TLS. The
// token of an account is "token:<email>", so each request shows its identity.
type fakeGoogle struct {
	server *httptest.Server
	kms    *fakeKMSServer
	addr   string

	mu       sync.Mutex
	tokens   []tokenRequest
	kmsCalls []metadata.MD
	refuse   bool
	// stall, when not nil, holds the answers until it is closed
	stall chan struct{}
	// timeout is the limit of a token renewal, 0 for the default one
	timeout time.Duration
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	t.Helper()
	g := &fakeGoogle{kms: newFakeKMSServer()}
	g.server = httptest.NewTLSServer(g)
	t.Cleanup(g.server.Close)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(
		grpc.Creds(credentials.NewServerTLSFromCert(&g.server.TLS.Certificates[0])),
		grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
			md, _ := metadata.FromIncomingContext(ctx)
			g.mu.Lock()
			g.kmsCalls = append(g.kmsCalls, md)
			g.mu.Unlock()
			return next(ctx, req)
		}),
	)
	kmspb.RegisterKeyManagementServiceServer(server, g.kms)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	g.addr = listener.Addr().String()
	return g
}

// RoundTrip sends a request for the token server or IAM to the fake.
func (g *fakeGoogle) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || (req.URL.Host != tokenHost && req.URL.Host != iamHost) {
		return nil, errors.Errorf("unexpected request: %s", req.URL)
	}
	target, err := url.Parse(g.server.URL)
	if err != nil {
		return nil, err
	}
	out := req.Clone(req.Context())
	out.Host = req.URL.Host
	out.URL.Host = target.Host
	return g.server.Client().Transport.RoundTrip(out)
}

func (g *fakeGoogle) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	req := tokenRequest{
		host:  r.Host,
		quota: r.Header.Get("X-Goog-User-Project"),
	}
	var response map[string]any
	if account, ok := strings.CutPrefix(r.URL.Path, "/v1/projects/-/serviceAccounts/"); ok {
		var in struct {
			Delegates []string `json:"delegates"`
			Scope     []string `json:"scope"`
		}
		_ = json.Unmarshal(body, &in)
		req.subject = strings.TrimSuffix(account, ":generateAccessToken")
		req.scope = strings.Join(in.Scope, " ")
		req.delegates = in.Delegates
		req.bearer = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		response = map[string]any{
			"accessToken": "token:" + req.subject,
			"expireTime":  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		}
	} else {
		form, _ := url.ParseQuery(string(body))
		var claims struct {
			Issuer string `json:"iss"`
			Scope  string `json:"scope"`
		}
		if parts := strings.Split(form.Get("assertion"), "."); len(parts) == 3 {
			payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
			_ = json.Unmarshal(payload, &claims)
		}
		req.subject, req.scope = claims.Issuer, claims.Scope
		response = map[string]any{
			"access_token": "token:" + req.subject,
			"token_type":   "Bearer",
			"expires_in":   3600,
		}
	}
	g.mu.Lock()
	g.tokens = append(g.tokens, req)
	refuse, stall := g.refuse, g.stall
	g.mu.Unlock()
	if stall != nil {
		<-stall
	}

	w.Header().Set("Content-Type", "application/json")
	if refuse {
		w.WriteHeader(http.StatusForbidden)
		response = map[string]any{"error": "access_denied"}
	}
	_ = json.NewEncoder(w).Encode(response)
}

func (g *fakeGoogle) Tokens() []tokenRequest {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]tokenRequest(nil), g.tokens...)
}

// KMSIdentities returns the authorization of each KMS request.
func (g *fakeGoogle) KMSIdentities() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var list []string
	for _, md := range g.kmsCalls {
		list = append(list, strings.Join(md.Get("authorization"), ","))
	}
	return list
}

// KMSQuotaProjects returns the quota projects that the KMS requests name.
func (g *fakeGoogle) KMSQuotaProjects() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var list []string
	for _, md := range g.kmsCalls {
		list = append(list, md.Get("x-goog-user-project")...)
	}
	return list
}

func (g *fakeGoogle) load(creds *cryptoprov.GCPCredentials) (*gcpkmscrypto.Provider, error) {
	pool := x509.NewCertPool()
	pool.AddCert(g.server.Certificate())
	cfg := testTokenCfg(testKeyring)
	cfg.atts += ",Endpoint=" + g.addr
	return gcpkmscrypto.InitWithTestCredentials(cfg, creds, g, g.timeout,
		option.WithGRPCDialOption(grpc.WithTransportCredentials(credentials.NewClientTLSFromCert(pool, "example.com"))))
}

func (g *fakeGoogle) mustLoad(t *testing.T, creds *cryptoprov.GCPCredentials) *gcpkmscrypto.Provider {
	t.Helper()
	p, err := g.load(creds)
	require.NoError(t, err)
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// keyFile returns a JSON key of account with the fields of replace, which
// removes a field it has as "".
func keyFile(t *testing.T, account string, replace map[string]string) string {
	t.Helper()
	priv, err := testRSAKey(2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	fields := map[string]string{
		"type":            "service_account",
		"project_id":      "org-project",
		"private_key_id":  "key-1",
		"private_key":     string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email":    account,
		"token_uri":       "https://oauth2.googleapis.com/token",
		"universe_domain": "googleapis.com",
	}
	for name, value := range replace {
		fields[name] = value
		if value == "" {
			delete(fields, name)
		}
	}
	data, err := json.Marshal(fields)
	require.NoError(t, err)
	return string(data)
}

// setPodIdentity gives the process default credentials whose token server is
// the fake, and a quota project.
func setPodIdentity(t *testing.T, g *fakeGoogle) {
	t.Helper()
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = "pod"
		g.ServeHTTP(w, r)
	}))
	t.Cleanup(tokens.Close)
	file := filepath.Join(t.TempDir(), "adc.json")
	key := keyFile(t, podAccount, map[string]string{"token_uri": tokens.URL + "/token"})
	require.NoError(t, os.WriteFile(file, []byte(key), 0o600))
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", file)
	t.Setenv("GOOGLE_CLOUD_QUOTA_PROJECT", "pod-project")
}

// TestCredentials_Identity checks, while the process has default credentials,
// which account asks for a token, with which scope, and whose token KMS gets.
func TestCredentials_Identity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		creds  *cryptoprov.GCPCredentials
		tokens []tokenRequest
		kms    string
	}{
		{
			name:   "key",
			creds:  &cryptoprov.GCPCredentials{ServiceAccountKey: keyFile(t, orgAccount, nil)},
			tokens: []tokenRequest{{host: tokenHost, subject: orgAccount, scope: kmsScope}},
			kms:    "Bearer token:" + orgAccount,
		},
		{
			name: "impersonation with a key",
			creds: &cryptoprov.GCPCredentials{
				ServiceAccountKey:         keyFile(t, orgAccount, nil),
				ImpersonateServiceAccount: targetAccount,
			},
			tokens: []tokenRequest{
				{host: tokenHost, subject: orgAccount, scope: iamScope},
				{host: iamHost, subject: targetAccount, scope: kmsScope, bearer: "token:" + orgAccount},
			},
			kms: "Bearer token:" + targetAccount,
		},
		{
			name: "impersonation with the identity of the process",
			creds: &cryptoprov.GCPCredentials{
				ImpersonateServiceAccount: targetAccount,
				Delegates:                 []string{delegate},
			},
			tokens: []tokenRequest{
				{host: "pod", subject: podAccount, scope: iamScope},
				{
					host:      iamHost,
					subject:   targetAccount,
					scope:     kmsScope,
					bearer:    "token:" + podAccount,
					delegates: []string{"projects/-/serviceAccounts/" + delegate},
					// the request is one of the process
					quota: "pod-project",
				},
			},
			kms: "Bearer token:" + targetAccount,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newFakeGoogle(t)
			setPodIdentity(t, g)
			swapFactory(t, func(string) (gcpkmscrypto.KmsClient, error) {
				return nil, errors.New("the factory of the default credentials was called")
			})
			g.kms.AddKey(t, "org-key", kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256, "org")

			p := g.mustLoad(t, tc.creds)
			assert.Empty(t, g.Tokens(), "loading makes no request")
			for range 2 {
				resp, err := p.ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
				require.NoError(t, err)
				require.Len(t, resp.Keys, 1)
				assert.Equal(t, "org-key", resp.Keys[0].ID)
			}
			assert.Equal(t, tc.tokens, g.Tokens())
			assert.Equal(t, []string{tc.kms, tc.kms}, g.KMSIdentities())
			assert.Empty(t, g.KMSQuotaProjects(), "the quota project of the process is not used")
		})
	}
}

// TestCredentials_Changed checks that a provider keeps its identity when the
// credentials it was loaded with are changed before the first token.
func TestCredentials_Changed(t *testing.T) {
	t.Parallel()

	g := newFakeGoogle(t)
	creds := &cryptoprov.GCPCredentials{
		ServiceAccountKey:         keyFile(t, orgAccount, nil),
		ImpersonateServiceAccount: targetAccount,
		Delegates:                 []string{delegate},
	}
	p := g.mustLoad(t, creds)
	creds.Delegates[0] = podAccount
	*creds = cryptoprov.GCPCredentials{ImpersonateServiceAccount: podAccount}

	_, err := p.ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
	require.NoError(t, err)
	tokens := g.Tokens()
	require.Len(t, tokens, 2)
	assert.Equal(t, orgAccount, tokens[0].subject)
	assert.Equal(t, targetAccount, tokens[1].subject)
	assert.Equal(t, []string{"projects/-/serviceAccounts/" + delegate}, tokens[1].delegates)
}

// TestCredentials_Refused checks that a token that is refused fails the
// operation, and that KMS is not asked with another identity.
func TestCredentials_Refused(t *testing.T) {
	g := newFakeGoogle(t)
	setPodIdentity(t, g)
	g.refuse = true
	key := keyFile(t, orgAccount, nil)

	for _, creds := range []*cryptoprov.GCPCredentials{
		{ServiceAccountKey: key},
		{ServiceAccountKey: key, ImpersonateServiceAccount: targetAccount},
		{ImpersonateServiceAccount: targetAccount},
	} {
		p := g.mustLoad(t, creds)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		_, err := p.KeyInfo(ctx, "org-key", keyFields)
		cancel()
		require.Error(t, err)
		assert.NotContains(t, fmt.Sprintf("%+v", err), "PRIVATE KEY")
	}
	assert.Empty(t, g.KMSIdentities())
}

// TestCredentials_NoDefault checks that impersonation without a key fails the
// operation when the process has no default credentials, and not the next one
// when it has them.
func TestCredentials_NoDefault(t *testing.T) {
	g := newFakeGoogle(t)
	setPodIdentity(t, g)
	pod := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "missing.json"))

	p := g.mustLoad(t, &cryptoprov.GCPCredentials{ImpersonateServiceAccount: targetAccount})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, err := p.ListKeys(ctx, &cryptoprov.ListKeysRequest{})
	require.ErrorContains(t, err, "failed to load the default credentials")
	assert.Empty(t, g.Tokens())
	assert.Empty(t, g.KMSIdentities())

	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", pod)
	_, err = p.ListKeys(ctx, &cryptoprov.ListKeysRequest{})
	require.NoError(t, err)
	assert.Equal(t, []string{"Bearer token:" + targetAccount}, g.KMSIdentities())
}

// TestCredentials_Metadata checks that a process whose identity is that of the
// metadata server does not ask it when a provider is loaded.
func TestCredentials_Metadata(t *testing.T) {
	g := newFakeGoogle(t)
	var mu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Metadata-Flavor", "Google")
		switch {
		case strings.HasSuffix(r.URL.Path, "/token"):
			_, _ = io.WriteString(w, `{"access_token": "token:metadata", "token_type": "Bearer", "expires_in": 3600}`)
		case strings.HasSuffix(r.URL.Path, "/universe-domain"):
			_, _ = io.WriteString(w, "googleapis.com")
		default:
			_, _ = io.WriteString(w, "pod-project")
		}
	}))
	t.Cleanup(server.Close)
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("HOME", t.TempDir()) // no file of gcloud
	t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(server.URL, "http://"))

	p := g.mustLoad(t, &cryptoprov.GCPCredentials{ImpersonateServiceAccount: targetAccount})
	mu.Lock()
	assert.Empty(t, paths, "loading makes no request")
	mu.Unlock()

	_, err := p.ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
	require.NoError(t, err)
	tokens := g.Tokens()
	require.Len(t, tokens, 1)
	assert.Equal(t, "token:metadata", tokens[0].bearer)
	assert.Equal(t, []string{"Bearer token:" + targetAccount}, g.KMSIdentities())
}

// TestCredentials_Stalled checks that operations end with their context while
// the token server does not answer, that they share one request, and that a
// later operation gets its token.
func TestCredentials_Stalled(t *testing.T) {
	t.Parallel()

	key := keyFile(t, orgAccount, nil)
	for name, creds := range map[string]*cryptoprov.GCPCredentials{
		"key":           {ServiceAccountKey: key},
		"impersonation": {ServiceAccountKey: key, ImpersonateServiceAccount: targetAccount},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := newFakeGoogle(t)
			g.stall = make(chan struct{})
			release := sync.OnceFunc(func() { close(g.stall) })
			t.Cleanup(release) // before the server is closed
			p := g.mustLoad(t, creds)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			const operations = 8
			results := make(chan error, operations)
			for range operations {
				go func() {
					_, err := p.ListKeys(ctx, &cryptoprov.ListKeysRequest{})
					results <- err
				}()
			}
			require.Eventually(t, func() bool { return len(g.Tokens()) > 0 }, 10*time.Second, time.Millisecond)
			cancel()
			timeout := time.After(10 * time.Second)
			for range operations {
				select {
				case err := <-results:
					require.Equal(t, codes.Canceled, status.Code(err), "%v", err)
				case <-timeout:
					require.Fail(t, "an operation does not end with its context")
				}
			}
			assert.Len(t, g.Tokens(), 1)
			assert.Empty(t, g.KMSIdentities())

			release()
			_, err := p.ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
			require.NoError(t, err)
			assert.Len(t, g.KMSIdentities(), 1)
		})
	}
}

// TestCredentials_Timeout checks that a renewal ends when the token server does
// not answer, also for an operation without a deadline, and that the next one
// has the whole time again.
func TestCredentials_Timeout(t *testing.T) {
	t.Parallel()

	key := keyFile(t, orgAccount, nil)
	for name, creds := range map[string]*cryptoprov.GCPCredentials{
		"key":           {ServiceAccountKey: key},
		"impersonation": {ServiceAccountKey: key, ImpersonateServiceAccount: targetAccount},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := newFakeGoogle(t)
			stall := make(chan struct{})
			release := sync.OnceFunc(func() { close(stall) })
			t.Cleanup(release) // before the server is closed
			g.stall = stall
			g.timeout = time.Second
			p := g.mustLoad(t, creds)

			_, err := p.ListKeys(context.Background(), &cryptoprov.ListKeysRequest{})
			require.ErrorContains(t, err, "deadline exceeded")
			assert.Empty(t, g.KMSIdentities())

			release()
			_, err = p.ListKeys(context.Background(), &cryptoprov.ListKeysRequest{})
			require.NoError(t, err)
			assert.Len(t, g.KMSIdentities(), 1)
		})
	}
}

// TestCredentials_FederatedTimeout checks that the requests of one renewal
// share its limit. The default credentials are federated: they take a subject
// token from one server and exchange it at another, before IAM is asked.
func TestCredentials_FederatedTimeout(t *testing.T) {
	const (
		timeout = 2 * time.Second
		// each request alone is within the limit, both are not
		subjectDelay = timeout * 3 / 4
		tooLong      = timeout + subjectDelay/2
	)
	var slow atomic.Bool
	slow.Store(true)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/subject" {
			if slow.Load() {
				time.Sleep(subjectDelay)
			}
			_, _ = io.WriteString(w, "subject-token")
			return
		}
		if slow.Load() {
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token": "token:federated", "token_type": "Bearer", "expires_in": 3600,
			"issued_token_type": "urn:ietf:params:oauth:token-type:access_token"}`)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(sync.OnceFunc(func() { close(release) })) // before the server is closed

	adc, err := json.Marshal(map[string]any{
		"type":               "external_account",
		"audience":           "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/pool/providers/pod",
		"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
		"token_url":          server.URL + "/sts",
		"credential_source":  map[string]any{"url": server.URL + "/subject"},
	})
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "adc.json")
	require.NoError(t, os.WriteFile(file, adc, 0o600))
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", file)

	g := newFakeGoogle(t)
	g.timeout = timeout
	p := g.mustLoad(t, &cryptoprov.GCPCredentials{ImpersonateServiceAccount: targetAccount})

	start := time.Now()
	_, err = p.ListKeys(context.Background(), &cryptoprov.ListKeysRequest{})
	elapsed := time.Since(start)
	require.ErrorContains(t, err, "deadline exceeded")
	assert.Less(t, elapsed, tooLong, "the requests of a renewal have a limit each")
	assert.Empty(t, g.Tokens())

	slow.Store(false)
	_, err = p.ListKeys(context.Background(), &cryptoprov.ListKeysRequest{})
	require.NoError(t, err)
	tokens := g.Tokens()
	require.Len(t, tokens, 1)
	assert.Equal(t, "token:federated", tokens[0].bearer)
	assert.Equal(t, []string{"Bearer token:" + targetAccount}, g.KMSIdentities())
}

// TestCredentials_NilConfig checks that the constructors refuse a nil
// configuration, a typed one included.
func TestCredentials_NilConfig(t *testing.T) {
	t.Parallel()

	creds := &cryptoprov.GCPCredentials{ServiceAccountKey: keyFile(t, orgAccount, nil)}
	for _, tc := range []cryptoprov.TokenConfig{nil, (*mockTokenCfg)(nil)} {
		p, err := gcpkmscrypto.InitWithCredentials(tc, creds)
		require.EqualError(t, err, "nil token configuration")
		assert.Nil(t, p)
		p, err = gcpkmscrypto.Init(tc)
		require.EqualError(t, err, "nil token configuration")
		assert.Nil(t, p)
	}
}

// TestCredentials_Errors checks that credentials that can not be used, or
// that name a server of their own, fail the load without a request and
// without a secret in the error.
func TestCredentials_Errors(t *testing.T) {
	t.Parallel()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(ecKey)
	require.NoError(t, err)
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	key := func(replace map[string]string) *cryptoprov.GCPCredentials {
		return &cryptoprov.GCPCredentials{ServiceAccountKey: keyFile(t, orgAccount, replace)}
	}
	impersonated := func(target string, delegates ...string) *cryptoprov.GCPCredentials {
		creds := key(nil)
		creds.ImpersonateServiceAccount = target
		creds.Delegates = delegates
		return creds
	}

	for _, tc := range []struct {
		name  string
		creds *cryptoprov.GCPCredentials
		err   string
	}{
		{"nil", nil, "no gcp credentials"},
		{"empty", &cryptoprov.GCPCredentials{}, "gcp: a service account key or a service account to impersonate is required"},
		{"not JSON", &cryptoprov.GCPCredentials{ServiceAccountKey: "s3cr3t"}, "gcp: the service account key is not a JSON key file"},
		{"external account", key(map[string]string{"type": "external_account"}), `gcp: key of type "external_account", expected "service_account"`},
		{"no type", key(map[string]string{"type": ""}), `gcp: key of type "", expected "service_account"`},
		{
			"token server", key(map[string]string{"token_uri": "http://169.254.169.254/token"}),
			`gcp: key for another token server than "https://oauth2.googleapis.com/token"`,
		},
		{
			"token server with secrets", key(map[string]string{"token_uri": "https://user:s3cr3t@example.com/token?key=s3cr3t"}),
			`gcp: key for another token server than "https://oauth2.googleapis.com/token"`,
		},
		{"universe", key(map[string]string{"universe_domain": "example.com"}), `gcp: key of the universe "example.com", expected "googleapis.com"`},
		{"no email", key(map[string]string{"client_email": ""}), `gcp: key for "", which is not the email of a service account`},
		{"no private key", key(map[string]string{"private_key": ""}), "gcp: the service account key has no private key"},
		{"EC private key", key(map[string]string{"private_key": ecPEM}), "gcp: the private key of the service account key is not RSA"},
		{"user", impersonated("user@example.com"), `gcp: "user@example.com" is not the email of a service account`},
		{
			"path", impersonated("x/../../y@p.iam.gserviceaccount.com"),
			`gcp: "x/../../y@p.iam.gserviceaccount.com" is not the email of a service account`,
		},
		{"delegate", impersonated(targetAccount, delegate, ""), `gcp: "" is not the email of a service account`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var provCreds *cryptoprov.Credentials
			if tc.creds != nil {
				provCreds = &cryptoprov.Credentials{GCP: tc.creds}
			} else {
				provCreds = &cryptoprov.Credentials{AWS: &cryptoprov.AWSCredentials{AccessKeyID: "AKID", SecretAccessKey: "s3cr3t"}}
			}
			p, err := gcpkmscrypto.KmsCredentialsLoader(testTokenCfg(testKeyring), provCreds)
			require.ErrorIs(t, err, cryptoprov.ErrInvalidCredentials)
			assert.ErrorContains(t, err, tc.err+": invalid provider credentials")
			assert.Nil(t, p)
			assert.NotContains(t, fmt.Sprintf("%+v", err), "PRIVATE KEY")
			assert.NotContains(t, fmt.Sprintf("%+v", err), "s3cr3t")
		})
	}

	_, err = gcpkmscrypto.KmsCredentialsLoader(testTokenCfg(testKeyring), nil)
	require.ErrorIs(t, err, cryptoprov.ErrInvalidCredentials)
	_, err = gcpkmscrypto.InitWithCredentials(&mockTokenCfg{}, key(nil))
	require.EqualError(t, err, "gcpkms: the Keyring attribute is required")
}

// TestCredentials_NoTLS checks that a token is not sent to a KMS endpoint
// without TLS.
func TestCredentials_NoTLS(t *testing.T) {
	t.Parallel()

	g := newFakeGoogle(t)
	_, err := gcpkmscrypto.InitWithTestCredentials(testTokenCfg(testKeyring),
		&cryptoprov.GCPCredentials{ServiceAccountKey: keyFile(t, orgAccount, nil)}, g, 0,
		option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())))
	require.ErrorContains(t, err, "transport level security")
	assert.Empty(t, g.Tokens())
}

// TestCredentials_Loader loads through the registry a key as old ones are,
// with the former token server and without a universe.
func TestCredentials_Loader(t *testing.T) {
	t.Parallel()

	p, err := cryptoprov.LoadProviderWithCredentials(testTokenCfg(testKeyring), &cryptoprov.Credentials{
		GCP: &cryptoprov.GCPCredentials{
			ServiceAccountKey: keyFile(t, orgAccount, map[string]string{
				"token_uri":       "https://accounts.google.com/o/oauth2/token",
				"universe_domain": "",
			}),
		},
	})
	require.NoError(t, err)
	assert.Equal(t, cryptoprov.ProviderTypeGCP, p.Type())
	require.NoError(t, p.(*gcpkmscrypto.Provider).Close())
}

// TestCredentials_Concurrent loads and uses the providers of several orgs at
// once: KMS gets the token of each of them.
func TestCredentials_Concurrent(t *testing.T) {
	t.Parallel()

	const orgs = 6
	g := newFakeGoogle(t)
	keys := make([]string, orgs)
	want := make([]string, orgs)
	for i := range orgs {
		account := fmt.Sprintf("org-%d@p.iam.gserviceaccount.com", i)
		keys[i] = keyFile(t, account, nil)
		want[i] = "Bearer token:" + account
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, key := range keys {
		wg.Go(func() {
			<-start
			p, err := g.load(&cryptoprov.GCPCredentials{ServiceAccountKey: key})
			if !assert.NoError(t, err) {
				return
			}
			_, err = p.ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
			assert.NoError(t, err)
			assert.NoError(t, p.Close())
		})
	}
	close(start)
	wg.Wait()
	assert.ElementsMatch(t, want, g.KMSIdentities())
}
