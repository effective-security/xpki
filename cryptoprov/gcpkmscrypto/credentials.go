//go:build !xpki_without_gcp

package gcpkmscrypto

import (
	"cmp"
	"context"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/jwt"
	"golang.org/x/sync/singleflight"
	"google.golang.org/api/impersonate"
	"google.golang.org/api/option"
	htransport "google.golang.org/api/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

const (
	// serviceAccountKeyType is the type of the JSON key the provider takes.
	// The other types of Google credential files name URLs, files or
	// commands that the process would read or run.
	serviceAccountKeyType = "service_account"
	// googleTokenURL is where a service account key is exchanged for a
	// token, whatever URL the key names, and legacyTokenURL what old keys
	// name.
	googleTokenURL = "https://oauth2.googleapis.com/token"
	legacyTokenURL = "https://accounts.google.com/o/oauth2/token"
	// googleUniverse is the domain of the public Google Cloud.
	googleUniverse = "googleapis.com"

	// kmsScope is the scope of the tokens sent to KMS, and iamScope of those
	// that ask IAM for the token of another service account.
	kmsScope = "https://www.googleapis.com/auth/cloudkms"
	iamScope = "https://www.googleapis.com/auth/cloud-platform"

	// tokenTimeout bounds one renewal of the token, with all its requests.
	tokenTimeout = 30 * time.Second
)

// serviceAccountEmail is the form of the email of a service account. It is
// part of the URL of an IAM request, so nothing else is accepted.
var serviceAccountEmail = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*\.gserviceaccount\.com$`)

// serviceAccountKey has the fields of a JSON key file that the provider reads.
type serviceAccountKey struct {
	Type           string `json:"type"`
	PrivateKeyID   string `json:"private_key_id"`
	PrivateKey     string `json:"private_key"`
	ClientEmail    string `json:"client_email"`
	TokenURI       string `json:"token_uri"`
	UniverseDomain string `json:"universe_domain"`
}

// credentialsEnv is what the tests replace: the transport of the token
// requests, nil for the default one, the limit of a renewal, 0 for
// tokenTimeout, and options of the KMS client.
type credentialsEnv struct {
	transport  http.RoundTripper
	timeout    time.Duration
	kmsOptions []option.ClientOption
}

// InitWithCredentials creates a provider for tc that authenticates with creds
// and not with Application Default Credentials: a service account key, the
// tokens of an impersonated service account, or those of one impersonated
// with the key. Only impersonation without a key uses the default
// credentials, to ask IAM for the tokens. The Attributes of tc are those of
// Init. The provider has an SDK client of its own, which KmsClientFactory
// does not create.
//
// Incomplete credentials, a key of another type than "service_account" or
// for another token server than Google's, and an email that is not one of a
// service account are a wrapped cryptoprov.ErrInvalidCredentials. A token is
// requested at the first key operation, and again before it expires; an
// operation waits for it as long as its context allows, and at most 30
// seconds. The default credentials are looked for with each token too, so that
// a process without any fails that operation and not the load; the metadata
// server, which the SDK asks without a context, has the limits of the SDK.
func InitWithCredentials(tc cryptoprov.TokenConfig, creds *cryptoprov.GCPCredentials) (*Provider, error) {
	return initWithCredentials(tc, creds, credentialsEnv{})
}

func initWithCredentials(tc cryptoprov.TokenConfig, creds *cryptoprov.GCPCredentials, env credentialsEnv) (*Provider, error) {
	if err := creds.Validate(); err != nil {
		return nil, err
	}
	return initProvider(tc, func(endpoint string) (KmsClient, error) {
		ts, err := tokenSource(creds, env)
		if err != nil {
			return nil, err
		}
		return newKmsClient(context.Background(), endpoint, append(slices.Clone(env.kmsOptions), withTokens(ts)...)...)
	})
}

// withTokens returns the client options that authenticate with ts only. The
// tokens are per-RPC credentials, which gRPC sends over TLS only, and the
// authentication of the SDK is off: with it the requests name the
// GOOGLE_CLOUD_QUOTA_PROJECT of the process, also with option.WithTokenSource,
// and the account of a customer has no right to that project.
func withTokens(ts oauth2.TokenSource) []option.ClientOption {
	return []option.ClientOption{
		option.WithoutAuthentication(),
		option.WithGRPCDialOption(grpc.WithPerRPCCredentials(&tokenCredentials{source: ts})),
	}
}

// tokenCredentials are the per-RPC credentials with the tokens of source.
// Those of grpc/credentials/oauth wait for a token whatever happens to the
// context of the operation, since a TokenSource takes none.
type tokenCredentials struct {
	source oauth2.TokenSource
	// requests has the request for a token that is in flight, which every
	// operation without a token waits for. It is not canceled with one of
	// them: tokenTimeout ends it.
	requests singleflight.Group
}

// GetRequestMetadata implements credentials.PerRPCCredentials. It returns when
// ctx ends, with the gRPC status of that.
func (c *tokenCredentials) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	info, _ := credentials.RequestInfoFromContext(ctx)
	if err := credentials.CheckSecurityLevel(info.AuthInfo, credentials.PrivacyAndIntegrity); err != nil {
		return nil, errors.WithMessage(err, "unable to send a token")
	}
	result := c.requests.DoChan("", func() (any, error) {
		return c.source.Token()
	})
	select {
	case <-ctx.Done():
		return nil, status.FromContextError(ctx.Err()).Err()
	case res := <-result:
		if res.Err != nil {
			return nil, errors.WithMessage(res.Err, "failed to get a token")
		}
		token := res.Val.(*oauth2.Token)
		return map[string]string{
			"authorization": token.Type() + " " + token.AccessToken,
		}, nil
	}
}

// RequireTransportSecurity implements credentials.PerRPCCredentials.
func (c *tokenCredentials) RequireTransportSecurity() bool { return true }

// tokenRenewal is the oauth2.TokenSource that requests a token each time. The
// token sources of the SDK keep the context they are created with, so each
// renewal has its own, and all its requests share one deadline.
type tokenRenewal struct {
	// key is the service account key, nil without one
	key *serviceAccountKey
	// target is the account to impersonate through delegates, "" for the
	// account of the key. They are copies: the caller may change its
	// credentials after the load.
	target    string
	delegates []string
	transport http.RoundTripper
	timeout   time.Duration
}

// Token implements oauth2.TokenSource.
func (r *tokenRenewal) Token() (*oauth2.Token, error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()

	ts, err := r.source(ctx)
	if err != nil {
		return nil, err
	}
	return ts.Token()
}

// source returns the tokens of the credentials, requested until ctx ends.
func (r *tokenRenewal) source(ctx context.Context) (oauth2.TokenSource, error) {
	if r.target == "" {
		return r.keySource(ctx, kmsScope), nil
	}

	var iamTransport http.RoundTripper
	if r.key != nil {
		iamTransport = &oauth2.Transport{
			Source: r.keySource(ctx, iamScope),
			Base:   r.transport,
		}
	} else {
		var err error
		iamTransport, err = htransport.NewTransport(withClient(ctx, http.DefaultTransport), r.transport, option.WithScopes(iamScope))
		if err != nil {
			return nil, errors.WithMessage(err, "failed to load the default credentials")
		}
	}

	ts, err := impersonate.CredentialsTokenSource(ctx, impersonate.CredentialsConfig{
		TargetPrincipal: r.target,
		Scopes:          []string{kmsScope},
		Delegates:       r.delegates,
	}, option.WithHTTPClient(boundClient(ctx, iamTransport)))
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to impersonate %s", r.target)
	}
	return ts, nil
}

// keySource returns the tokens of the service account of the key.
func (r *tokenRenewal) keySource(ctx context.Context, scope string) oauth2.TokenSource {
	cfg := &jwt.Config{
		Email:        r.key.ClientEmail,
		PrivateKey:   []byte(r.key.PrivateKey),
		PrivateKeyID: r.key.PrivateKeyID,
		Scopes:       []string{scope},
		TokenURL:     googleTokenURL,
	}
	return cfg.TokenSource(withClient(ctx, r.transport))
}

// withClient returns ctx with the client that the token sources of oauth2
// send their requests with.
func withClient(ctx context.Context, transport http.RoundTripper) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient, boundClient(ctx, transport))
}

// boundClient returns a client whose requests end with ctx.
func boundClient(ctx context.Context, transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: &boundTransport{ctx: ctx, base: transport}}
}

// boundTransport ends the requests it sends when ctx does: the SDK makes some
// of them without a context.
type boundTransport struct {
	ctx  context.Context
	base http.RoundTripper
}

// RoundTrip implements http.RoundTripper.
func (t *boundTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// not canceled here, since the body is read after the return: t.ctx ends
	// with the renewal
	ctx, cancel := context.WithCancelCause(req.Context())
	context.AfterFunc(t.ctx, func() { cancel(context.Cause(t.ctx)) })
	return t.base.RoundTrip(req.WithContext(ctx))
}

// KmsCredentialsLoader is the cryptoprov.CredentialsLoader of the provider:
// InitWithCredentials with the Google Cloud credentials of creds.
func KmsCredentialsLoader(tc cryptoprov.TokenConfig, creds *cryptoprov.Credentials) (cryptoprov.Provider, error) {
	if creds == nil {
		return nil, invalidCredentials("no credentials")
	}
	p, err := InitWithCredentials(tc, creds.GCP)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func invalidCredentials(format string, args ...any) error {
	return errors.Wrapf(cryptoprov.ErrInvalidCredentials, format, args...)
}

// tokenSource returns the tokens creds stand for, each kept until it expires.
// It makes no request.
func tokenSource(creds *cryptoprov.GCPCredentials, env credentialsEnv) (oauth2.TokenSource, error) {
	for _, email := range append([]string{creds.ImpersonateServiceAccount}, creds.Delegates...) {
		if creds.ImpersonateServiceAccount != "" && !serviceAccountEmail.MatchString(email) {
			return nil, invalidCredentials("gcp: %q is not the email of a service account", email)
		}
	}
	renewal := &tokenRenewal{
		target:    creds.ImpersonateServiceAccount,
		delegates: slices.Clone(creds.Delegates),
		transport: env.transport,
		timeout:   cmp.Or(env.timeout, tokenTimeout),
	}
	if renewal.transport == nil {
		renewal.transport = http.DefaultTransport
	}
	if creds.ServiceAccountKey != "" {
		key, err := parseServiceAccountKey(creds.ServiceAccountKey)
		if err != nil {
			return nil, err
		}
		renewal.key = key
	}
	return oauth2.ReuseTokenSource(nil, renewal), nil
}

// parseServiceAccountKey returns the key of a JSON key file. The errors have
// nothing of the content but the fields that are not secret; token_uri may be,
// since a URL can have a password or a key.
func parseServiceAccountKey(keyJSON string) (*serviceAccountKey, error) {
	key := new(serviceAccountKey)
	if err := json.Unmarshal([]byte(keyJSON), key); err != nil {
		return nil, invalidCredentials("gcp: the service account key is not a JSON key file")
	}
	tokenURI := cmp.Or(key.TokenURI, googleTokenURL)
	universe := cmp.Or(key.UniverseDomain, googleUniverse)
	switch {
	case key.Type != serviceAccountKeyType:
		return nil, invalidCredentials("gcp: key of type %q, expected %q", key.Type, serviceAccountKeyType)
	case !serviceAccountEmail.MatchString(key.ClientEmail):
		return nil, invalidCredentials("gcp: key for %q, which is not the email of a service account", key.ClientEmail)
	case tokenURI != googleTokenURL && tokenURI != legacyTokenURL:
		return nil, invalidCredentials("gcp: key for another token server than %q", googleTokenURL)
	case universe != googleUniverse:
		return nil, invalidCredentials("gcp: key of the universe %q, expected %q", universe, googleUniverse)
	}
	priv, err := cryptoprov.ParsePrivateKeyPEM([]byte(key.PrivateKey))
	if err != nil {
		return nil, invalidCredentials("gcp: the service account key has no private key")
	}
	if _, ok := priv.(*rsa.PrivateKey); !ok {
		return nil, invalidCredentials("gcp: the private key of the service account key is not RSA")
	}
	return key, nil
}
