//go:build !xpki_without_aws

package awskmscrypto_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/resourcegroupstaggingapi"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests here set the environment of the process, which stands for the
// identity of the pod, so they do not run in parallel.

const (
	podKeyID   = "AKIDPOD"
	orgKeyID   = "AKIDORG"
	roleKeyID  = "ASIAROLE"
	orgSecret  = "org-secret-value"
	orgRole    = "arn:aws:iam::123456789012:role/xpki-kms"
	externalID = "org-external-id"
	orgRegion  = "eu-west-2"
)

// setPodIdentity gives the process credentials and a region of its own,
// which a provider with credentials must not use.
func setPodIdentity(t *testing.T) {
	t.Helper()
	isolateAWSEnv(t)
	t.Setenv("AWS_ACCESS_KEY_ID", podKeyID)
	t.Setenv("AWS_SECRET_ACCESS_KEY", "pod-secret-value")
	t.Setenv("AWS_REGION", "us-east-1")
}

// signedRequest is a request a fake AWS service got: the access key ID and
// the region of its signature, its session token and its form.
type signedRequest struct {
	keyID  string
	region string
	token  string
	form   url.Values
}

// fakeService is an AWS endpoint that records who signed each request.
type fakeService struct {
	*httptest.Server
	mu       sync.Mutex
	requests []signedRequest
}

func newFakeService(t *testing.T, respond func(w http.ResponseWriter, req signedRequest)) *fakeService {
	t.Helper()
	s := &fakeService{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		req := signedRequest{token: r.Header.Get("X-Amz-Security-Token")}
		// AWS4-HMAC-SHA256 Credential=<key id>/<date>/<region>/<service>/aws4_request, ...
		_, credential, _ := strings.Cut(r.Header.Get("Authorization"), "Credential=")
		if scope := strings.Split(credential, "/"); assert.Greater(t, len(scope), 3, "request is not signed") {
			req.keyID, req.region = scope[0], scope[2]
		}
		req.form, _ = url.ParseQuery(string(body))
		s.mu.Lock()
		s.requests = append(s.requests, req)
		s.mu.Unlock()
		respond(w, req)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *fakeService) Requests() []signedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]signedRequest(nil), s.requests...)
}

// newKMSEndpoint is a KMS that has no keys.
func newKMSEndpoint(t *testing.T) *fakeService {
	return newFakeService(t, func(w http.ResponseWriter, _ signedRequest) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = io.WriteString(w, `{"Keys": [], "Truncated": false}`)
	})
}

// newSTSEndpoint is an STS that gives the credentials of roleKeyID to a
// request with externalID or without an external ID, and refuses another.
func newSTSEndpoint(t *testing.T) *fakeService {
	s := newFakeService(t, func(w http.ResponseWriter, req signedRequest) {
		w.Header().Set("Content-Type", "text/xml")
		if id := req.form.Get("ExternalId"); id != "" && id != externalID {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>not authorized</Message></Error></ErrorResponse>`)
			return
		}
		writeRole(w)
	})
	t.Setenv("AWS_ENDPOINT_URL_STS", s.URL)
	return s
}

// writeRole answers AssumeRole with the credentials of roleKeyID.
func writeRole(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/xml")
	_, _ = fmt.Fprintf(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials>`+
		`<AccessKeyId>%s</AccessKeyId><SecretAccessKey>role-secret</SecretAccessKey><SessionToken>role-token</SessionToken><Expiration>%s</Expiration>`+
		`</Credentials></AssumeRoleResult></AssumeRoleResponse>`, roleKeyID, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
}

func accessKey() *cryptoprov.AWSCredentials {
	return &cryptoprov.AWSCredentials{
		AccessKeyID:     orgKeyID,
		SecretAccessKey: orgSecret,
	}
}

func orgAttributes(kms *fakeService) string {
	return "Region=" + orgRegion + ",Endpoint=" + kms.URL
}

func loadOrg(t *testing.T, attributes string, creds *cryptoprov.AWSCredentials) cryptoprov.KeyManager {
	t.Helper()
	p, err := cryptoprov.LoadProviderWithCredentials(tokenCfg(attributes), &cryptoprov.Credentials{AWS: creds})
	require.NoError(t, err)
	assert.Equal(t, orgRegion, p.Region())
	return p.(cryptoprov.KeyManager)
}

// TestCredentials_AccessKey checks that a KMS request is signed with the
// access key of the org while the process has credentials and a region of its
// own, and that a provider loaded without credentials still uses those.
func TestCredentials_AccessKey(t *testing.T) {
	setPodIdentity(t)
	kms := newKMSEndpoint(t)
	sts := newSTSEndpoint(t)

	creds := accessKey()
	creds.SessionToken = "org-token"
	_, err := loadOrg(t, orgAttributes(kms), creds).ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
	require.NoError(t, err)

	pod, err := cryptoprov.LoadProviderFromConfig(tokenCfg("Endpoint=" + kms.URL))
	require.NoError(t, err)
	_, err = pod.(cryptoprov.KeyManager).ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
	require.NoError(t, err)

	requests := kms.Requests()
	require.Len(t, requests, 2)
	assert.Equal(t, orgKeyID, requests[0].keyID)
	assert.Equal(t, orgRegion, requests[0].region)
	assert.Equal(t, "org-token", requests[0].token)
	assert.Equal(t, podKeyID, requests[1].keyID)
	assert.Equal(t, "us-east-1", requests[1].region)
	assert.Empty(t, sts.Requests())
}

// TestCredentials_Role checks who assumes the role, the process or the
// access key, that KMS requests are signed with the credentials of the role,
// and that these are requested once.
func TestCredentials_Role(t *testing.T) {
	setPodIdentity(t)

	withKey := accessKey()
	withKey.RoleARN = orgRole
	for name, tc := range map[string]struct {
		creds      *cryptoprov.AWSCredentials
		signer     string
		externalID string
	}{
		"identity of the process": {
			creds: &cryptoprov.AWSCredentials{
				RoleARN:    orgRole,
				ExternalID: externalID,
			},
			signer:     podKeyID,
			externalID: externalID,
		},
		"access key": {
			creds:  withKey,
			signer: orgKeyID,
		},
	} {
		t.Run(name, func(t *testing.T) {
			kms := newKMSEndpoint(t)
			sts := newSTSEndpoint(t)
			km := loadOrg(t, orgAttributes(kms), tc.creds)
			assert.Empty(t, sts.Requests(), "loading makes no request")
			for range 2 {
				_, err := km.ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
				require.NoError(t, err)
			}

			assumed := sts.Requests()
			require.Len(t, assumed, 1)
			assert.Equal(t, tc.signer, assumed[0].keyID)
			assert.Equal(t, orgRegion, assumed[0].region)
			assert.Equal(t, "AssumeRole", assumed[0].form.Get("Action"))
			assert.Equal(t, orgRole, assumed[0].form.Get("RoleArn"))
			assert.Equal(t, tc.externalID, assumed[0].form.Get("ExternalId"))
			assert.Equal(t, tc.externalID != "", assumed[0].form.Has("ExternalId"))
			assert.Equal(t, "xpki", assumed[0].form.Get("RoleSessionName"))

			requests := kms.Requests()
			require.Len(t, requests, 2)
			for _, req := range requests {
				assert.Equal(t, roleKeyID, req.keyID)
				assert.Equal(t, "role-token", req.token)
				assert.Equal(t, orgRegion, req.region)
			}
		})
	}
}

// TestCredentials_RoleRefused checks that a role STS refuses fails the
// operation, and that KMS is not asked with another identity.
func TestCredentials_RoleRefused(t *testing.T) {
	setPodIdentity(t)
	kms := newKMSEndpoint(t)
	newSTSEndpoint(t)

	km := loadOrg(t, orgAttributes(kms), &cryptoprov.AWSCredentials{
		RoleARN:    orgRole,
		ExternalID: "another-org",
	})
	_, err := km.ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
	require.ErrorContains(t, err, "AccessDenied")
	assert.NotContains(t, fmt.Sprintf("%+v", err), "another-org")
	assert.Empty(t, kms.Requests())
}

// TestCredentials_RoleTimeout checks that an STS that does not answer ends the
// renewal, which has no deadline of its operation, and that the next one
// succeeds when STS answers again.
func TestCredentials_RoleTimeout(t *testing.T) {
	t.Parallel()

	answer := make(chan struct{})
	sts := newFakeService(t, func(w http.ResponseWriter, _ signedRequest) {
		<-answer
		writeRole(w)
	})
	release := sync.OnceFunc(func() { close(answer) })
	t.Cleanup(release) // before the server is closed

	cfg := aws.Config{
		Region:       orgRegion,
		BaseEndpoint: aws.String(sts.URL),
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{
				AccessKeyID:     orgKeyID,
				SecretAccessKey: orgSecret,
			}, nil
		}),
	}
	role := awskmscrypto.AssumeRole(cfg, &cryptoprov.AWSCredentials{RoleARN: orgRole}, 200*time.Millisecond)

	result := make(chan error, 1)
	go func() {
		_, err := role.Retrieve(context.WithoutCancel(t.Context()))
		result <- err
	}()
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(10 * time.Second):
		require.Fail(t, "the renewal does not end")
	}

	release()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		got, err := role.Retrieve(t.Context())
		require.NoError(c, err)
		assert.Equal(c, roleKeyID, got.AccessKeyID)
	}, 10*time.Second, 10*time.Millisecond)
}

// TestCredentials_Metadata checks that loading does not ask the metadata server
// of EC2 when the process has AWS_DEFAULTS_MODE=auto, which looks for the
// Region there, and that a role assumed by the process still gets the identity
// of the process from it, with the first operation.
func TestCredentials_Metadata(t *testing.T) {
	const instanceKeyID = "ASIAINSTANCE"
	withKey := accessKey()
	withKey.RoleARN = orgRole
	for name, tc := range map[string]struct {
		creds *cryptoprov.AWSCredentials
		// assumedBy is who asks STS, and metadata whether the metadata server
		// is asked for its identity
		assumedBy string
		metadata  bool
	}{
		"access key":           {creds: accessKey()},
		"role with access key": {creds: withKey, assumedBy: orgKeyID},
		"role of the process": {
			creds: &cryptoprov.AWSCredentials{
				RoleARN:    orgRole,
				ExternalID: externalID,
			},
			assumedBy: instanceKeyID,
			metadata:  true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var paths []string
			requested := func() []string {
				mu.Lock()
				defer mu.Unlock()
				return append([]string(nil), paths...)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				paths = append(paths, r.URL.Path)
				mu.Unlock()
				switch r.URL.Path {
				case "/latest/api/token":
					w.Header().Set("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "21600")
					_, _ = io.WriteString(w, "metadata-token")
				case "/latest/dynamic/instance-identity/document":
					_, _ = io.WriteString(w, `{"region": "us-east-1"}`)
				case "/latest/meta-data/iam/security-credentials/":
					_, _ = io.WriteString(w, "instance-role")
				case "/latest/meta-data/iam/security-credentials/instance-role":
					_, _ = fmt.Fprintf(w, `{"Code": "Success", "Type": "AWS-HMAC", "AccessKeyId": %q, "SecretAccessKey": "s", "Token": "t", "Expiration": %q}`,
						instanceKeyID, time.Now().Add(6*time.Hour).UTC().Format(time.RFC3339))
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(server.Close)
			isolateAWSEnv(t)
			t.Setenv("AWS_EC2_METADATA_DISABLED", "false")
			t.Setenv("AWS_EC2_METADATA_SERVICE_ENDPOINT", server.URL)
			t.Setenv("AWS_DEFAULTS_MODE", "auto")
			kms := newKMSEndpoint(t)
			sts := newSTSEndpoint(t)

			km := loadOrg(t, orgAttributes(kms), tc.creds)
			assert.Empty(t, requested(), "loading makes no request")

			_, err := km.ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
			require.NoError(t, err)
			assert.Equal(t, tc.metadata, len(requested()) > 0, "%v", requested())
			require.Len(t, kms.Requests(), 1)
			if tc.assumedBy == "" {
				assert.Equal(t, orgKeyID, kms.Requests()[0].keyID)
				assert.Empty(t, sts.Requests())
				return
			}
			assert.Equal(t, roleKeyID, kms.Requests()[0].keyID)
			require.Len(t, sts.Requests(), 1)
			assert.Equal(t, tc.assumedBy, sts.Requests()[0].keyID)
		})
	}
}

// TestCredentials_DefaultsMode checks that the defaults mode of the process is
// kept.
func TestCredentials_DefaultsMode(t *testing.T) {
	for _, mode := range []aws.DefaultsMode{aws.DefaultsModeAuto, aws.DefaultsModeInRegion} {
		setPodIdentity(t)
		t.Setenv("AWS_DEFAULTS_MODE", string(mode))
		cfg, _ := captureFactory(t, newFakeKMS())
		_, err := awskmscrypto.InitWithCredentials(tokenCfg("Region="+orgRegion), accessKey())
		require.NoError(t, err)
		assert.Equal(t, mode, cfg.DefaultsMode)
	}
}

// TestCredentials_NilConfig checks that the constructors refuse a nil
// configuration, a typed one included.
func TestCredentials_NilConfig(t *testing.T) {
	t.Parallel()

	for _, tc := range []cryptoprov.TokenConfig{nil, (*mockTokenCfg)(nil)} {
		p, err := awskmscrypto.InitWithCredentials(tc, accessKey())
		require.EqualError(t, err, "nil token configuration")
		assert.Nil(t, p)
		p, err = awskmscrypto.Init(tc)
		require.EqualError(t, err, "nil token configuration")
		assert.Nil(t, p)
	}
}

// TestCredentials_RoleARN checks which ARNs are accepted.
func TestCredentials_RoleARN(t *testing.T) {
	t.Parallel()

	for arn, valid := range map[string]bool{
		orgRole:                                 true,
		"arn:aws-cn:iam::123456789012:role/kms": true,
		"arn:aws-us-gov:iam::123456789012:role/kms":                   true,
		"arn:aws-iso-b:iam::123456789012:role/kms":                    true,
		"arn:aws:iam::123456789012:role/service-role/org/Kms_1+=,.@-": true,
		"arn:aws:iam::123456789012:role/" + strings.Repeat("r", 64):   true,
		"arn:aws:iam::123456789012:role/" + strings.Repeat("r", 65):   false,
		"arn:aws:iam::123456789012:role/":                             false,
		"arn:aws:iam::123456789012:role/path/":                        false,
		"arn:aws:iam::123456789012:role//kms":                         false,
		"arn:aws:iam::123456789012:role/k ms":                         false,
		"arn:aws:iam::123456789012:role/kms\n":                        false,
		"arn:aws:iam:::role/kms":                                      false,
		"arn:aws:iam::12345678901:role/kms":                           false,
		"arn:aws:iam:us-east-1:123456789012:role/kms":                 false,
		"arn::iam::123456789012:role/kms":                             false,
		"arn:other:iam::123456789012:role/kms":                        false,
		"arn:aws:sts::123456789012:assumed-role/kms/session":          false,
	} {
		creds := accessKey()
		creds.RoleARN = arn
		p, err := awskmscrypto.InitWithCredentials(tokenCfg("Region="+orgRegion), creds)
		if valid {
			assert.NoError(t, err, arn)
			continue
		}
		assert.True(t, errors.Is(err, cryptoprov.ErrInvalidCredentials), "%s: %v", arn, err)
		assert.Nil(t, p, arn)
	}
}

// TestCredentials_Tagging checks that the tagging client has the credentials
// of the KMS client.
func TestCredentials_Tagging(t *testing.T) {
	setPodIdentity(t)
	cfg, _ := captureFactory(t, newFakeKMS())
	original := awskmscrypto.TaggingClientFactory
	t.Cleanup(func() { awskmscrypto.TaggingClientFactory = original })
	var tagCfg aws.Config
	awskmscrypto.TaggingClientFactory = func(c aws.Config, _ ...func(*resourcegroupstaggingapi.Options)) awskmscrypto.TaggingClient {
		tagCfg = c
		return newFakeTagging(newFakeKMS())
	}

	_, err := awskmscrypto.InitWithCredentials(tokenCfg("TagSearch=true,Region="+orgRegion), accessKey())
	require.NoError(t, err)
	for _, c := range []aws.Config{*cfg, tagCfg} {
		got, err := c.Credentials.Retrieve(t.Context())
		require.NoError(t, err)
		assert.Equal(t, orgKeyID, got.AccessKeyID)
		assert.Equal(t, orgSecret, got.SecretAccessKey)
		assert.Equal(t, orgRegion, c.Region)
	}
}

// TestCredentials_Errors checks that credentials that can not be used fail
// the load, before a client is made, without a secret in the error.
func TestCredentials_Errors(t *testing.T) {
	setPodIdentity(t)
	original := awskmscrypto.KmsClientFactory
	t.Cleanup(func() { awskmscrypto.KmsClientFactory = original })
	captureFactory(t, nil) // a client would be the error "no client"

	withRole := func(arn string) *cryptoprov.Credentials {
		creds := accessKey()
		creds.RoleARN = arn
		return &cryptoprov.Credentials{AWS: creds}
	}
	const region = "Region=" + orgRegion
	for name, tc := range map[string]struct {
		attributes string
		creds      *cryptoprov.Credentials
		err        string
	}{
		"nil":           {region, nil, "no credentials: invalid provider credentials"},
		"another cloud": {region, &cryptoprov.Credentials{GCP: &cryptoprov.GCPCredentials{ServiceAccountKey: orgSecret}}, "no aws credentials: invalid provider credentials"},
		"incomplete": {
			region,
			&cryptoprov.Credentials{AWS: &cryptoprov.AWSCredentials{SecretAccessKey: orgSecret}},
			"aws: an access key needs its ID and its secret: invalid provider credentials",
		},
		"no region":    {"", &cryptoprov.Credentials{AWS: accessKey()}, "the Region attribute is required with credentials"},
		"not an ARN":   {region, withRole("xpki-kms"), `aws: "xpki-kms" is not the ARN of an IAM role: invalid provider credentials`},
		"ARN of a key": {region, withRole("arn:aws:kms:eu-west-2:123456789012:key/k"), `aws: "arn:aws:kms:eu-west-2:123456789012:key/k" is not the ARN of an IAM role: invalid provider credentials`},
		"ARN of a user": {
			region, withRole("arn:aws:iam::123456789012:user/u"),
			`aws: "arn:aws:iam::123456789012:user/u" is not the ARN of an IAM role: invalid provider credentials`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := awskmscrypto.KmsCredentialsLoader(tokenCfg(tc.attributes), tc.creds)
			require.EqualError(t, err, tc.err)
			assert.Nil(t, p)
			assert.NotContains(t, fmt.Sprintf("%+v", err), orgSecret)
			if name != "no region" {
				assert.True(t, errors.Is(err, cryptoprov.ErrInvalidCredentials))
			}
		})
	}
}

// TestCredentials_Concurrent loads and uses the providers of several orgs at
// once: each request has the identity of its org.
func TestCredentials_Concurrent(t *testing.T) {
	setPodIdentity(t)
	kms := newKMSEndpoint(t)

	const orgs = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range orgs {
		wg.Go(func() {
			<-start
			id := fmt.Sprintf("AKIDORG%d", i)
			p, err := cryptoprov.LoadProviderWithCredentials(tokenCfg(orgAttributes(kms)), &cryptoprov.Credentials{
				AWS: &cryptoprov.AWSCredentials{
					AccessKeyID:     id,
					SecretAccessKey: orgSecret,
					SessionToken:    id,
				},
			})
			if !assert.NoError(t, err) {
				return
			}
			_, err = p.(cryptoprov.KeyManager).ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
			assert.NoError(t, err)
		})
	}
	close(start)
	wg.Wait()

	seen := map[string]bool{}
	for _, req := range kms.Requests() {
		assert.Equal(t, req.token, req.keyID)
		seen[req.keyID] = true
	}
	assert.Len(t, seen, orgs)
}

// stalledIdentity is an STS that does not answer the web identity of the process
// until answer is closed. stopped gets a value for each request that the client
// gives up.
func stalledIdentity(t *testing.T) (answer func(), stopped <-chan struct{}) {
	t.Helper()
	isolateAWSEnv(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	writeFile(t, tokenFile, "web-identity-token")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", tokenFile)
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::210987654321:role/pod")

	answered := make(chan struct{})
	gone := make(chan struct{}, 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !assert.NoError(t, r.ParseForm()) {
			return
		}
		assert.Equal(t, "AssumeRoleWithWebIdentity", r.PostForm.Get("Action"))
		select {
		case <-r.Context().Done():
			gone <- struct{}{}
			return
		case <-answered:
		}
		w.Header().Set("Content-Type", "text/xml")
		_, _ = fmt.Fprintf(w, `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials>`+
			`<AccessKeyId>%s</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>%s</Expiration>`+
			`</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`, podKeyID, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	}))
	t.Cleanup(server.Close)
	answer = sync.OnceFunc(func() { close(answered) })
	t.Cleanup(answer) // before the server is closed
	t.Setenv("AWS_ENDPOINT_URL_STS", server.URL)
	return answer, gone
}

func requireStopped(t *testing.T, stopped <-chan struct{}) {
	t.Helper()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		require.Fail(t, "the request for the identity of the process does not end")
	}
}

// TestCredentials_IdentityTimeout checks that a request for the identity of the
// process that is not answered ends, although the credentials cache of the SDK
// drops the deadline of the operation, so that the next renewal does not wait for
// it, and that the bound is not one of the KMS client.
func TestCredentials_IdentityTimeout(t *testing.T) {
	answer, stopped := stalledIdentity(t)

	cfg, err := awskmscrypto.LoadConfig(orgRegion, &cryptoprov.AWSCredentials{RoleARN: orgRole}, 200*time.Millisecond)
	require.NoError(t, err)
	assert.Empty(t, cfg.APIOptions)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err = cfg.Credentials.Retrieve(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NoError(t, ctx.Err(), "the renewal ends before the operation")
	requireStopped(t, stopped)

	answer()
	got, err := cfg.Credentials.Retrieve(t.Context())
	require.NoError(t, err)
	assert.Equal(t, podKeyID, got.AccessKeyID)
}
