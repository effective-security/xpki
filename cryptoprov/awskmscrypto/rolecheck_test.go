//go:build !xpki_without_aws

package awskmscrypto_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const roleRegion = "Region=" + orgRegion

// checkedRole is a role that the process assumes.
func checkedRole() *cryptoprov.AWSCredentials {
	return &cryptoprov.AWSCredentials{
		RoleARN:    orgRole,
		ExternalID: externalID,
	}
}

// stsError answers with an error of STS.
func stsError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "text/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<ErrorResponse><Error><Type>Sender</Type><Code>%s</Code><Message>refused</Message></Error></ErrorResponse>`, code)
}

// which external ID a request to assume a role has.
const (
	rightID  = "right"
	noID     = "none"
	randomID = "random"
)

func kindOfID(req signedRequest) string {
	switch {
	case !req.form.Has("ExternalId"):
		return noID
	case req.form.Get("ExternalId") == externalID:
		return rightID
	default:
		return randomID
	}
}

// newPolicyEndpoint is an STS that answers a request by its kind; a kind
// without an answer is denied.
func newPolicyEndpoint(t *testing.T, answers map[string]func(http.ResponseWriter)) *fakeService {
	t.Helper()
	s := newFakeService(t, func(w http.ResponseWriter, req signedRequest) {
		if answer, ok := answers[kindOfID(req)]; ok {
			answer(w)
			return
		}
		stsError(w, http.StatusForbidden, "AccessDenied")
	})
	t.Setenv("AWS_ENDPOINT_URL_STS", s.URL)
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	return s
}

// TestCheckRoleExternalID checks a role whose trust policy requires the
// external ID: the process asks for it with the right one, without one, and
// with a random one.
func TestCheckRoleExternalID(t *testing.T) {
	setPodIdentity(t)
	sts := newPolicyEndpoint(t, map[string]func(http.ResponseWriter){rightID: writeRole})

	for range 2 {
		require.NoError(t, awskmscrypto.CheckRoleExternalID(t.Context(), tokenCfg(roleRegion), checkedRole()))
	}

	requests := sts.Requests()
	require.Len(t, requests, 6)
	kinds := map[string]int{}
	randomIDs := map[string]bool{}
	for _, req := range requests {
		kind := kindOfID(req)
		kinds[kind]++
		if kind == randomID {
			randomIDs[req.form.Get("ExternalId")] = true
			assert.GreaterOrEqual(t, len(req.form.Get("ExternalId")), 26, "128 bits")
		}
		assert.Equal(t, podKeyID, req.keyID)
		assert.Equal(t, orgRegion, req.region)
		assert.Equal(t, "AssumeRole", req.form.Get("Action"))
		assert.Equal(t, orgRole, req.form.Get("RoleArn"))
		assert.Equal(t, "xpki", req.form.Get("RoleSessionName"))
		assert.Equal(t, "900", req.form.Get("DurationSeconds"))
	}
	assert.Equal(t, map[string]int{rightID: 2, noID: 2, randomID: 2}, kinds)
	assert.Len(t, randomIDs, 2, "a random ID is used once")
}

// TestCheckRoleExternalID_Refused checks the answers of STS that do not show
// that the trust policy requires the external ID. Only a denial counts as one.
func TestCheckRoleExternalID_Refused(t *testing.T) {
	setPodIdentity(t)

	throttled := func(w http.ResponseWriter) { stsError(w, http.StatusBadRequest, "Throttling") }
	expired := func(w http.ResponseWriter) { stsError(w, http.StatusForbidden, "ExpiredToken") }
	unavailable := func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }
	empty := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = io.WriteString(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult></AssumeRoleResult></AssumeRoleResponse>`)
	}
	type answers = map[string]func(http.ResponseWriter)
	for _, tc := range []struct {
		name    string
		answers answers
		// is is the sentinel of the error, nil for a check that did not end
		is  error
		err string
	}{
		{
			name:    "no condition",
			answers: answers{rightID: writeRole, noID: writeRole, randomID: writeRole},
			is:      awskmscrypto.ErrExternalIDNotRequired,
			err:     "role " + orgRole + " is assumed without an external ID: ",
		},
		{
			name:    "no external ID is accepted",
			answers: answers{rightID: writeRole, noID: writeRole},
			is:      awskmscrypto.ErrExternalIDNotRequired,
			err:     "is assumed without an external ID: ",
		},
		{
			name:    "every external ID is accepted",
			answers: answers{rightID: writeRole, randomID: writeRole},
			is:      awskmscrypto.ErrExternalIDNotRequired,
			err:     "is assumed with a random external ID: ",
		},
		{
			name:    "open, without credentials in the answer",
			answers: answers{rightID: writeRole, noID: empty},
			is:      awskmscrypto.ErrExternalIDNotRequired,
		},
		{
			// also a role that does not exist
			name: "always denied",
			is:   awskmscrypto.ErrRoleDenied,
			err:  "role " + orgRole + " with its external ID: ",
		},
		{name: "right ID without credentials", answers: answers{rightID: empty}, err: "incomplete credentials"},
		{name: "right ID throttled", answers: answers{rightID: throttled}, err: "Throttling"},
		{name: "right ID with an expired identity", answers: answers{rightID: expired}, err: "ExpiredToken"},
		{name: "no ID throttled", answers: answers{rightID: writeRole, noID: throttled}, err: "Throttling"},
		{name: "no ID with an expired identity", answers: answers{rightID: writeRole, noID: expired}, err: "ExpiredToken"},
		{name: "random ID unavailable", answers: answers{rightID: writeRole, randomID: unavailable}, err: "503"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newPolicyEndpoint(t, tc.answers)
			err := awskmscrypto.CheckRoleExternalID(t.Context(), tokenCfg(roleRegion), checkedRole())
			require.Error(t, err)
			assert.ErrorContains(t, err, tc.err)
			assert.NotContains(t, fmt.Sprintf("%+v", err), externalID)
			for _, sentinel := range []error{awskmscrypto.ErrExternalIDNotRequired, awskmscrypto.ErrRoleDenied} {
				if sentinel == tc.is {
					assert.ErrorIs(t, err, sentinel)
				} else {
					assert.NotErrorIs(t, err, sentinel)
				}
			}
		})
	}
}

// TestCheckRoleExternalID_Identity checks that a process that STS denies its own
// identity to (a web identity, as in a Kubernetes pod) gets an error that is not
// about the role, although it has the same code.
func TestCheckRoleExternalID_Identity(t *testing.T) {
	isolateAWSEnv(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	writeFile(t, tokenFile, "web-identity-token")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", tokenFile)
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::210987654321:role/pod")

	var assumed atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if assert.NoError(t, r.ParseForm()) && r.PostForm.Get("Action") == "AssumeRole" {
			assumed.Add(1)
		}
		stsError(w, http.StatusForbidden, "AccessDenied")
	}))
	t.Cleanup(server.Close)
	t.Setenv("AWS_ENDPOINT_URL_STS", server.URL)
	t.Setenv("AWS_MAX_ATTEMPTS", "1")

	err := awskmscrypto.CheckRoleExternalID(t.Context(), tokenCfg(roleRegion), checkedRole())
	require.ErrorContains(t, err, "identity of the process: ")
	assert.ErrorContains(t, err, "AccessDenied")
	assert.NotErrorIs(t, err, awskmscrypto.ErrRoleDenied)
	assert.Zero(t, assumed.Load())
}

// TestCheckRoleExternalID_Context checks that a check whose context ends is an
// error and not a denial.
func TestCheckRoleExternalID_Context(t *testing.T) {
	setPodIdentity(t)
	release := make(chan struct{})
	sts := newPolicyEndpoint(t, map[string]func(http.ResponseWriter){
		rightID: writeRole,
		noID:    func(http.ResponseWriter) { <-release },
	})
	t.Cleanup(func() { close(release) }) // before the server is closed

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	err := awskmscrypto.CheckRoleExternalID(ctx, tokenCfg(roleRegion), checkedRole())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.NotErrorIs(t, err, awskmscrypto.ErrRoleDenied)
	assert.NotErrorIs(t, err, awskmscrypto.ErrExternalIDNotRequired)

	before := len(sts.Requests())
	canceled, stop := context.WithCancel(t.Context())
	stop()
	require.ErrorIs(t, awskmscrypto.CheckRoleExternalID(canceled, tokenCfg(roleRegion), checkedRole()), context.Canceled)
	assert.Len(t, sts.Requests(), before)
}

// TestCheckRoleExternalID_Invalid checks what is refused without a request.
func TestCheckRoleExternalID_Invalid(t *testing.T) {
	setPodIdentity(t)
	sts := newPolicyEndpoint(t, nil)

	withKey := accessKey()
	withKey.RoleARN = orgRole
	withKey.ExternalID = externalID
	for _, tc := range []struct {
		name  string
		attrs string
		creds *cryptoprov.AWSCredentials
		err   string
		is    error
	}{
		{name: "nil", attrs: roleRegion, err: "no aws credentials: invalid provider credentials", is: cryptoprov.ErrInvalidCredentials},
		{name: "access key", attrs: roleRegion, creds: accessKey(), err: "aws: only a role assumed with the identity of the process has an external ID to check: invalid provider credentials", is: cryptoprov.ErrInvalidCredentials},
		{name: "role of an access key", attrs: roleRegion, creds: withKey, err: "aws: only a role assumed with the identity of the process has an external ID to check: invalid provider credentials", is: cryptoprov.ErrInvalidCredentials},
		{name: "no external ID", attrs: roleRegion, creds: &cryptoprov.AWSCredentials{RoleARN: orgRole}, err: "aws: a role assumed with the identity of the process needs an external ID: invalid provider credentials", is: cryptoprov.ErrInvalidCredentials},
		{name: "not an ARN", attrs: roleRegion, creds: &cryptoprov.AWSCredentials{RoleARN: "kms", ExternalID: externalID}, err: `aws: "kms" is not the ARN of an IAM role: invalid provider credentials`, is: cryptoprov.ErrInvalidCredentials},
		{name: "no region", creds: checkedRole(), err: "the Region attribute is required with credentials"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := awskmscrypto.CheckRoleExternalID(t.Context(), tokenCfg(tc.attrs), tc.creds)
			require.EqualError(t, err, tc.err)
			if tc.is != nil {
				assert.ErrorIs(t, err, tc.is)
			}
		})
	}
	require.EqualError(t, awskmscrypto.CheckRoleExternalID(t.Context(), nil, checkedRole()), "nil token configuration")
	assert.Empty(t, sts.Requests())
}

// TestCheckRoleExternalID_Credentials checks an answer of STS without usable
// credentials. For the right external ID the check ends at once without a
// result; for another one the role was assumed, so it is refused (XPKI-141).
func TestCheckRoleExternalID_Credentials(t *testing.T) {
	setPodIdentity(t)

	const (
		keyID      = "<AccessKeyId>ASIAROLE</AccessKeyId>"
		secret     = "<SecretAccessKey>role-secret</SecretAccessKey>"
		token      = "<SessionToken>role-token</SessionToken>"
		expiration = "<Expiration>2036-12-23T00:00:00Z</Expiration>"
	)
	for name, credentials := range map[string]string{
		"missing":          "",
		"empty":            "<Credentials/>",
		"no access key ID": "<Credentials>" + secret + token + expiration + "</Credentials>",
		"no secret":        "<Credentials>" + keyID + token + expiration + "</Credentials>",
		"no session token": "<Credentials>" + keyID + secret + expiration + "</Credentials>",
		"no expiration":    "<Credentials>" + keyID + secret + token + "</Credentials>",
		"empty fields":     "<Credentials><AccessKeyId/><SecretAccessKey/><SessionToken/>" + expiration + "</Credentials>",
	} {
		answer := func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/xml")
			_, _ = io.WriteString(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult>`+
				credentials+`</AssumeRoleResult></AssumeRoleResponse>`)
		}
		t.Run(name, func(t *testing.T) {
			sts := newPolicyEndpoint(t, map[string]func(http.ResponseWriter){rightID: answer})
			err := awskmscrypto.CheckRoleExternalID(t.Context(), tokenCfg(roleRegion), checkedRole())
			require.ErrorContains(t, err, "with its external ID: incomplete credentials in the response")
			assert.NotErrorIs(t, err, awskmscrypto.ErrRoleDenied)
			assert.NotErrorIs(t, err, awskmscrypto.ErrExternalIDNotRequired)
			assert.NotContains(t, fmt.Sprintf("%+v", err), "role-secret")
			assert.Len(t, sts.Requests(), 1)

			for _, probe := range []string{noID, randomID} {
				newPolicyEndpoint(t, map[string]func(http.ResponseWriter){
					rightID: writeRole,
					probe:   answer,
				})
				err = awskmscrypto.CheckRoleExternalID(t.Context(), tokenCfg(roleRegion), checkedRole())
				require.ErrorIs(t, err, awskmscrypto.ErrExternalIDNotRequired, probe)
			}
		})
	}
}

// TestCheckRoleExternalID_StalledIdentity checks that the request for the
// identity of the process does not outlive the check, which has its own deadline
// for it.
func TestCheckRoleExternalID_StalledIdentity(t *testing.T) {
	_, stopped := stalledIdentity(t)

	err := awskmscrypto.CheckRole(t.Context(), tokenCfg(roleRegion), checkedRole(), 200*time.Millisecond)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, "identity of the process")
	assert.NotErrorIs(t, err, awskmscrypto.ErrRoleDenied)
	requireStopped(t, stopped)
}
