package cryptoprov

import (
	"fmt"
	"io"
	"strings"

	"github.com/cockroachdb/errors"
)

// ErrInvalidCredentials is in the chain of the error for Credentials that
// are missing, incomplete or not those of the provider they are given to.
var ErrInvalidCredentials = errors.New("invalid provider credentials")

const (
	// redacted is what String has in the place of a secret, and noCredentials
	// what it returns for empty Credentials.
	redacted      = "***"
	noCredentials = "none"
)

// Credentials are what a cloud provider authenticates with in the place of
// the identity of the process (the AWS SDK default chain, Google Application
// Default Credentials). Exactly one field is set, the one of the cloud of the
// provider. LoadProviderWithCredentials takes them.
//
// The JSON and YAML decoders are strict, see UnmarshalJSON. Another decoder,
// such as one of TOML, has to refuse unknown and empty fields itself.
//
// The JSON and YAML forms have the secrets, so that an application can keep
// credentials with its own protection (dataprotection); do not log them.
// String and the fmt verbs print a redacted form. fmt calls no method for a
// value in an unexported field of another struct, and for %p of a value that
// is not a pointer, so these print the secrets.
type Credentials struct {
	AWS *AWSCredentials `json:"aws,omitempty" yaml:"aws,omitempty"`
	GCP *GCPCredentials `json:"gcp,omitempty" yaml:"gcp,omitempty"`
}

// AWSCredentials are the credentials of an AWS KMS provider: an access key, a
// role, or a role that is assumed with the access key.
type AWSCredentials struct {
	// AccessKeyID and SecretAccessKey are an access key, both or neither, and
	// SessionToken the token of a temporary one. A temporary access key is
	// not renewed: the provider fails when it expires.
	AccessKeyID     string `json:"access_key_id,omitempty"     yaml:"access_key_id,omitempty"`
	SecretAccessKey string `json:"secret_access_key,omitempty" yaml:"secret_access_key,omitempty"`
	SessionToken    string `json:"session_token,omitempty"     yaml:"session_token,omitempty"`
	// RoleARN is an IAM role that the provider assumes, and renews before
	// it expires: with the access key, or without one with the identity of
	// the process.
	RoleARN string `json:"role_arn,omitempty" yaml:"role_arn,omitempty"`
	// ExternalID is the external ID that the trust policy of the role asks
	// for. It is required for a role assumed with the identity of the
	// process: that identity may be trusted by the roles of several
	// customers, and the external ID is what keeps one of them from naming
	// the role of another. The application chooses it for each customer; it
	// must not come from the customer. It protects only a role whose trust
	// policy has the condition on sts:ExternalId, which the provider can not
	// see: when a role is entered, check that it can not be assumed without
	// the external ID or with another one.
	ExternalID string `json:"external_id,omitempty" yaml:"external_id,omitempty"`
}

// GCPCredentials are the credentials of a Google Cloud KMS provider: a
// service account key, a service account to impersonate, or one that is
// impersonated with the key.
type GCPCredentials struct {
	// ServiceAccountKey is the content of a JSON key file of the type
	// "service_account". Another type is refused, and so is a key that names
	// a token server other than Google's.
	ServiceAccountKey string `json:"service_account_key,omitempty" yaml:"service_account_key,omitempty"`
	// ImpersonateServiceAccount is the email of a service account that the
	// provider gets short-lived tokens of: with the service account key, or
	// without one with the identity of the process. That identity may be
	// trusted by several customers and Google Cloud has no external ID, so
	// an application checks that the customer owns the account, or uses a
	// delegate for each customer.
	ImpersonateServiceAccount string `json:"impersonate_service_account,omitempty" yaml:"impersonate_service_account,omitempty"`
	// Delegates are the emails of the service accounts between the identity
	// and ImpersonateServiceAccount, in order: each has the role Service
	// Account Token Creator on the next one. The application chooses them;
	// they must not come from the customer.
	Delegates []string `json:"delegates,omitempty" yaml:"delegates,omitempty"`
}

func invalidCredentials(reason string) error {
	return errors.Wrap(ErrInvalidCredentials, reason)
}

// Validate checks that c has the credentials of one cloud and that they are
// complete. It makes no request. The error is ErrInvalidCredentials and has
// no secret.
func (c *Credentials) Validate() error {
	switch {
	case c == nil || (c.AWS == nil && c.GCP == nil):
		return invalidCredentials("no credentials")
	case c.AWS != nil && c.GCP != nil:
		return invalidCredentials("credentials of more than one cloud")
	case c.AWS != nil:
		return c.AWS.Validate()
	default:
		return c.GCP.Validate()
	}
}

// HasAccessKey reports whether c has an access key.
func (c *AWSCredentials) HasAccessKey() bool {
	return c.AccessKeyID != "" && c.SecretAccessKey != ""
}

// Validate checks that c is an access key, a role, or both, and that a role
// without an access key has an external ID.
func (c *AWSCredentials) Validate() error {
	switch {
	case c == nil:
		return invalidCredentials("no aws credentials")
	case (c.AccessKeyID == "") != (c.SecretAccessKey == ""):
		return invalidCredentials("aws: an access key needs its ID and its secret")
	case c.SessionToken != "" && !c.HasAccessKey():
		return invalidCredentials("aws: a session token needs an access key")
	case c.ExternalID != "" && c.RoleARN == "":
		return invalidCredentials("aws: an external ID needs a role")
	case c.RoleARN == "" && !c.HasAccessKey():
		return invalidCredentials("aws: an access key or a role is required")
	case c.ExternalID == "" && !c.HasAccessKey():
		return invalidCredentials("aws: a role assumed with the identity of the process needs an external ID")
	}
	return nil
}

// Validate checks that c is a service account key, a service account to
// impersonate, or both. The provider checks the content of the key.
func (c *GCPCredentials) Validate() error {
	switch {
	case c == nil:
		return invalidCredentials("no gcp credentials")
	case c.ServiceAccountKey == "" && c.ImpersonateServiceAccount == "":
		return invalidCredentials("gcp: a service account key or a service account to impersonate is required")
	case len(c.Delegates) > 0 && c.ImpersonateServiceAccount == "":
		return invalidCredentials("gcp: delegates need a service account to impersonate")
	}
	return nil
}

// describe returns name{field: value, ...} with the fields that have a value.
func describe(name string, fields ...[2]string) string {
	set := make([]string, 0, len(fields))
	for _, f := range fields {
		if f[1] != "" {
			set = append(set, f[0]+": "+f[1])
		}
	}
	return name + "{" + strings.Join(set, ", ") + "}"
}

// redact returns the redacted form of a secret, and "" for no secret.
func redact(secret string) string {
	if secret == "" {
		return ""
	}
	return redacted
}

// formatRedacted prints text, the redacted form of credentials, as verb does a
// string. Without a Formatter fmt prints the fields of the struct, with the
// secrets, for a verb that is not one of strings, such as %d.
func formatRedacted(s fmt.State, verb rune, text string) {
	if verb == 'v' && (s.Flag('+') || s.Flag('#')) {
		_, _ = io.WriteString(s, text)
		return
	}
	_, _ = fmt.Fprintf(s, fmt.FormatString(s, verb), text)
}

// String returns c without its secrets.
func (c Credentials) String() string {
	set := make([]string, 0, 2)
	if c.AWS != nil {
		set = append(set, c.AWS.String())
	}
	if c.GCP != nil {
		set = append(set, c.GCP.String())
	}
	if len(set) == 0 {
		return noCredentials
	}
	return strings.Join(set, ", ")
}

// Format implements fmt.Formatter: every verb has the redacted form.
func (c Credentials) Format(s fmt.State, verb rune) { formatRedacted(s, verb, c.String()) }

// String returns c without its secrets.
func (c AWSCredentials) String() string {
	return describe("aws",
		[2]string{"access_key_id", c.AccessKeyID},
		[2]string{"secret_access_key", redact(c.SecretAccessKey)},
		[2]string{"session_token", redact(c.SessionToken)},
		[2]string{"role_arn", c.RoleARN},
		[2]string{"external_id", redact(c.ExternalID)},
	)
}

// Format implements fmt.Formatter: every verb has the redacted form.
func (c AWSCredentials) Format(s fmt.State, verb rune) { formatRedacted(s, verb, c.String()) }

// String returns c without its secrets.
func (c GCPCredentials) String() string {
	return describe("gcp",
		[2]string{"service_account_key", redact(c.ServiceAccountKey)},
		[2]string{"impersonate_service_account", c.ImpersonateServiceAccount},
		[2]string{"delegates", strings.Join(c.Delegates, " ")},
	)
}

// Format implements fmt.Formatter: every verb has the redacted form.
func (c GCPCredentials) Format(s fmt.State, verb rune) { formatRedacted(s, verb, c.String()) }
