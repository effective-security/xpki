//go:build !xpki_without_aws

package awskmscrypto

import (
	"context"
	"regexp"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go/middleware"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
)

const (
	// roleSessionName is the session name of an assumed role, which
	// CloudTrail shows in the account of the role.
	roleSessionName = "xpki"

	// roleTimeout bounds one renewal of the credentials of a role, and one
	// request for the identity of the process that assumes it, with the retries
	// of the SDK.
	roleTimeout = 30 * time.Second

	// discardTimeout bounds the deletion of a key whose creation did not
	// complete, which does not end with the context of the caller.
	discardTimeout = 30 * time.Second

	// boundedOperationsID is the name of the middleware of boundedOperations.
	boundedOperationsID = "xpki.OperationTimeout"
)

// roleARN is the ARN of an IAM role: a partition, no Region, an account, and
// a name after an optional path, with the characters IAM allows.
var roleARN = regexp.MustCompile(`^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role/([!-~]+/)?[a-zA-Z0-9_+=,.@-]{1,64}$`)

// InitWithCredentials creates a provider for tc that authenticates with creds
// and not with the default AWS SDK chain: an access key, a role, or a role
// assumed with the access key. Only a role without an access key uses the
// chain, to assume the role. Its Attributes are those of Init, and Region is
// required: the region of the process is not the one of the credentials.
// The other settings of the SDK, such as retries and AWS_ENDPOINT_URL, are
// those of the process.
//
// Incomplete credentials and a RoleARN that is not one are a wrapped
// cryptoprov.ErrInvalidCredentials. No request is made: a role is assumed at
// the first key operation, and again before its credentials expire. An
// operation waits for that as long as its context allows, and at most 30
// seconds.
func InitWithCredentials(tc cryptoprov.TokenConfig, creds *cryptoprov.AWSCredentials) (*Provider, error) {
	if err := validateCredentials(creds); err != nil {
		return nil, err
	}
	return initProvider(tc, creds)
}

// validateCredentials checks that creds are complete and that their role is one.
func validateCredentials(creds *cryptoprov.AWSCredentials) error {
	if err := creds.Validate(); err != nil {
		return err
	}
	if creds.RoleARN != "" && !roleARN.MatchString(creds.RoleARN) {
		return errors.Wrapf(cryptoprov.ErrInvalidCredentials, "aws: %q is not the ARN of an IAM role", creds.RoleARN)
	}
	return nil
}

// KmsCredentialsLoader is the cryptoprov.CredentialsLoader of the provider:
// InitWithCredentials with the AWS credentials of creds.
func KmsCredentialsLoader(tc cryptoprov.TokenConfig, creds *cryptoprov.Credentials) (cryptoprov.Provider, error) {
	if creds == nil {
		return nil, errors.Wrap(cryptoprov.ErrInvalidCredentials, "no credentials")
	}
	p, err := InitWithCredentials(tc, creds.AWS)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// withoutMetadata keeps the defaults mode of the process, and turns off the
// request to the metadata server of EC2 that the SDK makes for the mode "auto"
// when it loads a configuration. The mode is then resolved from the environment
// (AWS_EXECUTION_ENV and AWS_REGION), or is "standard". The identity of the
// process is looked for with another client, at the first operation.
func withoutMetadata(o *awsconfig.DefaultsModeOptions) {
	o.IMDSClient = imds.New(imds.Options{ClientEnableState: imds.ClientDisabled})
}

// accessKeyProvider returns the access key of creds.
func accessKeyProvider(creds *cryptoprov.AWSCredentials) aws.CredentialsProvider {
	return credentials.NewStaticCredentialsProvider(creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken)
}

// boundedRole is an AssumeRoleProvider whose Retrieve ends after timeout. The
// credentials cache calls it with a context that has neither the deadline nor
// the cancellation of the operation, and every other operation waits for the
// same call, so without a bound an STS that does not answer would stop the
// provider for good. The embedded provider keeps the refresh behavior that the
// cache looks for in the methods of its type.
type boundedRole struct {
	*stscreds.AssumeRoleProvider
	timeout time.Duration
}

// Retrieve implements aws.CredentialsProvider.
func (r boundedRole) Retrieve(ctx context.Context) (aws.Credentials, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	return r.AssumeRoleProvider.Retrieve(ctx)
}

// boundedOperations is an API option that ends each operation of a client, with
// its retries, after timeout. The clients that the SDK makes to get the identity
// of the process need it for the reason that boundedRole has: the credentials
// cache of the SDK drops the deadline of the operation. It is the last of its
// step, so a client that has a shorter default, as the one of the EC2 metadata
// server, keeps it.
func boundedOperations(timeout time.Duration) func(*middleware.Stack) error {
	return func(stack *middleware.Stack) error {
		return stack.Initialize.Add(middleware.InitializeMiddlewareFunc(boundedOperationsID,
			func(ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler) (middleware.InitializeOutput, middleware.Metadata, error) {
				ctx, cancel := context.WithTimeout(ctx, timeout)
				defer cancel()
				return next.HandleInitialize(ctx, in)
			}), middleware.After)
	}
}

// assumeRole returns the credentials of the role of creds, assumed with the
// credentials of cfg within timeout and renewed before they expire.
func assumeRole(cfg aws.Config, creds *cryptoprov.AWSCredentials, timeout time.Duration) aws.CredentialsProvider {
	role := stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), creds.RoleARN, func(o *stscreds.AssumeRoleOptions) {
		o.RoleSessionName = roleSessionName
		if creds.ExternalID != "" {
			o.ExternalID = aws.String(creds.ExternalID)
		}
	})
	return aws.NewCredentialsCache(boundedRole{
		AssumeRoleProvider: role,
		timeout:            timeout,
	})
}
