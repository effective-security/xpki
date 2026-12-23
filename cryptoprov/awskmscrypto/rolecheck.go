//go:build !xpki_without_aws

package awskmscrypto

import (
	"context"
	"crypto/rand"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
)

const (
	// roleCheckSeconds is the shortest session STS gives; the credentials of a
	// check are dropped.
	roleCheckSeconds = 900

	// stsAccessDeniedCode is the code of the STS access denied error, which is
	// not modelled in the STS types and is not the one of KMS.
	stsAccessDeniedCode = "AccessDenied"
)

// errIncompleteCredentials is the cause of an error for an answer of STS that
// has not every field of the credentials, all of which STS always returns.
var errIncompleteCredentials = errors.New("incomplete credentials in the response")

// CheckRoleExternalID checks that the role of creds, which the process assumes,
// can be assumed with its external ID only. An application calls it when a
// customer names the role, and again from time to time, since the customer can
// change the trust policy: STS ignores an external ID that the policy does not
// ask for, and any customer that knows the ARN of such a role would get its keys
// (the confused deputy). tc and creds are those of InitWithCredentials; of tc
// only the Region attribute is used.
//
// It asks STS for the role with the identity of the process three times: with
// the external ID, which must work, without one, and with a random one, which
// must both be denied. It returns nil only then. ErrRoleDenied is a role that
// is denied with its external ID, and ErrExternalIDNotRequired one that is
// assumed in another way. Any other error, such as a timeout or a throttled
// request, says nothing about the role: do not accept the role, and check again.
// Credentials that are not a role assumed by the process are a wrapped
// cryptoprov.ErrInvalidCredentials.
//
// The check sees the answers of STS and not the policy. The policies of the
// process must not have a condition on sts:ExternalId, which would deny the last
// two requests for a role that is open. A trust policy that accepts a pattern,
// such as "org-*", is not found: choose external IDs that are random as a whole.
//
// Each request ends with ctx, and at most after 30 seconds. A change of a trust
// policy takes some time to have an effect in AWS. The credentials of the role
// are not used, and whether the role may use KMS is not checked.
func CheckRoleExternalID(ctx context.Context, tc cryptoprov.TokenConfig, creds *cryptoprov.AWSCredentials) error {
	return checkRole(ctx, tc, creds, roleTimeout)
}

// checkRole is CheckRoleExternalID, with at most timeout for each request.
func checkRole(ctx context.Context, tc cryptoprov.TokenConfig, creds *cryptoprov.AWSCredentials, timeout time.Duration) error {
	if isNil(tc) {
		return errors.New("nil token configuration")
	}
	if err := validateCredentials(creds); err != nil {
		return err
	}
	if creds.HasAccessKey() {
		return errors.Wrap(cryptoprov.ErrInvalidCredentials, "aws: only a role assumed with the identity of the process has an external ID to check")
	}
	opts, err := parseOptions(tc.Attributes())
	if err != nil {
		return err
	}
	cfg, err := loadConfig(opts.region, creds, timeout)
	if err != nil {
		return err
	}
	// one identity for the three requests: STS may also deny the process its own
	// identity, with the same code, and that is not a denial of the role
	identity, err := processIdentity(ctx, cfg, timeout)
	if err != nil {
		return err
	}
	cfg.Credentials = identity
	client := sts.NewFromConfig(cfg)

	// the right ID is first: a role that does not exist is denied in every way
	if err := tryRole(ctx, client, creds.RoleARN, aws.String(creds.ExternalID), timeout); err != nil {
		err = errors.WithMessagef(err, "role %s with its external ID", creds.RoleARN)
		if isRoleDenied(err) {
			return cryptoprov.MarkError(err, ErrRoleDenied)
		}
		return err
	}
	for _, probe := range []struct {
		name       string
		externalID *string
	}{
		{name: "without an external ID"},
		{name: "with a random external ID", externalID: aws.String(rand.Text())},
	} {
		err := tryRole(ctx, client, creds.RoleARN, probe.externalID, timeout)
		switch {
		case err == nil, errors.Is(err, errIncompleteCredentials):
			return errors.Wrapf(ErrExternalIDNotRequired, "role %s is assumed %s", creds.RoleARN, probe.name)
		case !isRoleDenied(err):
			return errors.WithMessagef(err, "role %s %s", creds.RoleARN, probe.name)
		}
	}
	return nil
}

// processIdentity returns the credentials that cfg has now. They are not
// renewed.
func processIdentity(ctx context.Context, cfg aws.Config, timeout time.Duration) (aws.CredentialsProvider, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	identity, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return nil, ctxError(ctx, errors.WithMessage(err, "identity of the process"))
	}
	return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return identity, nil
	}), nil
}

// tryRole assumes the role arn with externalID, or without one when it is nil,
// and drops the credentials. An answer without all of them is
// errIncompleteCredentials: STS did not deny the role, and did not show that it
// can be used either.
func tryRole(ctx context.Context, client *sts.Client, arn string, externalID *string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := client.AssumeRole(ctx, &sts.AssumeRoleInput{
		RoleArn:         aws.String(arn),
		RoleSessionName: aws.String(roleSessionName),
		ExternalId:      externalID,
		DurationSeconds: aws.Int32(roleCheckSeconds),
	})
	if err != nil {
		return ctxError(ctx, errors.WithStack(err))
	}
	if out == nil || !isComplete(out.Credentials) {
		return errors.WithStack(errIncompleteCredentials)
	}
	return nil
}

// isComplete reports whether creds has every field that STS requires.
func isComplete(creds *types.Credentials) bool {
	return creds != nil &&
		aws.ToString(creds.AccessKeyId) != "" &&
		aws.ToString(creds.SecretAccessKey) != "" &&
		aws.ToString(creds.SessionToken) != "" &&
		!aws.ToTime(creds.Expiration).IsZero()
}

// isRoleDenied reports whether err is the denial of STS, and not another
// failure, also one of the same HTTP status, such as an expired identity.
func isRoleDenied(err error) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == stsAccessDeniedCode
}
