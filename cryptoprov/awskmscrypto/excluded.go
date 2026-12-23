//go:build xpki_without_aws

package awskmscrypto

import (
	"context"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
)

// excludedReason is why the provider is not in the build.
const excludedReason = "build tag xpki_without_aws"

func init() {
	_ = cryptoprov.Register(ProviderName, KmsLoader)
	_ = cryptoprov.RegisterWithCredentials(ProviderName, KmsCredentialsLoader)
}

// KmsLoader is the loader of a build without the provider: the package was
// compiled with the xpki_without_aws tag, which leaves the AWS SDK out of
// the binary. It returns an error that is cryptoprov.ErrProviderExcluded.
func KmsLoader(cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
	return nil, errors.Wrapf(cryptoprov.ErrProviderExcluded, "%s: %s", ProviderName, excludedReason)
}

// CheckRoleExternalID returns the error of KmsLoader: no role is checked.
func CheckRoleExternalID(_ context.Context, tc cryptoprov.TokenConfig, _ *cryptoprov.AWSCredentials) error {
	_, err := KmsLoader(tc)
	return err
}

// KmsCredentialsLoader is KmsLoader for a provider with credentials; it
// returns the same error.
func KmsCredentialsLoader(tc cryptoprov.TokenConfig, _ *cryptoprov.Credentials) (cryptoprov.Provider, error) {
	return KmsLoader(tc)
}
