package awskmscrypto

import "github.com/cockroachdb/errors"

// The results of CheckRoleExternalID that are about the role. They are in every
// build, so that code that tests them compiles without the provider.
var (
	// ErrExternalIDNotRequired is the error of a role that is assumed without
	// its external ID, or with another one: whoever knows its ARN can use it
	// through the application, which must refuse it.
	ErrExternalIDNotRequired = errors.New("the trust policy of the role does not require the external ID")
	// ErrRoleDenied is the error of a role that is denied with its external ID:
	// it does not exist, its trust policy does not name the process or has
	// another external ID, or the process may not assume it.
	ErrRoleDenied = errors.New("the role can not be assumed")
)

// ProviderName is the manufacturer name the package registers its loader
// under: a token config with this Manufacturer selects the provider. A build
// with the xpki_without_aws tag registers the name too, with a loader that
// fails with cryptoprov.ErrProviderExcluded.
const ProviderName = "AWSKMS"

// ExcludedReason returns why the build left the provider out: "build tag
// xpki_without_aws". It is empty in a build that has the provider. It is
// the reason that the error of KmsLoader gives in such a build, for an
// application that shows what its build has before it loads a
// configuration.
func ExcludedReason() string {
	return excludedReason
}
