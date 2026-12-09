package awskmscrypto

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
