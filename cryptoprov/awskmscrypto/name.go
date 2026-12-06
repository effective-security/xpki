package awskmscrypto

// ProviderName is the manufacturer name the package registers its loader
// under: a token config with this Manufacturer selects the provider. A build
// with the xpki_without_aws tag registers the name too, with a loader that
// fails with cryptoprov.ErrProviderExcluded.
const ProviderName = "AWSKMS"
