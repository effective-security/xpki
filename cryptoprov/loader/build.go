package loader

import (
	"github.com/effective-security/xpki/v2/crypto11"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
)

// ProviderBuild says whether the binary was built with one provider of
// this module.
type ProviderBuild struct {
	// Type is the type the provider reports (Provider.Type).
	Type cryptoprov.ProviderType
	// Manufacturer is the name the provider registers its loader under,
	// the Manufacturer of its token configurations: "SoftHSM", "AWSKMS",
	// "GCPKMS" or "inmem". A PKCS#11 token of another vendor is loaded under
	// the vendor's name (RegisterPKCS11).
	Manufacturer string
	// Excluded is why the build left the provider out: the build tag
	// ("build tag xpki_without_aws"), or for PKCS#11 "built without cgo".
	// It is empty when the build has the provider. A configuration of an
	// excluded provider fails to load with cryptoprov.ErrProviderExcluded,
	// whose message gives the same reason.
	Excluded string
}

// Built reports whether the build has the provider.
func (p ProviderBuild) Built() bool {
	return p.Excluded == ""
}

// Providers returns the providers of this module and whether the build has
// each: PKCS#11 (crypto11), AWS KMS, Google Cloud KMS and the in-memory
// provider, in that order. The in-memory provider is in every build. The
// answer comes from the build constraints of the provider packages
// (ExcludedReason), so it needs no configuration and loads nothing; a new
// slice is returned on each call.
func Providers() []ProviderBuild {
	return []ProviderBuild{
		{
			Type:         cryptoprov.ProviderTypePKCS11,
			Manufacturer: crypto11.ProviderName,
			Excluded:     crypto11.ExcludedReason(),
		},
		{
			Type:         cryptoprov.ProviderTypeAWS,
			Manufacturer: awskmscrypto.ProviderName,
			Excluded:     awskmscrypto.ExcludedReason(),
		},
		{
			Type:         cryptoprov.ProviderTypeGCP,
			Manufacturer: gcpkmscrypto.ProviderName,
			Excluded:     gcpkmscrypto.ExcludedReason(),
		},
		{
			Type:         cryptoprov.ProviderTypeInMemory,
			Manufacturer: inmemcrypto.ProviderName,
		},
	}
}
