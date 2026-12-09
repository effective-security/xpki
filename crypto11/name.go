package crypto11

// ProviderName is the manufacturer name the package registers LoadProvider
// under: a token config with this Manufacturer selects the PKCS#11
// provider. A token of another manufacturer is loaded by registering
// LoadProvider under that name with cryptoprov.Register, or with
// loader.RegisterPKCS11. A build without the provider registers the name
// too, with a loader that fails with cryptoprov.ErrProviderExcluded.
const ProviderName = "SoftHSM"

// ExcludedReason returns why the build left the PKCS#11 provider out:
// "build tag xpki_without_pkcs11", or "built without cgo" when only cgo is
// missing. It is empty in a build that has the provider. It is the reason
// that the error of LoadProvider gives in such a build, for an application
// that shows what its build has before it loads a configuration.
func ExcludedReason() string {
	return excludedReason
}
