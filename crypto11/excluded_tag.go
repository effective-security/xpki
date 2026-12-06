//go:build xpki_without_pkcs11

package crypto11

// excludedReason is why the provider is not in the build.
const excludedReason = "build tag xpki_without_pkcs11"
