//go:build !cgo && !xpki_without_pkcs11

package crypto11

// excludedReason is why the provider is not in the build.
const excludedReason = "built without cgo"
