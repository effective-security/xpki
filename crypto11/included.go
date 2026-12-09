//go:build cgo && !xpki_without_pkcs11

package crypto11

// excludedReason is empty: the build has the provider.
const excludedReason = ""
