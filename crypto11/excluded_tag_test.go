//go:build xpki_without_pkcs11

package crypto11_test

// wantReason is the reason of a build with the tag, with or without cgo.
const wantReason = "build tag xpki_without_pkcs11"
