//go:build !cgo && !xpki_without_pkcs11

package crypto11_test

// wantReason is the reason of a build without cgo and without the tag.
const wantReason = "built without cgo"
