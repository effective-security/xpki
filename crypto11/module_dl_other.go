//go:build !unix && cgo && !xpki_without_pkcs11

package crypto11

// loadedHandle is not available on this platform; modules are matched by
// moduleID only.
func loadedHandle(string) uintptr {
	return 0
}
