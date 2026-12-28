// Package aesgcm encrypts with AES-GCM and random nonces, for
// cryptoprov.GcmEncrypt and dataprotection.NewSymmetric, which write the same
// blob:
//
//	nonce (NonceSize) || ciphertext || tag (TagSize)
//
// In a process run with GODEBUG=fips140=only the standard library refuses
// cipher.NewGCM, whose nonce comes from the caller, and allows
// cipher.NewGCMWithRandomNonce, which draws it (XPKI-132, XPKI-145). That one
// refuses the AES of a build with GOEXPERIMENT=boringcrypto, where New uses
// cipher.NewGCM. Such a build has no FIPS 140-3 mode of the Go module.
//
//	gcm, err := aesgcm.New(key)
//	if err != nil {
//		return err
//	}
//	blob, err := gcm.Seal(plaintext)
package aesgcm
