package cryptoprov

import (
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/internal/aesgcm"
)

// GcmEncrypt encrypts plaintext with AES-GCM and returns the blob
//
//	nonce (12 bytes) || ciphertext || tag (16 bytes)
//
// with a fresh random nonce. key is an AES key of 16, 24 or 32 bytes; one key
// encrypts at most 2^32 blobs (NIST SP 800-38D §8.3). No associated data is
// bound.
func GcmEncrypt(plaintext []byte, key []byte) ([]byte, error) {
	gcm, err := aesgcm.New(key)
	if err != nil {
		return nil, err
	}

	return gcm.Seal(plaintext)
}

// GcmDecrypt returns the plaintext of a blob made by GcmEncrypt with the same
// key. A blob that is shorter than its nonce, was modified, or was encrypted
// with another key is an error.
func GcmDecrypt(ciphertext []byte, key []byte) ([]byte, error) {
	gcm, err := aesgcm.New(key)
	if err != nil {
		return nil, err
	}

	if len(ciphertext) < aesgcm.NonceSize {
		return nil, errors.New("ciphertext too short")
	}

	return gcm.Open(ciphertext)
}
