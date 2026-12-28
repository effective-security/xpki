package aesgcm

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"

	"github.com/cockroachdb/errors"
)

const (
	// NonceSize is the size in bytes of the nonce that starts a blob.
	NonceSize = 12
	// TagSize is the size in bytes of the tag that ends a blob.
	TagSize = 16
)

// GCM encrypts and decrypts blobs with one key. It is safe for concurrent use.
type GCM struct {
	aead cipher.AEAD
	// ownNonce is set when aead does not draw the nonce itself.
	ownNonce bool
}

// New returns the GCM of an AES key of 16, 24 or 32 bytes.
func New(key []byte) (*GCM, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	if aead, err := cipher.NewGCMWithRandomNonce(block); err == nil {
		return &GCM{aead: aead}, nil
	}
	return newOwnNonce(block)
}

// newOwnNonce returns the GCM of a block that cipher.NewGCMWithRandomNonce
// refuses because it is not of the Go module, such as one of BoringCrypto.
func newOwnNonce(block cipher.Block) (*GCM, error) {
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return &GCM{aead: aead, ownNonce: true}, nil
}

// Seal returns the blob of plaintext, with a fresh random nonce.
func (g *GCM) Seal(plaintext []byte) ([]byte, error) {
	if !g.ownNonce {
		return g.aead.Seal(nil, nil, plaintext, nil), nil
	}
	nonce := make([]byte, NonceSize, NonceSize+len(plaintext)+TagSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, errors.WithStack(err)
	}
	return g.aead.Seal(nonce, nonce, plaintext, nil), nil
}

// Open returns the plaintext of a blob of Seal. A blob that is too short, was
// modified, or was sealed with another key is an error.
func (g *GCM) Open(blob []byte) ([]byte, error) {
	var nonce []byte
	if g.ownNonce {
		if len(blob) < NonceSize {
			return nil, errors.New("blob is shorter than the nonce")
		}
		nonce, blob = blob[:NonceSize], blob[NonceSize:]
	}
	plaintext, err := g.aead.Open(nil, nonce, blob, nil)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return plaintext, nil
}
