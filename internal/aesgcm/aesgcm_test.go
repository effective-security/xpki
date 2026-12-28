package aesgcm

import (
	"bytes"
	"crypto/aes"
	"crypto/fips140"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const authFailed = "cipher: message authentication failed"

// implementations returns the GCM that New selects, and the one that New
// selects only in a build with BoringCrypto, unless the process runs with
// GODEBUG=fips140=only, which refuses it.
func implementations(t *testing.T, key []byte) map[string]*GCM {
	t.Helper()
	selected, err := New(key)
	require.NoError(t, err)
	gcms := map[string]*GCM{
		"selected": selected,
	}
	if fips140.Enforced() {
		return gcms
	}
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	gcms["own nonce"], err = newOwnNonce(block)
	require.NoError(t, err)
	return gcms
}

// TestGCM checks that both implementations write the same layout and read the
// blobs of each other.
func TestGCM(t *testing.T) {
	t.Parallel()
	for _, keySize := range []int{16, 24, 32} {
		gcms := implementations(t, bytes.Repeat([]byte{0x0b}, keySize))
		for sealer, g := range gcms {
			for _, plaintext := range [][]byte{nil, []byte("x"), bytes.Repeat([]byte("data"), 300)} {
				orig := bytes.Clone(plaintext)
				blob, err := g.Seal(plaintext)
				require.NoError(t, err)
				assert.Equal(t, orig, plaintext, "Seal does not change its input")
				assert.Len(t, blob, NonceSize+len(plaintext)+TagSize)

				other, err := g.Seal(plaintext)
				require.NoError(t, err)
				assert.NotEqual(t, blob[:NonceSize], other[:NonceSize], "nonce reused")

				for opener, o := range gcms {
					sealed := bytes.Clone(blob)
					got, err := o.Open(blob)
					require.NoError(t, err, "%s opens %s", opener, sealer)
					assert.True(t, bytes.Equal(plaintext, got))
					assert.Equal(t, sealed, blob, "Open does not change its input")
				}
			}
		}
	}
}

func TestGCM_Errors(t *testing.T) {
	t.Parallel()
	for name, g := range implementations(t, bytes.Repeat([]byte{0x0b}, 32)) {
		blob, err := g.Seal([]byte("data"))
		require.NoError(t, err)
		for _, i := range []int{0, NonceSize, len(blob) - 1} {
			tampered := bytes.Clone(blob)
			tampered[i] ^= 0x01
			_, err = g.Open(tampered)
			assert.EqualError(t, err, authFailed, "%s: byte %d", name, i)
		}
		_, err = g.Open(blob[:NonceSize])
		assert.EqualError(t, err, authFailed, name)
		for _, short := range [][]byte{nil, blob[:NonceSize-1]} {
			_, err = g.Open(short)
			assert.Error(t, err, name)
		}
	}

	_, err := New(make([]byte, 15))
	assert.EqualError(t, err, "crypto/aes: invalid key size 15")
}
