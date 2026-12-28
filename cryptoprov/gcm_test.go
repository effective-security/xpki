package cryptoprov_test

import (
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"testing"

	"github.com/effective-security/xpki/v2/certutil"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/internal/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// gcmNonceSize and gcmOverhead are the sizes in bytes of the nonce that
	// starts a blob, and of the nonce and the tag together.
	gcmNonceSize = 12
	gcmOverhead  = gcmNonceSize + 16
	// gcmBlob is gcmBlobText that v2.1.356 encrypted with a key of 32 bytes
	// of 0x0b, in hex.
	gcmBlob     = "8431105438ecfc6f8e0f18032e5c9256ae51d45164f4c85e59bcd3d1d42644f56c510a41dc53e9e6090e97"
	gcmBlobText = "data to protect"
	// gcmFIPSChildEnv marks the re-executed test binary that runs
	// TestGcmFIPS140Only under GODEBUG=fips140=only.
	gcmFIPSChildEnv = "XPKI_CRYPTOPROV_GCM_FIPS_CHILD"
)

func Test_GcmEncrypt_short_key(t *testing.T) {
	plainSrc := []byte("data to protect")
	key := certutil.Random(15)

	_, err := cryptoprov.GcmEncrypt(plainSrc, key)
	require.Error(t, err)
}

func Test_GcmEncrypt(t *testing.T) {
	plainSrc := []byte("data to protect")
	key := certutil.Random(32)

	encrypted, err := cryptoprov.GcmEncrypt(plainSrc, key)
	require.NoError(t, err)

	decrypted, err := cryptoprov.GcmDecrypt(encrypted, key)
	require.NoError(t, err)
	assert.Equal(t, plainSrc, decrypted)

	_, err = cryptoprov.GcmDecrypt(encrypted[1:], key)
	require.Error(t, err)

	_, err = cryptoprov.GcmDecrypt(encrypted, certutil.Random(32))
	require.Error(t, err)

	_, err = cryptoprov.GcmDecrypt(encrypted[:2], key)
	require.Error(t, err)
}

// TestGcmBlob checks the layout of a blob, nonce || ciphertext || tag, that a
// blob of an earlier release is readable, and the errors of one that is not.
func TestGcmBlob(t *testing.T) {
	t.Parallel()
	assertGcmBlob(t)
}

// TestGcmFIPS140Only checks the same in a process run with
// GODEBUG=fips140=only, where the standard library refuses GCM with
// caller-chosen nonces (XPKI-145).
func TestGcmFIPS140Only(t *testing.T) {
	if os.Getenv(gcmFIPSChildEnv) != "" {
		assertGcmBlob(t)
		return
	}
	t.Parallel()
	testenv.RequireFIPS140(t)

	cmd := exec.Command(os.Args[0], "-test.run=^TestGcmFIPS140Only$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), gcmFIPSChildEnv+"=1", "GODEBUG=fips140=only")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	assert.Contains(t, string(out), "--- PASS: TestGcmFIPS140Only")
}

func assertGcmBlob(t *testing.T) {
	t.Helper()
	const authFailed = "cipher: message authentication failed"
	key := bytes.Repeat([]byte{0x0b}, 32)

	old, err := hex.DecodeString(gcmBlob)
	require.NoError(t, err)
	got, err := cryptoprov.GcmDecrypt(old, key)
	require.NoError(t, err)
	assert.Equal(t, gcmBlobText, string(got))

	for _, text := range []string{"", gcmBlobText} {
		blob, err := cryptoprov.GcmEncrypt([]byte(text), key)
		require.NoError(t, err)
		assert.Len(t, blob, len(text)+gcmOverhead)
		got, err := cryptoprov.GcmDecrypt(blob, key)
		require.NoError(t, err)
		assert.Equal(t, text, string(got))

		other, err := cryptoprov.GcmEncrypt([]byte(text), key)
		require.NoError(t, err)
		assert.NotEqual(t, blob[:gcmNonceSize], other[:gcmNonceSize], "nonce reused")
	}

	for _, i := range []int{0, gcmNonceSize, len(old) - 1} {
		tampered := bytes.Clone(old)
		tampered[i] ^= 0x01
		_, err = cryptoprov.GcmDecrypt(tampered, key)
		assert.EqualError(t, err, authFailed, "byte %d", i)
	}
	_, err = cryptoprov.GcmDecrypt(old[:gcmNonceSize], key)
	assert.EqualError(t, err, authFailed)
	_, err = cryptoprov.GcmDecrypt(old[:gcmNonceSize-1], key)
	assert.EqualError(t, err, "ciphertext too short")
}
