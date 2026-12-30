//go:build !xpki_without_gcp

package gcpkmscrypto_test

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// No key ID reaches a key outside the key ring of the provider: every request
// names a resource of the ring, whatever the caller writes.
func TestKeyID_StaysInKeyRing(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	const (
		algorithm = kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256
		location  = "projects/test/locations/global/keyRings/"
	)
	server := newFakeKMSServer()
	own := server.AddKey(t, "own", algorithm, "ca")
	// a ring beside the one of the provider, one whose name starts with its
	// name, and one of another project
	var foreign []string
	for _, ring := range []string{
		location + "other",
		testKeyring + "2",
		"projects/other/locations/global/keyRings/versions",
	} {
		foreign = append(foreign, server.AddKeyIn(t, ring, "victim", algorithm, "ca"))
	}
	p := grpcProvider(t, server)

	keyIDs := []string{
		"",
		".",
		"..",
		"/",
		"victim",
		"/victim",
		"../victim",
		"../../other/cryptoKeys/victim",
		"own/../../../other/cryptoKeys/victim",
		"own/cryptoKeyVersions/../../../../other/cryptoKeys/victim/cryptoKeyVersions/1",
		"own/cryptoKeyVersions/1/../../../../other/cryptoKeys/victim/cryptoKeyVersions/1",
		"own/cryptoKeyVersions/1/cryptoKeyVersions/1",
		"2/cryptoKeys/victim",
		"2/cryptoKeys/victim/cryptoKeyVersions/1",
		"..%2F..%2Fother%2FcryptoKeys%2Fvictim",
		`..\..\other\cryptoKeys\victim`,
		"victim?parent=" + location + "other",
		"victim#",
		"victim\x00",
		"victim\n",
		"*",
		"-",
	}
	for _, name := range foreign {
		keyIDs = append(keyIDs,
			name,
			name+versionsPath+"1",
			"/"+name,
			"//cloudkms.googleapis.com/"+name,
		)
	}

	pub := server.PublicKey(t, own+versionsPath+"1")
	digest := sha256.Sum256([]byte("message"))
	for _, keyID := range keyIDs {
		// a bare ID, and with the version that a signature needs
		for _, id := range []string{keyID, keyID + versionsPath + "1"} {
			_, err := p.GetKey(ctx, id)
			require.Error(t, err, "GetKey %q", id)
			_, err = p.KeyInfo(ctx, id, cryptoprov.KeyFieldsAll|cryptoprov.KeyFieldPublicKey)
			require.Error(t, err, "KeyInfo %q", id)
			require.Error(t, p.DestroyKey(ctx, id), "DestroyKey %q", id)

			signer := gcpkmscrypto.NewSigner(id, "ca", pub, algorithm, p)
			_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.Error(t, err, "Sign %q", id)
		}
	}

	// the key of the ring works, and a listing and a new key stay in the ring
	key, err := p.GetKey(ctx, "own")
	require.NoError(t, err)
	_, err = key.(crypto.Signer).Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	_, err = p.GenerateKey(ctx, &cryptoprov.GenerateKeyRequest{
		Label: "../../other/cryptoKeys/victim",
		Type:  certutil.KeyTypeECDSA,
		Size:  256,
	})
	require.NoError(t, err)
	count := 0
	for info, err := range cryptoprov.AllKeys(ctx, p, &cryptoprov.ListKeysRequest{}) {
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(info.Name, testKeyring+cryptoKeysPath), info.Name)
		count++
	}
	assert.Equal(t, 2, count)

	resources := server.Resources()
	assert.NotEmpty(t, resources)
	for _, resource := range resources {
		if resource == testKeyring {
			continue // the parent of a listing and of a new key
		}
		id, ok := strings.CutPrefix(resource, testKeyring+cryptoKeysPath)
		require.True(t, ok, "request for %q", resource)
		id, version, versioned := strings.Cut(id, versionsPath)
		assert.NotContains(t, id, "/", "request for %q", resource)
		if versioned {
			assert.Regexp(t, `^[0-9]+$`, version, "request for %q", resource)
		}
	}
	for _, name := range foreign {
		assert.Equal(t, kmspb.CryptoKeyVersion_ENABLED, server.State(t, name+versionsPath+"1"), name)
	}
}
