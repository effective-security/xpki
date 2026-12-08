package cryptoprov_test

import (
	"slices"
	"testing"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	// registers the SoftHSM loader, or its stub in a build without PKCS#11
	_ "github.com/effective-security/xpki/v2/crypto11"
)

func TestRegistered(t *testing.T) {
	l := cryptoprov.Registered()
	require.NotEmpty(t, l)

	for _, name := range []string{
		"SoftHSM",
		inmemcrypto.ProviderName,
		awskmscrypto.ProviderName,
		gcpkmscrypto.ProviderName,
	} {
		assert.True(t, slices.Contains(l, name), "%s is not registered: %v", name, l)
	}
}

func TestInmem(t *testing.T) {
	cp, err := cryptoprov.Load("", nil)
	require.NoError(t, err)
	def := cp.Default()
	assert.Equal(t, inmemcrypto.ProviderName, def.Manufacturer())
	assert.Equal(t, cryptoprov.ProviderTypeInMemory, def.Type())
	assert.Equal(t, cryptoprov.RegionLocal, def.Region())

	list := cp.Providers()
	require.Len(t, list, 1)
	assert.Same(t, def, list[0])
}
