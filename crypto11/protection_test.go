//go:build cgo && !xpki_without_pkcs11

package crypto11

import (
	"context"
	"crypto/elliptic"
	"testing"

	"uuid"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	pkcs11 "github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// protectionMeta returns the protection entries of meta.
func protectionMeta(meta map[string]string) map[string]string {
	res := map[string]string{}
	for _, p := range protectionAttributes {
		if value, ok := meta[p.meta]; ok {
			res[p.meta] = value
		}
	}
	return res
}

// generateExtractableECKey creates on the token an EC key pair whose private
// key is extractable and not sensitive, which crypto11 never creates, and
// destroys it at the end of t. It returns the CKA_ID.
func generateExtractableECKey(t *testing.T, lib *PKCS11Lib, label string) string {
	t.Helper()
	id := []byte(uuid.NewV7().String())
	parameters, err := marshalEcParams(elliptic.P256())
	require.NoError(t, err)
	err = lib.withSession(lib.Slot.id, func(session pkcs11.SessionHandle) error {
		_, _, err := lib.Ctx.GenerateKeyPair(session,
			[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA_KEY_PAIR_GEN, nil)},
			[]*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
				pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_EC),
				pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
				pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
				pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
				pkcs11.NewAttribute(pkcs11.CKA_ID, id),
				pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, parameters),
			},
			[]*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
				pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
				pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
				pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
				pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, false),
				pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, true),
				pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
				pkcs11.NewAttribute(pkcs11.CKA_ID, id),
			})
		return err
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, lib.DestroyKey(context.Background(), string(id)))
	})
	return string(id)
}

// TestKeyProtectionMeta checks the protection attributes in KeyInfo.Meta
// (xpkitui request U5): a key crypto11 generates is not extractable and
// sensitive, and always was; a key created extractable and not sensitive
// says so. Both KeyInfo and a listing with the Metadata group report them,
// and a listing without it does not.
func TestKeyProtectionMeta(t *testing.T) {
	requireP11(t)
	ctx := t.Context()
	lib := p11lib
	prefix := "kp" + uuid.NewV7().String()[24:] + "-"

	protected := map[string]string{
		cryptoprov.MetaExtractable:      "false",
		cryptoprov.MetaSensitive:        "true",
		cryptoprov.MetaAlwaysSensitive:  "true",
		cryptoprov.MetaNeverExtractable: "true",
	}
	exposed := map[string]string{
		cryptoprov.MetaExtractable:      "true",
		cryptoprov.MetaSensitive:        "false",
		cryptoprov.MetaAlwaysSensitive:  "false",
		cryptoprov.MetaNeverExtractable: "false",
	}

	keys := map[string]map[string]string{}
	for _, tc := range []struct {
		keyType string
		size    int
	}{
		{certutil.KeyTypeRSA, testRSAKeySize},
		{certutil.KeyTypeECDSA, 256},
	} {
		label := prefix + tc.keyType
		key, err := lib.GenerateKey(ctx, &cryptoprov.GenerateKeyRequest{
			Label: label,
			Type:  tc.keyType,
			Size:  tc.size,
		})
		require.NoError(t, err)
		id, _, err := lib.IdentifyKey(ctx, key)
		require.NoError(t, err)
		t.Cleanup(func() {
			assert.NoError(t, lib.DestroyKey(context.Background(), id))
		})
		keys[label] = protected
	}
	exposedLabel := prefix + "exposed"
	exposedID := generateExtractableECKey(t, lib, exposedLabel)
	keys[exposedLabel] = exposed

	info, err := lib.KeyInfo(ctx, exposedID, cryptoprov.KeyFieldMetadata)
	require.NoError(t, err)
	assert.Equal(t, exposed, protectionMeta(info.Meta))
	assert.Equal(t, certutil.KeyTypeECDSA, info.Type)
	assert.Equal(t, 256, info.Size, "the other details are still read")

	listed, err := enumKeys(lib, lib.Slot.id, prefix)
	require.NoError(t, err)
	require.Len(t, listed, len(keys))
	for _, key := range listed {
		want, ok := keys[key.Label]
		require.True(t, ok, key.Label)
		assert.Equal(t, want, protectionMeta(key.Meta), key.Label)
		assert.Len(t, key.Meta, len(want), "%s: no other entry", key.Label)

		info, err := lib.KeyInfo(ctx, key.ID, cryptoprov.KeyFieldMetadata)
		require.NoError(t, err)
		assert.Equal(t, want, protectionMeta(info.Meta), key.Label)
	}

	resp, err := lib.ListKeys(ctx, &cryptoprov.ListKeysRequest{
		PageSize: cryptoprov.MaxPageSize,
		Filter:   cryptoprov.KeyFilter{Label: exposedLabel},
	})
	require.NoError(t, err)
	require.Len(t, resp.Keys, 1)
	assert.Empty(t, resp.Keys[0].Meta, "without the Metadata group")
}
