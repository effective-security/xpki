//go:build !xpki_without_aws

package awskmscrypto_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"uuid"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/internal/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	acmePrefix     = "AliasPrefix=acme/"
	acmeTags       = "RequiredTags=org=acme;env=prod"
	acmePrefixTags = acmePrefix + "," + acmeTags
)

// confinedProvider returns a provider over client with attributes, and with
// the tagging API when they turn TagSearch on.
func confinedProvider(t testing.TB, client *fakeKMS, attributes string) *awskmscrypto.Provider {
	t.Helper()
	cfg := testTokenCfg()
	cfg.atts = attributes
	if strings.Contains(attributes, "TagSearch=true") {
		return awskmscrypto.NewTaggingTestProvider(cfg, client, newFakeTagging(client))
	}
	return awskmscrypto.NewTestProvider(cfg, client)
}

// addScopedKey adds a P-256 signing key with label, tags and aliases.
func addScopedKey(t testing.TB, client *fakeKMS, label string, tags map[string]string, aliases ...string) string {
	t.Helper()
	id := client.mustAddKey(t, label, types.KeySpecEccNistP256, types.KeyUsageTypeSignVerify)
	client.setTags(id, tags)
	for _, alias := range aliases {
		client.setAlias(alias, id)
	}
	return id
}

func tagsOf(org, env string) map[string]string {
	return map[string]string{
		"org": org,
		"env": env,
	}
}

func signDigest(ctx context.Context, priv crypto.PrivateKey) error {
	digest := sha256.Sum256([]byte("message"))
	_, err := priv.(*awskmscrypto.Signer).SignContext(ctx, rand.Reader, digest[:], crypto.SHA256)
	return err
}

func ecdsaRequest(label string) *cryptoprov.GenerateKeyRequest {
	return &cryptoprov.GenerateKeyRequest{
		Label: label,
		Type:  certutil.KeyTypeECDSA,
		Size:  256,
	}
}

// listedIDs returns the ids of a whole listing, whose keys all have their ARN.
func listedIDs(t testing.TB, p *awskmscrypto.Provider, req *cryptoprov.ListKeysRequest) []string {
	t.Helper()
	ids := []string{}
	for key, err := range cryptoprov.AllKeys(t.Context(), p, req) {
		require.NoError(t, err)
		assert.Regexp(t, `^arn:aws(-[a-z]+)*:kms:[a-z0-9-]+:[0-9]+:key/`+key.ID+"$", key.Name)
		ids = append(ids, key.ID)
	}
	return ids
}

// A key of the same account that is outside the prefix or the tags is refused
// by every operation, whichever of its names the caller writes.
func TestConfined_RefusesForeignKey(t *testing.T) {
	t.Parallel()

	const foreignAlias = "alias/globex/ca"
	tcases := []struct {
		name       string
		attributes string
		tags       map[string]string
		alias      string
	}{
		{name: "other prefix", attributes: acmePrefix, alias: foreignAlias},
		{name: "prefix not at the start", attributes: acmePrefix, alias: "alias/globex/acme/ca"},
		{name: "prefix without its separator", attributes: acmePrefix, alias: "alias/acme2/ca"},
		{name: "prefix in another case", attributes: acmePrefix, alias: "alias/ACME/ca"},
		{name: "other tag value", attributes: acmeTags, tags: tagsOf("globex", "prod"), alias: foreignAlias},
		{name: "one tag of two", attributes: acmeTags, tags: map[string]string{"org": "acme"}, alias: foreignAlias},
		{name: "tag name in another case", attributes: acmeTags, tags: map[string]string{"Org": "acme", "env": "prod"}, alias: foreignAlias},
		{name: "no tags", attributes: acmeTags, alias: foreignAlias},
		{name: "prefix and other tags", attributes: acmePrefixTags, tags: tagsOf("globex", "prod"), alias: "alias/acme/ca"},
		{name: "tags and other prefix", attributes: acmePrefixTags, tags: tagsOf("acme", "prod"), alias: foreignAlias},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			client := newFakeKMS()
			// the label says what the provider wants to see: it is no proof
			id := addScopedKey(t, client, "acme/ca", tc.tags, tc.alias)
			p := confinedProvider(t, client, tc.attributes)

			for _, name := range []string{
				id,
				fakeArnBase + "key/" + id,
				tc.alias,
				fakeArnBase + tc.alias,
			} {
				key, err := p.GetKey(ctx, name)
				require.ErrorIs(t, err, awskmscrypto.ErrKeyOutOfScope, name)
				assert.NotErrorIs(t, err, cryptoprov.ErrKeyNotFound)
				if name == tc.alias {
					assert.NotContains(t, err.Error(), id, "the error tells nothing the caller did not write")
				}
				assert.NotContains(t, strings.ReplaceAll(err.Error(), name, ""), "globex")
				assert.Nil(t, key)

				ki, err := p.KeyInfo(ctx, name, cryptoprov.KeyFieldsAll)
				require.ErrorIs(t, err, awskmscrypto.ErrKeyOutOfScope, name)
				assert.Nil(t, ki)

				uri, raw, err := p.ExportKey(ctx, name)
				require.ErrorIs(t, err, awskmscrypto.ErrKeyOutOfScope, name)
				assert.Empty(t, uri)
				assert.Empty(t, raw)

				require.ErrorIs(t, p.DestroyKey(ctx, name), awskmscrypto.ErrKeyOutOfScope, name)
			}
			assert.Empty(t, listedIDs(t, p, &cryptoprov.ListKeysRequest{}))
			assert.Zero(t, client.CallCount("ScheduleKeyDeletion"))
			assert.Zero(t, client.CallCount("GetPublicKey"))
			assert.Zero(t, client.CallCount("Sign"))
		})
	}
}

// The error names the attribute, not what the foreign key has.
func TestConfined_ErrorText(t *testing.T) {
	t.Parallel()
	client := newFakeKMS()
	id := addScopedKey(t, client, "ca", tagsOf("globex", "prod"), "alias/globex/ca")

	_, err := confinedProvider(t, client, acmePrefix).GetKey(t.Context(), id)
	assert.EqualError(t, err, "key "+id+" has no alias of the AliasPrefix attribute: the key is outside the scope of the provider")
	_, err = confinedProvider(t, client, acmeTags).GetKey(t.Context(), id)
	assert.EqualError(t, err, "key "+id+" does not have the tags of the RequiredTags attribute: the key is outside the scope of the provider")
}

// The keys of the scope work through each of their names.
func TestConfined_OwnKey(t *testing.T) {
	t.Parallel()
	for _, attributes := range []string{acmePrefix, acmeTags, acmePrefixTags} {
		t.Run(attributes, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			client := newFakeKMS()
			const alias = "alias/acme/ca"
			id := addScopedKey(t, client, "ca", tagsOf("acme", "prod"), "alias/a-first", alias)
			p := confinedProvider(t, client, attributes)

			for _, name := range []string{id, fakeArnBase + "key/" + id, alias, fakeArnBase + alias} {
				key, err := p.GetKey(ctx, name)
				require.NoError(t, err, name)
				keyID, label, err := p.IdentifyKey(ctx, key)
				require.NoError(t, err)
				assert.Equal(t, id, keyID, "the signer is bound to the key and not to an alias")
				assert.Equal(t, "ca", label)
				require.NoError(t, signDigest(ctx, key))

				ki, err := p.KeyInfo(ctx, name, cryptoprov.KeyFieldTags|cryptoprov.KeyFieldPublicKey)
				require.NoError(t, err, name)
				assert.Equal(t, id, ki.ID)
				assert.Equal(t, tagsOf("acme", "prod"), ki.Tags)
				assert.NotEmpty(t, ki.PublicKey)

				uri, _, err := p.ExportKey(ctx, name)
				require.NoError(t, err, name)
				parsed, err := cryptoprov.ParsePrivateKeyURI(uri)
				require.NoError(t, err)
				assert.Equal(t, id, parsed.ID(), "the URI is bound to the key and not to an alias")
			}
			require.NoError(t, p.DestroyKey(ctx, alias))
			assert.Equal(t, 1, client.CallCount("ScheduleKeyDeletion"))
		})
	}
}

// An alias that is moved to another key between the check and the request
// does not carry the request with it.
func TestConfined_AliasMovedAfterCheck(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const alias = "alias/acme/ca"

	setup := func(t *testing.T) (client *fakeKMS, p *awskmscrypto.Provider, own, foreign string) {
		client = newFakeKMS()
		own = addScopedKey(t, client, "ca", tagsOf("acme", "prod"), alias)
		foreign = addScopedKey(t, client, "other", tagsOf("globex", "prod"), "alias/globex/ca")
		// the tags are the last thing the check reads
		client.listResourceTags = func(*kms.ListResourceTagsInput) (*kms.ListResourceTagsOutput, error) {
			client.setAlias(alias, foreign)
			return &kms.ListResourceTagsOutput{
				Tags: []types.Tag{
					{TagKey: aws.String("org"), TagValue: aws.String("acme")},
					{TagKey: aws.String("env"), TagValue: aws.String("prod")},
				},
			}, nil
		}
		return client, confinedProvider(t, client, acmeTags), own, foreign
	}

	t.Run("DestroyKey", func(t *testing.T) {
		t.Parallel()
		client, p, own, foreign := setup(t)
		require.NoError(t, p.DestroyKey(ctx, alias))
		client.mu.Lock()
		defer client.mu.Unlock()
		assert.Equal(t, types.KeyStatePendingDeletion, client.keys[own].meta.KeyState)
		assert.Equal(t, types.KeyStateEnabled, client.keys[foreign].meta.KeyState)
	})
	t.Run("KeyInfo", func(t *testing.T) {
		t.Parallel()
		client, p, own, _ := setup(t)
		client.getPublicKey = func(req *kms.GetPublicKeyInput) (*kms.GetPublicKeyOutput, error) {
			assert.Equal(t, own, aws.ToString(req.KeyId))
			return nil, throttlingError()
		}
		_, err := p.KeyInfo(ctx, alias, cryptoprov.KeyFieldPublicKey)
		require.Error(t, err)
		assert.Equal(t, 1, client.CallCount("GetPublicKey"))
	})
	t.Run("ExportKey", func(t *testing.T) {
		t.Parallel()
		_, p, own, _ := setup(t)
		uri, _, err := p.ExportKey(ctx, alias)
		require.NoError(t, err)
		key, err := cryptoprov.LoadPrivateKeyFrom(ctx, p, uri)
		require.NoError(t, err)
		id, _, err := p.IdentifyKey(ctx, key)
		require.NoError(t, err)
		assert.Equal(t, own, id)
	})
	t.Run("GetKey", func(t *testing.T) {
		t.Parallel()
		client, p, own, _ := setup(t)
		key, err := p.GetKey(ctx, alias)
		require.NoError(t, err)
		require.NoError(t, signDigest(ctx, key))
		requests := client.SignRequests()
		require.Len(t, requests, 1)
		assert.Equal(t, own, aws.ToString(requests[0].KeyId))
	})
}

// A signer checks the key again for each signature.
func TestConfined_SignerRefusesKeyThatLeft(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	client := newFakeKMS()
	p := confinedProvider(t, client, acmePrefixTags)

	generated, err := p.GenerateKey(ctx, ecdsaRequest("ca"))
	require.NoError(t, err)
	id, _, err := p.IdentifyKey(ctx, generated)
	require.NoError(t, err)
	loaded, err := p.GetKey(ctx, id)
	require.NoError(t, err)

	for _, key := range []crypto.PrivateKey{generated, loaded} {
		client.setTags(id, tagsOf("acme", "prod"))
		require.NoError(t, signDigest(ctx, key))
		signed := client.CallCount("Sign")

		client.setTags(id, tagsOf("globex", "prod"))
		require.ErrorIs(t, signDigest(ctx, key), awskmscrypto.ErrKeyOutOfScope)
		assert.Equal(t, signed, client.CallCount("Sign"))
	}
	client.setTags(id, tagsOf("acme", "prod"))
	client.setAlias("alias/acme/ca", addScopedKey(t, client, "x", nil))
	require.ErrorIs(t, signDigest(ctx, loaded), awskmscrypto.ErrKeyOutOfScope)
}

// The checks fail closed: an answer the provider can not get is an error.
func TestConfined_CheckFails(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	denied := &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "no"}

	setup := func(t *testing.T) (*fakeKMS, *awskmscrypto.Provider, crypto.PrivateKey, string) {
		client := newFakeKMS()
		id := addScopedKey(t, client, "ca", tagsOf("acme", "prod"), "alias/acme/ca")
		p := confinedProvider(t, client, acmePrefixTags)
		key, err := p.GetKey(ctx, id)
		require.NoError(t, err)
		return client, p, key, id
	}
	refused := func(t *testing.T, client *fakeKMS, p *awskmscrypto.Provider, key crypto.PrivateKey, id, text string) {
		_, err := p.GetKey(ctx, id)
		require.ErrorContains(t, err, text)
		_, err = p.KeyInfo(ctx, id, 0)
		require.ErrorContains(t, err, text)
		_, _, err = p.ExportKey(ctx, id)
		require.ErrorContains(t, err, text)
		require.ErrorContains(t, p.DestroyKey(ctx, id), text)
		require.ErrorContains(t, signDigest(ctx, key), text)
		assert.Zero(t, client.CallCount("ScheduleKeyDeletion"))
		assert.Zero(t, client.CallCount("Sign"))
	}

	t.Run("aliases denied", func(t *testing.T) {
		t.Parallel()
		client, p, key, id := setup(t)
		client.listAliases = func(*kms.ListAliasesInput) (*kms.ListAliasesOutput, error) { return nil, denied }
		refused(t, client, p, key, id, "failed to list aliases, id=")
		_, err := p.GetKey(ctx, "alias/acme/ca")
		require.EqualError(t, err, "failed to list aliases, id=alias/acme/ca: "+denied.Error())
		_, err = p.GetKey(ctx, id)
		var apiErr smithy.APIError
		require.True(t, errors.As(err, &apiErr))
	})
	t.Run("nil aliases", func(t *testing.T) {
		t.Parallel()
		client, p, key, id := setup(t)
		client.listAliases = func(*kms.ListAliasesInput) (*kms.ListAliasesOutput, error) { return nil, nil }
		refused(t, client, p, key, id, "empty response")
	})
	t.Run("aliases truncated without a marker", func(t *testing.T) {
		t.Parallel()
		client, p, key, id := setup(t)
		client.listAliases = func(*kms.ListAliasesInput) (*kms.ListAliasesOutput, error) {
			return &kms.ListAliasesOutput{Truncated: true}, nil
		}
		refused(t, client, p, key, id, "truncated without a marker")
	})
	t.Run("empty marker", func(t *testing.T) {
		t.Parallel()
		client, p, key, id := setup(t)
		client.listAliases = func(*kms.ListAliasesInput) (*kms.ListAliasesOutput, error) {
			return &kms.ListAliasesOutput{Truncated: true, NextMarker: aws.String("")}, nil
		}
		refused(t, client, p, key, id, "truncated without a marker")
		client.listAliases = nil
		client.listResourceTags = func(*kms.ListResourceTagsInput) (*kms.ListResourceTagsOutput, error) {
			return &kms.ListResourceTagsOutput{Truncated: true, NextMarker: aws.String("")}, nil
		}
		refused(t, client, p, key, id, "truncated without a marker")
	})
	t.Run("tags denied", func(t *testing.T) {
		t.Parallel()
		client, p, key, id := setup(t)
		client.listResourceTags = func(*kms.ListResourceTagsInput) (*kms.ListResourceTagsOutput, error) { return nil, denied }
		refused(t, client, p, key, id, "failed to list tags, id=")
		_, err := p.GetKey(ctx, "alias/acme/ca")
		require.EqualError(t, err, "failed to list tags, id=alias/acme/ca: "+denied.Error())
	})
	t.Run("alias of another key", func(t *testing.T) {
		t.Parallel()
		client, p, key, id := setup(t)
		client.listAliases = func(*kms.ListAliasesInput) (*kms.ListAliasesOutput, error) {
			return &kms.ListAliasesOutput{
				Aliases: []types.AliasListEntry{
					{AliasName: aws.String("alias/acme/ca"), TargetKeyId: aws.String("another")},
				},
			}, nil
		}
		refused(t, client, p, key, id, awskmscrypto.ErrKeyOutOfScope.Error())
	})
	t.Run("no key id", func(t *testing.T) {
		t.Parallel()
		client, p, _, id := setup(t)
		client.describeKey = func(*kms.DescribeKeyInput) (*kms.DescribeKeyOutput, error) {
			return &kms.DescribeKeyOutput{KeyMetadata: &types.KeyMetadata{}}, nil
		}
		require.ErrorContains(t, p.DestroyKey(ctx, id), "empty response")
		assert.Zero(t, client.CallCount("ScheduleKeyDeletion"))
	})
}

// DescribeKey answers for a key of another account when its policy allows it,
// while the aliases and tags are those of the account of the caller. The copy of
// a multi-Region key in the caller's account, which has the same key id, does not
// stand in for the key that was named.
func TestConfined_OtherAccount(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const otherBase = "arn:aws:kms:" + fakeRegion + ":999988887777:"

	for _, attributes := range []string{acmePrefix, acmeTags, acmePrefixTags} {
		t.Run(attributes, func(t *testing.T) {
			t.Parallel()
			client := newFakeKMS()
			id := addScopedKey(t, client, "ca", tagsOf("acme", "prod"), "alias/acme/ca")
			foreign := otherBase + "key/" + id
			client.describeKey = func(req *kms.DescribeKeyInput) (*kms.DescribeKeyOutput, error) {
				client.mu.Lock()
				defer client.mu.Unlock()
				meta := client.keys[id].meta
				if strings.HasPrefix(aws.ToString(req.KeyId), otherBase) {
					meta.Arn = aws.String(foreign)
				}
				return &kms.DescribeKeyOutput{KeyMetadata: &meta}, nil
			}
			p := confinedProvider(t, client, attributes)
			for _, name := range []string{foreign, otherBase + "alias/acme/ca"} {
				_, err := p.GetKey(ctx, name)
				require.ErrorIs(t, err, awskmscrypto.ErrKeyOutOfScope, name)
				assert.NotErrorIs(t, err, cryptoprov.ErrKeyNotFound)
				var notFound *types.NotFoundException
				assert.True(t, errors.As(err, &notFound), "the answer of KMS is kept")
				_, err = p.KeyInfo(ctx, name, 0)
				require.ErrorIs(t, err, awskmscrypto.ErrKeyOutOfScope, name)
				_, _, err = p.ExportKey(ctx, name)
				require.ErrorIs(t, err, awskmscrypto.ErrKeyOutOfScope, name)
				require.ErrorIs(t, p.DestroyKey(ctx, name), awskmscrypto.ErrKeyOutOfScope, name)
			}
			assert.Zero(t, awskmscrypto.MetadataCacheLen(p), "a refused key is not remembered")
			assert.Zero(t, client.CallCount("ScheduleKeyDeletion"))
			_, err := p.GetKey(ctx, id)
			require.NoError(t, err)
		})
	}
}

// Below a prefix of its own a label may start with "aws/", which KMS reserves at
// the start of an alias only.
func TestConfined_ReservedLabel(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	client := newFakeKMS()
	addScopedKey(t, client, "aws/ca", nil, "alias/globex/aws/ca")
	p := confinedProvider(t, client, acmePrefix)
	var ids []string
	for _, label := range []string{"ca", "aws/ca"} {
		key, err := p.GenerateKey(ctx, ecdsaRequest(label))
		require.NoError(t, err, label)
		id, _, err := p.IdentifyKey(ctx, key)
		require.NoError(t, err)
		ids = append(ids, id)
	}
	described := client.CallCount("DescribeKey")
	for _, prefix := range []string{"a", "aws", "aws/"} {
		assert.Equal(t, ids[1:], listedIDs(t, p, &cryptoprov.ListKeysRequest{
			Filter: cryptoprov.KeyFilter{LabelPrefix: prefix},
		}), prefix)
	}
	assert.Equal(t, described+3, client.CallCount("DescribeKey"), "no key of another prefix is described")
}

// A label whose alias would be longer than KMS allows has no alias: a listing
// finds a key with it through its tag, or nothing.
func TestListKeys_LongLabel(t *testing.T) {
	t.Parallel()
	client := newFakeKMS()
	label := strings.Repeat("a", 252)
	id := addScopedKey(t, client, label, map[string]string{awskmscrypto.TagLabel: label, "org": "acme"}, "alias/acme/short")
	for attributes, want := range map[string][]string{
		"TagSearch=true":                 {id},
		acmePrefix + ",TagSearch=true":   {id},
		"RequiredTags=org=acme":          {},
		acmePrefix:                       {},
		acmePrefix + ",LabelSearch=scan": {id},
	} {
		p := confinedProvider(t, client, attributes)
		assert.Equal(t, want, listedIDs(t, p, &cryptoprov.ListKeysRequest{
			Filter: cryptoprov.KeyFilter{Label: label},
		}), attributes)
	}
	p := confinedProvider(t, client, "TagSearch=true")
	assert.Equal(t, []string{id}, listedIDs(t, p, &cryptoprov.ListKeysRequest{
		Filter: cryptoprov.KeyFilter{LabelPrefix: "aa"},
	}))
}

// The tagging API takes 50 tag names; the listing checks the others itself.
func TestConfined_ManyTags(t *testing.T) {
	t.Parallel()
	client := newFakeKMS()
	tags := map[string]string{"org": "acme"}
	for i := range 49 {
		tags[fmt.Sprintf("tag-%02d", i)] = "1"
	}
	id := addScopedKey(t, client, "ca", tags)
	p := confinedProvider(t, client, "RequiredTags=org=acme,TagSearch=true")

	want := map[string]string{}
	maps.Copy(want, tags)
	assert.Equal(t, []string{id}, listedIDs(t, p, &cryptoprov.ListKeysRequest{Filter: cryptoprov.KeyFilter{Tags: want}}))
	delete(want, "org")
	want["zz-1"], want["zz-2"] = "1", "1"
	assert.Empty(t, listedIDs(t, p, &cryptoprov.ListKeysRequest{Filter: cryptoprov.KeyFilter{Tags: want}}))
}

// KMS has no ":" in an alias, so the key of a label with one has "_" there.
func TestGenerateKey_LabelWithColon(t *testing.T) {
	t.Parallel()
	for attributes, alias := range map[string]string{
		"":         "alias/urn_ca",
		acmePrefix: "alias/acme/urn_ca",
	} {
		client := newFakeKMS()
		p := confinedProvider(t, client, attributes)
		_, err := p.GenerateKey(t.Context(), ecdsaRequest("urn:ca"))
		require.NoError(t, err)
		info, err := p.KeyInfo(t.Context(), alias, 0)
		require.NoError(t, err)
		assert.Equal(t, "urn:ca", info.Label)
		assert.Len(t, listedIDs(t, p, &cryptoprov.ListKeysRequest{Filter: cryptoprov.KeyFilter{Label: "urn:ca"}}), 1)
	}
}

// Two keys race for the alias of a label: one gets it and the other is discarded.
// Signatures and listings run while the tags of another key change.
func TestConfined_Concurrent(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	client := newFakeKMS()
	p := confinedProvider(t, client, acmePrefixTags)
	moving := addScopedKey(t, client, "moving", tagsOf("acme", "prod"), "alias/acme/moving")
	signer, err := p.GetKey(ctx, moving)
	require.NoError(t, err)

	const workers = 16
	var created atomic.Int32
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			key, err := p.GenerateKey(ctx, ecdsaRequest([]string{"a b", "a_b"}[i%2]))
			var exists *types.AlreadyExistsException
			if err != nil {
				assert.True(t, errors.As(err, &exists), "%v", err)
				return
			}
			created.Add(1)
			assert.NoError(t, signDigest(ctx, key))
		})
		wg.Go(func() {
			client.setTags(moving, tagsOf([]string{"acme", "globex"}[i%2], "prod"))
			if err := signDigest(ctx, signer); err != nil {
				assert.ErrorIs(t, err, awskmscrypto.ErrKeyOutOfScope)
			}
			_, err := p.ListKeys(ctx, &cryptoprov.ListKeysRequest{})
			assert.NoError(t, err)
		})
	}
	wg.Wait()
	assert.Equal(t, int32(1), created.Load())
	assert.Equal(t, workers-1, client.CallCount("ScheduleKeyDeletion"))
}

func TestExportKey_ContextEnded(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	client := newFakeKMS()
	_, _, err := newProvider(t, client).ExportKey(ctx, "id")
	require.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, client.CallCount("DescribeKey"))
}

// The alias of the prefix can be on any page of the aliases of the key.
func TestConfined_AliasOnLaterPage(t *testing.T) {
	t.Parallel()
	client := newFakeKMS()
	id := addScopedKey(t, client, "ca", nil, "alias/acme/ca")
	for i := range awskmscrypto.ListAliasesLimit {
		client.setAlias(fmt.Sprintf("alias/a-%03d", i), id)
	}
	_, err := confinedProvider(t, client, acmePrefix).GetKey(t.Context(), id)
	require.NoError(t, err)
}

func TestConfined_GenerateKey(t *testing.T) {
	t.Parallel()

	t.Run("sets the alias and the tags", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		client := newFakeKMS()
		p := confinedProvider(t, client, acmePrefixTags)
		req := ecdsaRequest("root ca")
		req.Tags = map[string]string{
			"org":   "acme",
			"stage": "1",
		}
		key, err := p.GenerateKey(ctx, req)
		require.NoError(t, err)
		require.NoError(t, signDigest(ctx, key))

		ki, err := p.KeyInfo(ctx, "alias/acme/root_ca", cryptoprov.KeyFieldsAll)
		require.NoError(t, err)
		assert.Equal(t, "root ca", ki.Label, "the label is the one of the caller")
		assert.Equal(t, map[string]string{
			"org":   "acme",
			"env":   "prod",
			"stage": "1",
		}, ki.Tags)

		// the provider of another organization does not see it
		other := confinedProvider(t, client, "AliasPrefix=globex/")
		_, err = other.GetKey(ctx, ki.ID)
		require.ErrorIs(t, err, awskmscrypto.ErrKeyOutOfScope)
	})

	t.Run("refused before any request", func(t *testing.T) {
		t.Parallel()
		otherTag := ecdsaRequest("ca")
		otherTag.Tags = map[string]string{"org": "globex"}
		tcases := []struct {
			name       string
			attributes string
			req        *cryptoprov.GenerateKeyRequest
			err        string
		}{
			{"no label", acmePrefix, ecdsaRequest(""), "a label is required with the AliasPrefix attribute"},
			{"alias too long", acmePrefix, ecdsaRequest(strings.Repeat("a", 246)), "the alias of the label has 257 characters, more than 256"},
			{"another tag value", acmeTags, otherTag, `invalid tag "org": the RequiredTags attribute has another value`},
		}
		for _, tc := range tcases {
			client := newFakeKMS()
			_, err := confinedProvider(t, client, tc.attributes).GenerateKey(t.Context(), tc.req)
			require.EqualError(t, err, tc.err, tc.name)
			assert.Zero(t, client.CallCount("CreateKey"), tc.name)
		}
	})

	t.Run("no label with tags only", func(t *testing.T) {
		t.Parallel()
		client := newFakeKMS()
		_, err := confinedProvider(t, client, acmeTags).GenerateKey(t.Context(), ecdsaRequest(""))
		require.NoError(t, err)
	})

	// without its alias the key is outside the scope of its own provider
	t.Run("alias taken", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		client := newFakeKMS()
		p := confinedProvider(t, client, acmePrefix)
		first, err := p.GenerateKey(ctx, ecdsaRequest("ca"))
		require.NoError(t, err)

		_, err = p.GenerateKey(ctx, ecdsaRequest("ca"))
		var exists *types.AlreadyExistsException
		require.True(t, errors.As(err, &exists), "%v", err)
		assert.Equal(t, 1, client.CallCount("ScheduleKeyDeletion"), "the second key is discarded")
		require.NoError(t, signDigest(ctx, first))
	})

	// a key that is discarded does not keep the alias of its label
	t.Run("no public key", func(t *testing.T) {
		t.Parallel()
		client := newFakeKMS()
		client.getPublicKey = func(*kms.GetPublicKeyInput) (*kms.GetPublicKeyOutput, error) {
			return nil, throttlingError()
		}
		_, err := confinedProvider(t, client, acmePrefix).GenerateKey(t.Context(), ecdsaRequest("ca"))
		require.Error(t, err)
		assert.Equal(t, 1, client.CallCount("ScheduleKeyDeletion"))
		assert.Zero(t, client.aliasCount())
	})

	// KMS is eventually consistent: the signer is returned when it can sign
	t.Run("alias seen late", func(t *testing.T) {
		t.Parallel()
		client := newFakeKMS()
		client.aliasLag = 2
		p := confinedProvider(t, client, acmePrefix)
		awskmscrypto.SetSettleInterval(p, 1)
		key, err := p.GenerateKey(t.Context(), ecdsaRequest("ca"))
		require.NoError(t, err)
		require.NoError(t, signDigest(t.Context(), key))
	})
	t.Run("alias not seen", func(t *testing.T) {
		t.Parallel()
		client := newFakeKMS()
		client.aliasLag = 1000
		p := confinedProvider(t, client, acmePrefix)
		awskmscrypto.SetSettleInterval(p, 1)
		key, err := p.GenerateKey(t.Context(), ecdsaRequest("ca"))
		require.NoError(t, err, "KMS confirmed the key and its alias")
		assert.Zero(t, client.CallCount("ScheduleKeyDeletion"))
		require.ErrorIs(t, signDigest(t.Context(), key), awskmscrypto.ErrKeyOutOfScope)
	})
	t.Run("no answer", func(t *testing.T) {
		t.Parallel()
		client := newFakeKMS()
		client.aliasHang = true
		p := confinedProvider(t, client, acmePrefix)
		awskmscrypto.SetSettleTimeout(p, time.Millisecond)
		_, err := p.GenerateKey(t.Context(), ecdsaRequest("ca"))
		require.NoError(t, err)
		assert.Zero(t, client.CallCount("ScheduleKeyDeletion"))
	})
	t.Run("context ends while waiting", func(t *testing.T) {
		t.Parallel()
		client := newFakeKMS()
		client.aliasLag = 1000
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		p := confinedProvider(t, client, acmePrefix)
		awskmscrypto.SetSettleInterval(p, 1<<62)
		client.createAlias = func(*kms.CreateAliasInput) (*kms.CreateAliasOutput, error) {
			cancel()
			return &kms.CreateAliasOutput{}, nil
		}
		_, err := p.GenerateKey(ctx, ecdsaRequest("ca"))
		require.NoError(t, err)
	})
}

// A listing has the keys of the scope only, once each, from every source.
func TestConfined_ListKeys(t *testing.T) {
	t.Parallel()
	const labelTag = awskmscrypto.TagLabel
	withLabel := func(tags map[string]string, label string) map[string]string {
		tags[labelTag] = label
		return tags
	}

	client := newFakeKMS()
	// two aliases of the prefix, and a label that gives another alias
	own1 := addScopedKey(t, client, "ca", withLabel(tagsOf("acme", "prod"), "ca"), "alias/acme/ca", "alias/acme/ca-old", "alias/zz")
	own2 := addScopedKey(t, client, "tls", withLabel(tagsOf("acme", "prod"), "tls"), "alias/acme/tls")
	// the same label, and one of the two conditions
	addScopedKey(t, client, "ca", withLabel(tagsOf("globex", "prod"), "ca"), "alias/globex/ca")
	addScopedKey(t, client, "ca", withLabel(tagsOf("globex", "prod"), "ca"), "alias/acme/ca-globex")
	addScopedKey(t, client, "ca", withLabel(tagsOf("acme", "prod"), "ca"), "alias/ca")
	addScopedKey(t, client, "acme/ca", nil)

	requests := []struct {
		name   string
		filter cryptoprov.KeyFilter
		want   []string
	}{
		{"all", cryptoprov.KeyFilter{}, []string{own1, own2}},
		{"label", cryptoprov.KeyFilter{Label: "ca"}, []string{own1}},
		{"label prefix", cryptoprov.KeyFilter{LabelPrefix: "c"}, []string{own1}},
		{"type", cryptoprov.KeyFilter{Types: []string{certutil.KeyTypeECDSA}}, []string{own1, own2}},
		{"other type", cryptoprov.KeyFilter{Types: []string{certutil.KeyTypeRSA}}, nil},
		{"tag", cryptoprov.KeyFilter{Tags: map[string]string{labelTag: "tls"}}, []string{own2}},
		{"tag of another organization", cryptoprov.KeyFilter{Tags: map[string]string{"org": "globex"}}, nil},
	}
	for _, attributes := range []string{
		acmePrefixTags,
		acmePrefixTags + ",TagSearch=true",
		acmePrefixTags + ",LabelSearch=scan",
		acmePrefixTags + ",TagSearch=true,LabelSearch=scan",
	} {
		for _, req := range requests {
			for _, pageSize := range []int{0, 1} {
				for _, fields := range []cryptoprov.KeyFields{0, cryptoprov.KeyFieldsAll} {
					t.Run(fmt.Sprintf("%s/%s/%d/%d", attributes, req.name, pageSize, fields), func(t *testing.T) {
						t.Parallel()
						p := confinedProvider(t, client, attributes)
						got := listedIDs(t, p, &cryptoprov.ListKeysRequest{
							Filter:   req.filter,
							Fields:   fields,
							PageSize: pageSize,
						})
						assert.ElementsMatch(t, req.want, got)
					})
				}
			}
		}
	}
}

// Each condition alone confines a listing.
func TestConfined_ListKeysOneCondition(t *testing.T) {
	t.Parallel()
	client := newFakeKMS()
	both := addScopedKey(t, client, "a", tagsOf("acme", "prod"), "alias/acme/a", "alias/acme/b")
	prefixed := addScopedKey(t, client, "b", tagsOf("globex", "prod"), "alias/acme/c")
	tagged := addScopedKey(t, client, "c", tagsOf("acme", "prod"), "alias/globex/a")
	addScopedKey(t, client, "d", nil)

	for attributes, want := range map[string][]string{
		acmePrefix:                     {both, prefixed},
		acmePrefix + ",TagSearch=true": {both, prefixed},
		acmeTags:                       {both, tagged},
		acmeTags + ",TagSearch=true":   {both, tagged},
		acmeTags + ",LabelSearch=scan": {both, tagged},
	} {
		assert.ElementsMatch(t, want, listedIDs(t, confinedProvider(t, client, attributes), &cryptoprov.ListKeysRequest{}), attributes)
	}
}

// With a prefix the listing asks about the keys of the prefix only, and with
// the tagging API about none.
func TestConfined_ListKeysRequests(t *testing.T) {
	t.Parallel()
	setup := func() *fakeKMS {
		client := newFakeKMS()
		for i := range 20 {
			addScopedKey(t, client, "x", tagsOf("globex", "prod"), fmt.Sprintf("alias/globex/%d", i))
		}
		addScopedKey(t, client, "ca", tagsOf("acme", "prod"), "alias/acme/ca")
		return client
	}

	client := setup()
	assert.Len(t, listedIDs(t, confinedProvider(t, client, acmePrefixTags), &cryptoprov.ListKeysRequest{}), 1)
	assert.Zero(t, client.CallCount("ListKeys"))
	assert.Equal(t, 2, client.CallCount("ListAliases"))
	assert.Equal(t, 1, client.CallCount("ListResourceTags"))

	client = setup()
	assert.Len(t, listedIDs(t, confinedProvider(t, client, acmeTags+",TagSearch=true"), &cryptoprov.ListKeysRequest{}), 1)
	assert.Zero(t, client.CallCount("ListKeys"))
	assert.Zero(t, client.CallCount("ListResourceTags"))
}

// A key whose aliases or tags the caller may not read is not listed; another
// failure ends the listing.
func TestConfined_ListKeysCheckFails(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		err    error
		listed bool
	}{
		{"denied", &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "no"}, true},
		{"gone", notFoundError("ca"), true},
		{"throttled", throttlingError(), false},
	} {
		for _, api := range []string{"aliases", "tags"} {
			t.Run(tc.name+"/"+api, func(t *testing.T) {
				t.Parallel()
				client := newFakeKMS()
				id := addScopedKey(t, client, "ca", tagsOf("acme", "prod"), "alias/acme/ca")
				if api == "tags" {
					client.listResourceTags = func(*kms.ListResourceTagsInput) (*kms.ListResourceTagsOutput, error) { return nil, tc.err }
				} else {
					client.listAliases = func(req *kms.ListAliasesInput) (*kms.ListAliasesOutput, error) {
						if req.KeyId != nil {
							return nil, tc.err
						}
						return &kms.ListAliasesOutput{
							Aliases: []types.AliasListEntry{
								{AliasName: aws.String("alias/acme/ca"), TargetKeyId: aws.String(id)},
							},
						}, nil
					}
				}
				res, err := confinedProvider(t, client, acmePrefixTags).ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
				if !tc.listed {
					require.ErrorIs(t, err, tc.err)
					return
				}
				require.NoError(t, err)
				assert.Empty(t, res.Keys)
			})
		}
	}
}

func TestConfined_Attributes(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		attributes string
		err        string
	}{
		{"AliasPrefix=", `invalid AliasPrefix attribute "": it is empty`},
		{"AliasPrefix", `invalid AliasPrefix attribute "": it is empty`},
		{"AliasPrefix=alias/acme/", `invalid AliasPrefix attribute "alias/acme/": leave out "alias/"`},
		{"AliasPrefix=aws/", `invalid AliasPrefix attribute "aws/": the prefix "aws/" is reserved`},
		{"AliasPrefix=aws/acme/", `invalid AliasPrefix attribute "aws/acme/": the prefix "aws/" is reserved`},
		{"AliasPrefix=ac me/", `invalid AliasPrefix attribute "ac me/": expected letters, digits and "/_-"`},
		{"AliasPrefix=acme*", `invalid AliasPrefix attribute "acme*": expected letters, digits and "/_-"`},
		{"AliasPrefix=org:1/", `invalid AliasPrefix attribute "org:1/": expected letters, digits and "/_-"`},
		// "org-1" would have the keys of "org-10"
		{"AliasPrefix=org-1", `invalid AliasPrefix attribute "org-1": it must end with one of "/_-"`},
		{"AliasPrefix=acme/,AliasPrefix=globex/", "the AliasPrefix attribute is set twice"},
		{"RequiredTags=", `invalid RequiredTags attribute "": expected name=value pairs separated by ";"`},
		{"RequiredTags", `invalid RequiredTags attribute "": expected name=value pairs separated by ";"`},
		{"RequiredTags=org", `invalid RequiredTags attribute "org": expected name=value pairs separated by ";"`},
		{"RequiredTags=org=", `invalid RequiredTags attribute "org=": expected name=value pairs separated by ";"`},
		{"RequiredTags==acme", `invalid RequiredTags attribute "=acme": expected name=value pairs separated by ";"`},
		{"RequiredTags=org=acme;", `invalid RequiredTags attribute "org=acme;": expected name=value pairs separated by ";"`},
		{"RequiredTags=org=a*", `invalid RequiredTags attribute "org=a*": not a valid tag: "org"`},
		{"RequiredTags=org=a;org=b", `invalid RequiredTags attribute "org=a;org=b": the tag "org" is set twice`},
		{"RequiredTags=xpki-label=a", `invalid RequiredTags attribute "xpki-label=a": the "xpki-" prefix is reserved`},
		{"RequiredTags=org=a,RequiredTags=org=b", "the RequiredTags attribute is set twice"},
		{"RequiredTags=aws:org=a", `invalid RequiredTags attribute "aws:org=a": the "aws:" prefix is reserved`},
		{"RequiredTags=AWS:org=a", `invalid RequiredTags attribute "AWS:org=a": the "aws:" prefix is reserved`},
		{"AliasPrefix=acme/,TagSearch", `the TagSearch attribute of a confined provider has no value`},
		{"AliasPrefix=acme/,Endpoint=", `the Endpoint attribute of a confined provider has no value`},
		{"AliasPrefix=acme/,Region=eu-west-2", "the Region attribute is set twice"},
		// a mistake that would leave a condition out
		{"RequiredTags=org=acme,env=prod", `unknown attribute "env" of a confined provider`},
		{"AliasPrefix=acme/,RequiredTag=org=acme", `unknown attribute "RequiredTag" of a confined provider`},
	} {
		cfg := testTokenCfg()
		cfg.atts = "Region=us-west-2," + tc.attributes
		p, err := awskmscrypto.Init(cfg)
		require.EqualError(t, err, tc.err, tc.attributes)
		assert.Nil(t, p)
	}

	// room for a label of one character, and none
	for size, valid := range map[int]bool{249: true, 250: false} {
		cfg := testTokenCfg()
		cfg.atts = "Region=us-west-2,AliasPrefix=" + strings.Repeat("a", size-1) + "/"
		_, err := awskmscrypto.Init(cfg)
		if valid {
			require.NoError(t, err)
		} else {
			require.ErrorContains(t, err, "it is too long")
		}
	}

	for _, attributes := range []string{
		"",
		"Region=us-west-2,Region=eu-west-2,TagSearch",
		"Region=us-west-2,Unknown=1",
		"Region=us-west-2, AliasPrefix = org-1- , RequiredTags = org = acme ; cost center=a=b ,TagSearch=false,",
		"Region=us-west-2,Endpoint=http://localhost,TaggingEndpoint=http://localhost,LabelSearch=index,DescribeConcurrency=1,MetadataCacheSize=1,AliasPrefix=a/",
	} {
		cfg := testTokenCfg()
		cfg.atts = attributes
		_, err := awskmscrypto.Init(cfg)
		require.NoError(t, err, attributes)
	}
}

// A provider without the attributes makes no request for a check.
func TestConfined_NotConfined(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	client := newFakeKMS()
	id := addScopedKey(t, client, "ca", nil, "alias/ca")
	p := newProvider(t, client)
	key, err := p.GetKey(ctx, "alias/ca")
	require.NoError(t, err)
	require.NoError(t, signDigest(ctx, key))
	require.NoError(t, p.DestroyKey(ctx, id))
	assert.True(t, slices.Equal([]int{0, 0, 1}, []int{
		client.CallCount("ListAliases"),
		client.CallCount("ListResourceTags"),
		client.CallCount("DescribeKey"),
	}))
}

// TestConfined_LocalKMS runs two confined providers of one account on the
// emulator: neither reaches a key of the other.
func TestConfined_LocalKMS(t *testing.T) {
	testenv.RequireTCP(t, "local-kms", localKMSAddr)
	t.Setenv("AWS_ACCESS_KEY_ID", "notusedbyemulator")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "notusedbyemulator")

	run := uuid.NewV7().String()
	load := func(org string) *awskmscrypto.Provider {
		cfg := testTokenCfg()
		cfg.atts = fmt.Sprintf("Endpoint=%s,Region=eu-west-2,AliasPrefix=%s/%s/,RequiredTags=org=%s;run=%s",
			localKMSEndpoint, run, org, org, run)
		p, err := awskmscrypto.Init(cfg)
		require.NoError(t, err)
		return p
	}
	orgs := []string{"acme", "globex"}
	providers := map[string]*awskmscrypto.Provider{}
	ids := map[string]string{}
	for _, org := range orgs {
		p := load(org)
		key, err := p.GenerateKey(t.Context(), ecdsaRequest("ca"))
		require.NoError(t, err)
		id, label, err := p.IdentifyKey(t.Context(), key)
		require.NoError(t, err)
		assert.Equal(t, "ca", label)
		t.Cleanup(func() { assert.NoError(t, p.DestroyKey(context.Background(), id)) })
		require.NoError(t, signDigest(t.Context(), key))
		providers[org], ids[org] = p, id
	}

	for i, org := range orgs {
		p := providers[org]
		other := orgs[1-i]
		alias := "alias/" + run + "/" + other + "/ca"
		info, err := providers[other].KeyInfo(t.Context(), alias, cryptoprov.KeyFieldTags)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"org": other, "run": run}, info.Tags)

		for _, name := range []string{ids[other], info.Name, alias, strings.Replace(info.Name, "key/"+ids[other], alias, 1)} {
			_, err := p.GetKey(t.Context(), name)
			require.ErrorIs(t, err, awskmscrypto.ErrKeyOutOfScope, name)
			_, err = p.KeyInfo(t.Context(), name, 0)
			require.ErrorIs(t, err, awskmscrypto.ErrKeyOutOfScope, name)
			require.ErrorIs(t, p.DestroyKey(t.Context(), name), awskmscrypto.ErrKeyOutOfScope, name)
		}
		assert.Equal(t, []string{ids[org]}, listedIDs(t, p, &cryptoprov.ListKeysRequest{}))
		assert.Equal(t, []string{ids[org]}, listedIDs(t, p, &cryptoprov.ListKeysRequest{
			Filter: cryptoprov.KeyFilter{Label: "ca"},
		}))
	}
}
