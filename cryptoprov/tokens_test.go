package cryptoprov_test

import (
	"context"
	stderrors "errors"
	"slices"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tokenProvider is a provider with several tokens, as a PKCS#11 module is:
// the current one is the provider itself, and every other slot has a
// KeyManager of its own.
type tokenProvider struct {
	*inmemcrypto.Provider
	tokens   []cryptoprov.TokenInfo
	slots    map[uint]cryptoprov.KeyManager
	listErr  error
	tokenErr error
}

func newTokenProvider(tokens ...cryptoprov.TokenInfo) *tokenProvider {
	p := &tokenProvider{
		Provider: inmemcrypto.NewProvider(),
		tokens:   tokens,
		slots:    map[uint]cryptoprov.KeyManager{},
	}
	for _, token := range tokens {
		p.slots[token.SlotID] = inmemcrypto.NewProvider()
	}
	return p
}

func (p *tokenProvider) ListTokens(ctx context.Context) ([]cryptoprov.TokenInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.listErr != nil {
		return nil, p.listErr
	}
	return slices.Clone(p.tokens), nil
}

func (p *tokenProvider) Token(slotID uint) (cryptoprov.KeyManager, error) {
	if p.tokenErr != nil {
		return nil, p.tokenErr
	}
	return p.slots[slotID], nil
}

func TestTokenSelector_Match(t *testing.T) {
	t.Parallel()

	current := cryptoprov.TokenInfo{
		SlotID:  1,
		Serial:  "s1",
		Label:   "ca",
		Current: true,
	}
	other := cryptoprov.TokenInfo{
		SlotID: 2,
		Serial: "s2",
		Label:  "ca",
	}
	for _, tc := range []struct {
		sel     cryptoprov.TokenSelector
		current bool
		other   bool
	}{
		{cryptoprov.TokenSelector{}, true, false},
		{cryptoprov.TokenSelector{Label: "ca"}, true, true},
		{cryptoprov.TokenSelector{Serial: "s2"}, false, true},
		{cryptoprov.TokenSelector{Serial: "s2", Label: "ca"}, false, true},
		// both fields must match, not either of them
		{cryptoprov.TokenSelector{Serial: "s1", Label: "other"}, false, false},
		{cryptoprov.TokenSelector{Serial: "S1"}, false, false},
	} {
		assert.Equal(t, tc.current, tc.sel.Match(current), "%+v", tc.sel)
		assert.Equal(t, tc.other, tc.sel.Match(other), "%+v", tc.sel)
	}
	assert.True(t, cryptoprov.TokenSelector{}.IsDefault())
	assert.False(t, cryptoprov.TokenSelector{Label: "ca"}.IsDefault())
	assert.False(t, cryptoprov.TokenSelector{Serial: "s1"}.IsDefault())
}

func TestSelectTokens(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	tokens := []cryptoprov.TokenInfo{
		{SlotID: 1, Serial: "s1", Label: "ca", Current: true},
		{SlotID: 2, Serial: "s2", Label: "ca"},
		{SlotID: 3, Serial: "s3", Label: "issuing"},
	}
	prov := newTokenProvider(tokens...)

	selected, err := cryptoprov.SelectTokens(ctx, prov, cryptoprov.TokenSelector{})
	require.NoError(t, err)
	require.Len(t, selected, 1)
	assert.Equal(t, tokens[0], selected[0].Info)
	assert.Same(t, prov, selected[0].Keys, "the provider manages the keys of its current token")

	selected, err = cryptoprov.SelectTokens(ctx, prov, cryptoprov.TokenSelector{Label: "ca"})
	require.NoError(t, err)
	require.Len(t, selected, 2)
	assert.Equal(t, tokens[0], selected[0].Info)
	assert.Same(t, prov, selected[0].Keys)
	assert.Equal(t, tokens[1], selected[1].Info)
	assert.Same(t, prov.slots[2], selected[1].Keys, "another token has its own manager")

	selected, err = cryptoprov.SelectTokens(ctx, prov, cryptoprov.TokenSelector{Serial: "s3", Label: "issuing"})
	require.NoError(t, err)
	require.Len(t, selected, 1)
	assert.Equal(t, tokens[2], selected[0].Info)

	for _, sel := range []cryptoprov.TokenSelector{
		{Serial: "s1", Label: "issuing"},
		{Label: "none"},
	} {
		selected, err = cryptoprov.SelectTokens(ctx, prov, sel)
		require.Error(t, err)
		assert.True(t, stderrors.Is(err, cryptoprov.ErrTokenNotFound))
		assert.True(t, errors.Is(err, cryptoprov.ErrTokenNotFound))
		assert.Nil(t, selected)
	}
	assert.EqualError(t, err, `token not found: serial="", label="none"`)

	prov.tokenErr = errors.New("slot closed")
	_, err = cryptoprov.SelectTokens(ctx, prov, cryptoprov.TokenSelector{Serial: "s2"})
	assert.EqualError(t, err, "failed to open token on slot 2: slot closed")
	// the current token needs no other manager
	_, err = cryptoprov.SelectTokens(ctx, prov, cryptoprov.TokenSelector{Serial: "s1"})
	require.NoError(t, err)

	prov.listErr = errors.New("module failed")
	_, err = cryptoprov.SelectTokens(ctx, prov, cryptoprov.TokenSelector{})
	assert.EqualError(t, err, "failed to list tokens: module failed")

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = cryptoprov.SelectTokens(cancelled, newTokenProvider(tokens...), cryptoprov.TokenSelector{})
	assert.ErrorIs(t, err, context.Canceled)
}

// TestSelectTokens_SingleToken checks a provider that is not a
// TokenManager: one current token without serial or label.
func TestSelectTokens_SingleToken(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	prov := inmemcrypto.NewProvider()

	selected, err := cryptoprov.SelectTokens(ctx, prov, cryptoprov.TokenSelector{})
	require.NoError(t, err)
	require.Len(t, selected, 1)
	assert.Equal(t, cryptoprov.TokenInfo{
		Manufacturer: prov.Manufacturer(),
		Model:        prov.Model(),
		Current:      true,
	}, selected[0].Info)
	assert.Same(t, prov, selected[0].Keys)

	selected, err = cryptoprov.SelectTokens(ctx, prov, cryptoprov.TokenSelector{Label: "ca"})
	assert.ErrorIs(t, err, cryptoprov.ErrTokenNotFound)
	assert.EqualError(t, err, `token not found: serial="", label="ca"`)
	assert.Nil(t, selected)

	// a provider that does not manage keys
	_, err = cryptoprov.SelectTokens(ctx, newNamedProvider("m", "n"), cryptoprov.TokenSelector{})
	assert.ErrorIs(t, err, cryptoprov.ErrNotSupported)
	assert.EqualError(t, err, "key management: not supported by the provider")

	_, err = cryptoprov.SelectTokens(ctx, nil, cryptoprov.TokenSelector{})
	assert.ErrorIs(t, err, cryptoprov.ErrNilProvider)
	_, err = cryptoprov.SelectTokens(ctx, (*inmemcrypto.Provider)(nil), cryptoprov.TokenSelector{})
	assert.ErrorIs(t, err, cryptoprov.ErrNilProvider)
}
