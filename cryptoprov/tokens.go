package cryptoprov

import (
	"context"

	"github.com/cockroachdb/errors"
)

// ErrTokenNotFound is the cause of the error SelectTokens returns when no
// token of the provider matches the selector.
var ErrTokenNotFound = errors.New("token not found")

// TokenSelector names the tokens of a provider that an operation works on,
// by serial number and label, as the --serial and --token flags of
// hsm-tool hsm key do. A token matches when it has the Serial and the Label
// of the selector, where an empty field matches any value; the zero
// selector names the token the provider is logged in to
// (TokenInfo.Current). A field matches the token value exactly, as the
// token configuration of crypto11 selects its token.
type TokenSelector struct {
	// Serial is the serial number of the token; empty matches any.
	Serial string
	// Label is the label of the token; empty matches any.
	Label string
}

// IsDefault reports whether s is the zero selector, which names the token
// the provider is logged in to.
func (s TokenSelector) IsDefault() bool {
	return s.Serial == "" && s.Label == ""
}

// Match reports whether s selects token.
func (s TokenSelector) Match(token TokenInfo) bool {
	if s.IsDefault() {
		return token.Current
	}
	return (s.Serial == "" || token.Serial == s.Serial) &&
		(s.Label == "" || token.Label == s.Label)
}

// SelectedToken is a token that SelectTokens selected, with the KeyManager
// of its keys.
type SelectedToken struct {
	// Info describes the token.
	Info TokenInfo
	// Keys manages the keys of the token.
	Keys KeyManager
}

// SelectTokens returns the tokens of prov that sel selects, in the order the
// provider lists them, each with the KeyManager of its keys: prov itself
// for the token it is logged in to, and TokenManager.Token for another one,
// which shows what the token gives a session that is not logged in.
//
// A provider that is not a TokenManager, such as a KMS or the in-memory
// provider, is one token, described by its manufacturer and model: it is
// current and has no serial number or label, so only the zero selector
// selects it.
//
// A provider that is not a KeyManager is a wrapped ErrNotSupported. When no
// token matches, the error is ErrTokenNotFound (errors.Is) and names the
// selector. ctx bounds the listing of the tokens.
func SelectTokens(ctx context.Context, prov Provider, sel TokenSelector) ([]SelectedToken, error) {
	if isNil(prov) {
		return nil, errors.WithStack(ErrNilProvider)
	}
	keys, ok := prov.(KeyManager)
	if !ok {
		return nil, errors.Wrap(ErrNotSupported, "key management")
	}
	tokens, ok := prov.(TokenManager)
	if !ok {
		token := TokenInfo{
			Manufacturer: prov.Manufacturer(),
			Model:        prov.Model(),
			Current:      true,
		}
		if !sel.Match(token) {
			return nil, sel.notFound()
		}
		return []SelectedToken{
			{
				Info: token,
				Keys: keys,
			},
		}, nil
	}

	list, err := tokens.ListTokens(ctx)
	if err != nil {
		return nil, errors.WithMessage(err, "failed to list tokens")
	}
	var selected []SelectedToken
	for _, token := range list {
		if !sel.Match(token) {
			continue
		}
		tokenKeys := keys
		if !token.Current {
			if tokenKeys, err = tokens.Token(token.SlotID); err != nil {
				return nil, errors.WithMessagef(err, "failed to open token on slot %d", token.SlotID)
			}
		}
		selected = append(selected, SelectedToken{
			Info: token,
			Keys: tokenKeys,
		})
	}
	if len(selected) == 0 {
		return nil, sel.notFound()
	}
	return selected, nil
}

// notFound returns the error of a selector that matched no token.
func (s TokenSelector) notFound() error {
	return MarkError(errors.Errorf("token not found: serial=%q, label=%q", s.Serial, s.Label), ErrTokenNotFound)
}
