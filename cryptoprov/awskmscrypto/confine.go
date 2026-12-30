//go:build !xpki_without_aws

package awskmscrypto

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
)

const (
	// aliasSeparators are the characters an alias name may have besides
	// letters and digits. An AliasPrefix ends with one of them, so that the
	// prefix of one owner ("org-1/") is not the start of another's ("org-10/").
	aliasSeparators = "/_-"
	// requiredTagsSeparator is between the pairs of RequiredTags. It is not
	// valid in a tag, as the comma between two attributes is not.
	requiredTagsSeparator = ";"
	// maxTagNameLength is the KMS limit on a tag name, and maxAliasLength on an
	// alias name with "alias/", in characters.
	maxTagNameLength = 128
	maxAliasLength   = 256
	// awsTagPrefix starts, in any case, the tag names that only AWS may set.
	awsTagPrefix = "aws:"

	// GenerateKey of a confined provider looks at most settleAttempts times,
	// settleInterval apart and settleTimeout in all, whether KMS shows the
	// alias and the tags of the new key.
	settleAttempts = 10
	settleInterval = 500 * time.Millisecond
	settleTimeout  = 5 * time.Second
)

// knownAttributes are the names a confined provider accepts.
var knownAttributes = []string{
	attrEndpoint,
	attrRegion,
	attrTagSearch,
	attrTaggingEndpoint,
	attrLabelSearch,
	attrDescribeConcurrency,
	attrMetadataCacheSize,
	attrAliasPrefix,
	attrRequiredTags,
}

// scope is the part of an account a provider is confined to. A key is in it
// when it has an alias that starts with aliasPrefix and every tag of tags. A nil
// scope is the one of a provider that is not confined.
type scope struct {
	// aliasPrefix starts with "alias/"; it is empty when only tags confine.
	aliasPrefix string
	// tags are nil when only the prefix confines.
	tags map[string]string
}

// parseScope reads the scope from the token config Attributes, nil when they
// have none. A mistake must not widen the scope, so with a condition an attribute
// that is unknown, set twice or without a value is an error: it can be a
// misspelled condition, or a tag after a comma.
func parseScope(attributes string) (*scope, error) {
	var s *scope
	var names []string
	repeated, noValue := "", ""
	for entry := range strings.SplitSeq(attributes, ",") {
		name, value, _ := strings.Cut(entry, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if name == "" && value == "" {
			continue
		}
		if slices.Contains(names, name) {
			repeated = name
		}
		names = append(names, name)
		if name == attrAliasPrefix || name == attrRequiredTags {
			if s == nil {
				s = &scope{}
			}
			var err error
			if name == attrAliasPrefix {
				s.aliasPrefix, err = parseAliasPrefix(value)
			} else {
				s.tags, err = parseRequiredTags(value)
			}
			if err != nil {
				return nil, errors.WithMessagef(err, "invalid %s attribute %q", name, value)
			}
		} else if value == "" {
			noValue = name
		}
	}
	if s == nil {
		return nil, nil
	}
	for _, name := range names {
		if !slices.Contains(knownAttributes, name) {
			return nil, errors.Errorf("unknown attribute %q of a confined provider", name)
		}
	}
	if repeated != "" {
		return nil, errors.Errorf("the %s attribute is set twice", repeated)
	}
	if noValue != "" {
		return nil, errors.Errorf("the %s attribute of a confined provider has no value", noValue)
	}
	return s, nil
}

// parseAliasPrefix returns the alias name prefix, with "alias/", of an
// AliasPrefix attribute.
func parseAliasPrefix(value string) (string, error) {
	switch {
	case value == "":
		return "", errors.New("it is empty")
	case strings.HasPrefix(value, aliasPrefix):
		return "", errors.Errorf("leave out %q", aliasPrefix)
	case strings.HasPrefix(value, reservedAliasPrefix):
		return "", errors.Errorf("the prefix %q is reserved", reservedAliasPrefix)
	case aliasCharacters(value) != value:
		return "", errors.Errorf("expected letters, digits and %q", aliasSeparators)
	case !strings.ContainsRune(aliasSeparators, rune(value[len(value)-1])):
		return "", errors.Errorf("it must end with one of %q", aliasSeparators)
	case len(aliasPrefix)+len(value) >= maxAliasLength:
		return "", errors.New("it is too long")
	}
	return aliasPrefix + value, nil
}

// parseRequiredTags returns the tags of a RequiredTags attribute,
// "name=value;name=value".
func parseRequiredTags(value string) (map[string]string, error) {
	tags := map[string]string{}
	for pair := range strings.SplitSeq(value, requiredTagsSeparator) {
		name, tag, _ := strings.Cut(pair, "=")
		name, tag = strings.TrimSpace(name), strings.TrimSpace(tag)
		if name == "" || tag == "" {
			return nil, errors.Errorf("expected name=value pairs separated by %q", requiredTagsSeparator)
		}
		if strings.HasPrefix(name, reservedTagPrefix) {
			return nil, errors.Errorf("the %q prefix is reserved", reservedTagPrefix)
		}
		if strings.HasPrefix(strings.ToLower(name), awsTagPrefix) {
			return nil, errors.Errorf("the %q prefix is reserved", awsTagPrefix)
		}
		if utf8.RuneCountInString(name) > maxTagNameLength || !validTagValue(name) || !validTagValue(tag) {
			return nil, errors.Errorf("not a valid tag: %q", name)
		}
		if _, ok := tags[name]; ok {
			return nil, errors.Errorf("the tag %q is set twice", name)
		}
		tags[name] = tag
	}
	return tags, nil
}

// hasPrefix reports whether an alias prefix confines the provider.
func (s *scope) hasPrefix() bool {
	return s != nil && s.aliasPrefix != ""
}

// requiredTags returns the tags a key must have, nil when there are none.
func (s *scope) requiredTags() map[string]string {
	if s == nil {
		return nil
	}
	return s.tags
}

// aliasOf returns the alias GenerateKey gives a key with label: the one of
// aliasFromLabel, or with an alias prefix the whole label below it: there "aws/"
// at its start is not reserved. It is "alias/" for a label that gives none.
func (p *Provider) aliasOf(label string) string {
	if label == "" || !p.scope.hasPrefix() {
		return aliasFromLabel(label)
	}
	return p.scope.aliasPrefix + aliasCharacters(label)
}

// checkLabel refuses a label that leaves a new key without the alias that the
// scope needs.
func (p *Provider) checkLabel(label string) error {
	if !p.scope.hasPrefix() {
		return nil
	}
	if label == "" {
		return errors.Errorf("a label is required with the %s attribute", attrAliasPrefix)
	}
	if size := len(p.aliasOf(label)); size > maxAliasLength {
		return errors.Errorf("the alias of the label has %d characters, more than %d", size, maxAliasLength)
	}
	return nil
}

// scopedKey describes the key keyID, a key id, ARN or alias, and refuses one
// that is outside the scope. id is what the requests that follow must name: for a
// confined provider the key id that was checked, since an alias can be moved to
// another key after the check. tags are nil unless the check read them.
//
// The check names the key by its ARN. DescribeKey also answers for a key of
// another account that allows it, and the key id alone could then be the one of a
// key of this account: the copies of a multi-Region key share it.
func (p *Provider) scopedKey(ctx context.Context, keyID string) (meta *types.KeyMetadata, id string, tags map[string]string, err error) {
	meta, err = p.describeKey(ctx, keyID)
	if err != nil {
		return nil, "", nil, err
	}
	if p.scope == nil {
		p.remember(meta)
		return meta, keyID, nil, nil
	}
	id = aws.ToString(meta.KeyId)
	arn := aws.ToString(meta.Arn)
	if id == "" || arn == "" {
		return nil, "", nil, errors.Wrapf(errEmptyResponse, "failed to describe key, id=%s", keyID)
	}
	tags, err = p.checkScope(ctx, arn, keyID)
	var notFound *types.NotFoundException
	if errors.As(err, &notFound) {
		// DescribeKey found the key, so it is in another account or KMS does not
		// show it everywhere yet: it is refused, and not reported as gone
		err = cryptoprov.MarkError(
			errors.WithMessagef(notFound, "key %s is not found in the account of the provider", keyID),
			ErrKeyOutOfScope)
	}
	if err != nil {
		return nil, "", nil, err
	}
	p.remember(meta)
	return meta, id, tags, nil
}

// checkScope returns an error that is ErrKeyOutOfScope unless KMS says that key,
// a key id or its ARN and not an alias, is in the scope of p, which is not nil.
// The error calls the key name, which the caller knows: the id of a key outside
// the scope is not for whoever has only its alias. The tags are nil when no tag
// confines the provider.
func (p *Provider) checkScope(ctx context.Context, key, name string) (map[string]string, error) {
	if p.scope.hasPrefix() {
		alias, err := p.scopeAlias(ctx, key, name)
		if err != nil {
			return nil, err
		}
		if alias == "" {
			return nil, errors.Wrapf(ErrKeyOutOfScope, "key %s has no alias of the %s attribute", name, attrAliasPrefix)
		}
	}
	required := p.scope.requiredTags()
	if len(required) == 0 {
		return nil, nil
	}
	tags, err := p.resourceTags(ctx, key, name)
	if err != nil {
		return nil, err
	}
	if !tagsMatch(required, tags) {
		return nil, errors.Wrapf(ErrKeyOutOfScope, "key %s does not have the tags of the %s attribute", name, attrRequiredTags)
	}
	return tags, nil
}

// scopeAlias returns the first alias, in name order, of key, a key id or its ARN,
// that starts with the alias prefix of the scope, or "" when it has none. An error
// calls the key name.
func (p *Provider) scopeAlias(ctx context.Context, key, name string) (string, error) {
	first := ""
	id := cmp.Or(keyIDFromArn(key), key)
	input := &kms.ListAliasesInput{
		KeyId: aws.String(key),
		Limit: aws.Int32(listAliasesLimit),
	}
	for pageNumber := 1; ; pageNumber++ {
		page, err := p.kmsClient.ListAliases(ctx, input)
		if err != nil {
			return "", kmsError(err, "failed to list aliases, id=%s", name)
		}
		if page == nil {
			return "", errors.Wrapf(errEmptyResponse, "failed to list aliases, id=%s", name)
		}
		for _, entry := range page.Aliases {
			alias := aws.ToString(entry.AliasName)
			if aliasTargetID(&entry) != id || !strings.HasPrefix(alias, p.scope.aliasPrefix) {
				continue
			}
			if first == "" || alias < first {
				first = alias
			}
		}
		if !page.Truncated {
			return first, nil
		}
		if aws.ToString(page.NextMarker) == "" {
			return "", errors.Errorf("failed to list aliases, id=%s: page %d is truncated without a marker", name, pageNumber)
		}
		input.Marker = page.NextMarker
	}
}

// settle waits until KMS, which is eventually consistent, shows that the new
// key id is in the scope, so that its signer does not refuse the first signature.
// KMS has confirmed the alias and the tags, so a key that is not seen in time is
// logged and kept.
func (p *Provider) settle(ctx context.Context, id string) {
	limited, cancel := context.WithTimeout(ctx, p.settleTimeout)
	defer cancel()
	for attempt := 1; ; attempt++ {
		_, err := p.checkScope(limited, id, id)
		if err == nil || ctx.Err() != nil {
			return
		}
		pending := errors.Is(err, ErrKeyOutOfScope) || errors.Is(err, cryptoprov.ErrKeyNotFound)
		if !pending || attempt == settleAttempts {
			logger.KV(xlog.WARNING, "reason", "settle", "id", id, "err", err.Error())
			return
		}
		select {
		case <-limited.Done():
			if ctx.Err() == nil {
				logger.KV(xlog.WARNING, "reason", "settle", "id", id, "err", err.Error())
			}
			return
		case <-time.After(p.settleInterval):
		}
	}
}
