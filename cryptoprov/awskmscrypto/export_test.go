//go:build !xpki_without_aws

package awskmscrypto

import (
	"time"

	"github.com/effective-security/xpki/v2/cryptoprov"
)

// Package constants exposed to the black-box tests.
const (
	DescribeConcurrency = describeConcurrency
	ListKeysLimit       = listKeysLimit
	ListAliasesLimit    = listAliasesLimit
	ResourcesPerPage    = resourcesPerPage
	TagLabel            = tagLabel
	TagType             = tagType
	TagSize             = tagSize
	TagUsage            = tagUsage
)

// NewTestProvider returns a provider for tc over client, with the listing
// settings of tc's Attributes and without the process-global
// KmsClientFactory, so tests can run in parallel. TagSearch is off.
func NewTestProvider(tc cryptoprov.TokenConfig, client KmsClient) *Provider {
	return NewTaggingTestProvider(tc, client, nil)
}

// NewTaggingTestProvider is NewTestProvider with tagClient as the Resource
// Groups Tagging API client, which turns TagSearch on when it is not nil.
func NewTaggingTestProvider(tc cryptoprov.TokenConfig, client KmsClient, tagClient TaggingClient) *Provider {
	opts, err := parseOptions(tc.Attributes())
	if err != nil {
		panic(err)
	}
	return newProvider(tc, client, tagClient, opts)
}

// SetDescribeConcurrency sets how many per-key requests a listing of p has
// in flight at once.
func SetDescribeConcurrency(p *Provider, n int) {
	p.describeConcurrency = n
}

// SetSettleInterval sets how long GenerateKey of a confined provider waits
// before it looks at a new key again.
func SetSettleInterval(p *Provider, d time.Duration) {
	p.settleInterval = d
}

// SetSettleTimeout sets how long GenerateKey of a confined provider looks at a
// new key at most.
func SetSettleTimeout(p *Provider, d time.Duration) {
	p.settleTimeout = d
}

// MetadataCacheLen returns the number of keys in the immutable metadata
// cache of p.
func MetadataCacheLen(p *Provider) int {
	return p.metaCache.len()
}

// Client returns the KMS client of p.
func Client(p *Provider) KmsClient {
	return p.kmsClient
}

// AssumeRole is assumeRole, so tests can set its timeout.
var AssumeRole = assumeRole

// LoadConfig is loadConfig, so tests can set its timeout.
var LoadConfig = loadConfig

// CheckRole is checkRole, so tests can set its timeout.
var CheckRole = checkRole

// DiscardTimeout is discardTimeout.
const DiscardTimeout = discardTimeout

// ParseKmsAttributes is parseKmsAttributes.
var ParseKmsAttributes = parseKmsAttributes

// AliasFromLabel is aliasFromLabel.
var AliasFromLabel = aliasFromLabel
