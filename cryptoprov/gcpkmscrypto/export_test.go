//go:build !xpki_without_gcp

package gcpkmscrypto

import (
	"context"
	"net/http"
	"time"

	"github.com/effective-security/xpki/v2/cryptoprov"
	"google.golang.org/api/option"
)

// NewTestProvider returns a provider for keyring that uses client, without
// the process-global KmsClientFactory, so tests can run in parallel.
func NewTestProvider(tc cryptoprov.TokenConfig, client KmsClient, keyring string) *Provider {
	return newProvider(tc, client, "", keyring)
}

// SetGenerationWait configures the wait for key generation: at most attempts
// polls, interval apart. sleep, when not nil, replaces the wait between
// polls.
func SetGenerationWait(p *Provider, interval time.Duration, attempts int, sleep func(context.Context, time.Duration) error) {
	p.pollInterval = interval
	p.pollAttempts = attempts
	p.sleep = sleep
}

// GenKey is genKey, so tests can cancel its context.
var GenKey = (*Provider).genKey

// InitWithTestCredentials is InitWithCredentials with the transport of the
// token requests and options of the KMS client, so that both reach fake
// servers, and the limit of a token renewal, 0 for the default one.
func InitWithTestCredentials(tc cryptoprov.TokenConfig, creds *cryptoprov.GCPCredentials, transport http.RoundTripper, timeout time.Duration, kmsOptions ...option.ClientOption) (*Provider, error) {
	return initWithCredentials(tc, creds, credentialsEnv{
		transport:  transport,
		timeout:    timeout,
		kmsOptions: kmsOptions,
	})
}

// NewKmsClient is the SDK client construction path of the default
// KmsClientFactory.
var NewKmsClient = newKmsClient
