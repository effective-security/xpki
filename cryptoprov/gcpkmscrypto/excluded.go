//go:build xpki_without_gcp

package gcpkmscrypto

import (
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
)

// excludedReason is why the provider is not in the build.
const excludedReason = "build tag xpki_without_gcp"

func init() {
	_ = cryptoprov.Register(ProviderName, KmsLoader)
}

// KmsLoader is the loader of a build without the provider: the package was
// compiled with the xpki_without_gcp tag, which leaves the Cloud KMS client,
// gRPC and protobuf out of the binary. It returns an error that is
// cryptoprov.ErrProviderExcluded.
func KmsLoader(cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
	return nil, errors.Wrapf(cryptoprov.ErrProviderExcluded, "%s: %s", ProviderName, excludedReason)
}
