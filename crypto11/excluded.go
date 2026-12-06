//go:build !cgo || xpki_without_pkcs11

package crypto11

import (
	"cmp"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
)

func init() {
	_ = cryptoprov.Register(registeredManufacturer, LoadProvider)
}

// LoadProvider is the loader of a build without the provider: the package
// was compiled with the xpki_without_pkcs11 tag or without cgo, which
// PKCS#11 needs. It returns an error that is cryptoprov.ErrProviderExcluded
// and names the manufacturer of cfg, since an application may register the
// loader under more names than the one of this package.
func LoadProvider(cfg cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
	manufacturer := registeredManufacturer
	if cfg != nil {
		manufacturer = cmp.Or(cfg.Manufacturer(), registeredManufacturer)
	}
	return nil, errors.Wrapf(cryptoprov.ErrProviderExcluded, "%s: %s", manufacturer, excludedReason)
}
