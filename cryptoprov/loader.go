package cryptoprov

import (
	"sync"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
)

// ErrProviderExcluded is the cause of the error a ProviderLoader returns for
// a provider that the build left out: crypto11, awskmscrypto and
// gcpkmscrypto are replaced by a stub when the binary is built with
// xpki_without_pkcs11, xpki_without_aws or xpki_without_gcp, and crypto11
// also in a build without cgo. The stub keeps the loader of the package and
// registers it under the same manufacturer name, so a token configuration
// that names the provider fails in LoadProvider with this error, which says
// why the provider is missing, and not as a provider that was never
// registered.
var ErrProviderExcluded = errors.New("provider is excluded from this build")

// ProviderLoader is interface for loading provider by manufacturer
type ProviderLoader func(cfg TokenConfig) (Provider, error)

var (
	lockLoaders sync.RWMutex
	loaders     = make(map[string]ProviderLoader)
)

// Register registers loader for the token configs whose Manufacturer is
// manufacturer. A name that already has a loader keeps it, and Register
// returns a wrapped ErrDuplicateProvider. The registry is process-global:
// provider packages register from init(), and an application registers
// crypto11.LoadProvider under the names of its PKCS#11 vendors
// (cryptoprov/loader does it from a configuration).
func Register(manufacturer string, loader ProviderLoader) error {
	lockLoaders.Lock()
	defer lockLoaders.Unlock()

	if _, ok := loaders[manufacturer]; ok {
		return errors.Wrapf(ErrDuplicateProvider, "already registered: %s", manufacturer)
	}

	loaders[manufacturer] = loader

	return nil
}

// Unregister provider loader by manufacturer
func Unregister(manufacturer string) (ProviderLoader, error) {
	lockLoaders.Lock()
	defer lockLoaders.Unlock()

	if loader, ok := loaders[manufacturer]; ok {
		delete(loaders, manufacturer)
		return loader, nil
	}

	return nil, errors.Errorf("not registered: %s", manufacturer)
}

// Registered returns registered providers
func Registered() []string {
	lockLoaders.RLock()
	defer lockLoaders.RUnlock()

	list := []string{}
	for m := range loaders {
		list = append(list, m)
	}
	return list
}

// LoadProvider reads the token configuration at configLocation with
// LoadTokenConfig and loads its provider with LoadProviderFromConfig.
func LoadProvider(configLocation string) (Provider, error) {
	tc, err := LoadTokenConfig(configLocation)
	if err != nil {
		return nil, err
	}
	return LoadProviderFromConfig(tc)
}

// LoadProviderFromConfig loads the provider of a token configuration that is
// not a file: it calls the loader registered for cfg.Manufacturer() with cfg
// as it is. An application uses it to supply what the file does not have,
// such as a PIN typed by the operator, by wrapping the TokenConfig that
// LoadTokenConfig returned; nothing is written to disk. The PIN is used as
// given: a "file:" prefix is resolved by LoadTokenConfig only.
//
// A manufacturer without a loader is an error, and so is a nil cfg, typed
// nil included. The error of the loader is returned unchanged, so a
// provider the build left out fails with ErrProviderExcluded.
func LoadProviderFromConfig(cfg TokenConfig) (Provider, error) {
	if isNil(cfg) {
		return nil, errors.New("nil token configuration")
	}
	manufacturer := cfg.Manufacturer()
	lockLoaders.RLock()
	loader, ok := loaders[manufacturer]
	lockLoaders.RUnlock()
	if !ok {
		return nil, errors.Errorf("provider not registered: %s", manufacturer)
	}

	prov, err := loader(cfg)
	if err != nil {
		return nil, err
	}

	return prov, nil
}

// Load returns Crypto with loaded providers from the given config locations.
// Each config must name a different manufacturer and model than the others
// (ErrDuplicateProvider). On error, Load closes the providers it already
// loaded that implement Close() error.
func Load(defaultConfig string, providersConfigs []string) (c *Crypto, err error) {
	var loaded []Provider
	defer func() {
		if err != nil {
			closeProviders(loaded)
		}
	}()

	p, err := LoadProvider(defaultConfig)
	if err != nil {
		return nil, err
	}
	loaded = append(loaded, p)

	// ByManufacturer finds the default provider without adding it (XPKI-113)
	c, err = New(p, nil)
	if err != nil {
		return nil, err
	}
	for _, configLocation := range providersConfigs {
		p, err = LoadProvider(configLocation)
		if err != nil {
			return nil, err
		}
		loaded = append(loaded, p)
		if err = c.Add(p); err != nil {
			return nil, errors.WithMessagef(err, "unable to add provider from %s", configLocation)
		}
	}
	return c, nil
}

// closeProviders closes the providers that implement Close() error, such
// as crypto11.PKCS11Lib, and logs the errors, since the caller is already
// returning one.
func closeProviders(providers []Provider) {
	for _, p := range providers {
		if isNil(p) {
			continue
		}
		if closer, ok := p.(interface{ Close() error }); ok {
			if cerr := closer.Close(); cerr != nil {
				logger.KV(xlog.ERROR,
					"reason", "close",
					"manufacturer", p.Manufacturer(),
					"model", p.Model(),
					"err", cerr.Error(),
				)
			}
		}
	}
}
