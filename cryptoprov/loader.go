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

// CredentialsLoader loads the provider of cfg, which authenticates with creds
// and never with the identity of the process alone. LoadProviderWithCredentials
// has validated creds when it calls the loader; the loader checks that they
// are of its cloud (ErrInvalidCredentials) and does not keep or change them.
type CredentialsLoader func(cfg TokenConfig, creds *Credentials) (Provider, error)

var (
	lockLoaders        sync.RWMutex
	loaders            = make(map[string]ProviderLoader)
	credentialsLoaders = make(map[string]CredentialsLoader)
)

// Register registers loader for the token configs whose Manufacturer is
// manufacturer. A name that already has a loader keeps it, and Register
// returns a wrapped ErrDuplicateProvider. The registry is process-global:
// provider packages register from init(), and an application registers
// crypto11.LoadProvider under the names of its PKCS#11 vendors
// (cryptoprov/loader does it from a configuration). A nil loader is an error
// and leaves the name free.
func Register(manufacturer string, loader ProviderLoader) error {
	lockLoaders.Lock()
	defer lockLoaders.Unlock()

	if _, ok := loaders[manufacturer]; ok {
		return errors.Wrapf(ErrDuplicateProvider, "already registered: %s", manufacturer)
	}
	if loader == nil {
		return errors.Errorf("nil provider loader: %s", manufacturer)
	}

	loaders[manufacturer] = loader

	return nil
}

// RegisterWithCredentials registers the loader that
// LoadProviderWithCredentials calls for manufacturer, next to the one of
// Register. A provider package that takes credentials registers both from
// init(), that one first: a manufacturer without a ProviderLoader and a nil
// loader are an error. A provider that registers only a ProviderLoader is
// refused with ErrNotSupported when it is given credentials, so that it can
// not ignore them. A name that already has such a loader keeps it, and the
// error is a wrapped ErrDuplicateProvider.
func RegisterWithCredentials(manufacturer string, loader CredentialsLoader) error {
	lockLoaders.Lock()
	defer lockLoaders.Unlock()

	if _, ok := credentialsLoaders[manufacturer]; ok {
		return errors.Wrapf(ErrDuplicateProvider, "already registered with credentials: %s", manufacturer)
	}
	if _, ok := loaders[manufacturer]; !ok {
		return errors.Errorf("provider not registered: %s", manufacturer)
	}
	if loader == nil {
		return errors.Errorf("nil credentials loader: %s", manufacturer)
	}

	credentialsLoaders[manufacturer] = loader

	return nil
}

// Unregister removes the loader of manufacturer and returns it. The loader of
// RegisterWithCredentials is removed with it.
func Unregister(manufacturer string) (ProviderLoader, error) {
	lockLoaders.Lock()
	defer lockLoaders.Unlock()

	delete(credentialsLoaders, manufacturer)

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

// LoadProviderWithCredentials loads the provider of cfg as
// LoadProviderFromConfig does, but the provider authenticates with creds and
// not with the identity of the process. It is for an application that keeps
// the KMS account of a customer: cfg comes from ParseTokenConfig, and nothing
// is written to disk.
//
// It fails closed. Missing or incomplete creds, or those of another cloud,
// are a wrapped ErrInvalidCredentials; a registered provider that takes no
// credentials, such as crypto11, whose PIN is in cfg, is a wrapped
// ErrNotSupported; a provider the build left out is ErrProviderExcluded. In
// none of these cases is the provider loaded without creds.
//
// No request is made: credentials the service refuses fail the first key
// operation, so an application that checks them when they are entered lists
// one key. A provider does not see a later change of creds; load a new one
// and close the old one to replace them. cfg says where the credentials are
// sent: an application must not take the endpoint attributes, or the Path of
// a PKCS#11 module, from a customer.
func LoadProviderWithCredentials(cfg TokenConfig, creds *Credentials) (Provider, error) {
	if isNil(cfg) {
		return nil, errors.New("nil token configuration")
	}
	if err := creds.Validate(); err != nil {
		return nil, err
	}
	manufacturer := cfg.Manufacturer()
	lockLoaders.RLock()
	loader, ok := credentialsLoaders[manufacturer]
	_, registered := loaders[manufacturer]
	lockLoaders.RUnlock()
	if !ok {
		if registered {
			return nil, errors.Wrapf(ErrNotSupported, "credentials for provider %s", manufacturer)
		}
		return nil, errors.Errorf("provider not registered: %s", manufacturer)
	}

	prov, err := loader(cfg, creds)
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
