package cryptoprov

import (
	"maps"
	"slices"
	"sync"

	"github.com/cockroachdb/errors"
)

// Registry holds the loaders of providers by the manufacturer name of their
// token configurations. The functions Register, LoadProvider, Load and the
// others of the package work on the registry of the process. An application
// or a test that adds names, such as those of its PKCS#11 vendors, without
// changing the process has a registry of its own from NewRegistry:
//
//	registry := cryptoprov.NewRegistry()
//	if err := registry.Register("Utimaco", crypto11.LoadProvider); err != nil {
//		return err
//	}
//	crypto, err := registry.Load("/etc/myapp/utimaco.json", nil)
//
// A loader is code of the binary: what differs between the customers of an
// application is the provider and its credentials (LoadProviderWithCredentials,
// Crypto.AddWithID), which need no registry of their own.
//
// The zero value is an empty registry. A Registry is safe for concurrent use
// and must not be copied.
type Registry struct {
	mu                 sync.RWMutex
	loaders            map[string]ProviderLoader
	credentialsLoaders map[string]CredentialsLoader
}

// NewRegistry returns a registry with the loaders that the registry of the
// process has now. A later change of one of the two is not seen by the other.
//
// Call it from main or later: the provider packages register from init(), so a
// package-level variable or an init() of a package that does not import them
// may get a registry without them.
func NewRegistry() *Registry {
	processRegistry.mu.RLock()
	defer processRegistry.mu.RUnlock()

	return &Registry{
		loaders:            maps.Clone(processRegistry.loaders),
		credentialsLoaders: maps.Clone(processRegistry.credentialsLoaders),
	}
}

// Register registers loader for the token configs whose Manufacturer is
// manufacturer, as the function Register does in the registry of the process.
func (r *Registry) Register(manufacturer string, loader ProviderLoader) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, ok := r.loaders[manufacturer]; ok {
		return errors.Wrapf(ErrDuplicateProvider, "already registered: %s", manufacturer)
	}
	if loader == nil {
		return errors.Errorf("nil provider loader: %s", manufacturer)
	}

	if r.loaders == nil {
		r.loaders = make(map[string]ProviderLoader)
	}
	r.loaders[manufacturer] = loader

	return nil
}

// RegisterWithCredentials registers the loader that
// LoadProviderWithCredentials calls for manufacturer, as the function
// RegisterWithCredentials does in the registry of the process.
func (r *Registry) RegisterWithCredentials(manufacturer string, loader CredentialsLoader) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, ok := r.credentialsLoaders[manufacturer]; ok {
		return errors.Wrapf(ErrDuplicateProvider, "already registered with credentials: %s", manufacturer)
	}
	if _, ok := r.loaders[manufacturer]; !ok {
		return errors.Errorf("provider not registered: %s", manufacturer)
	}
	if loader == nil {
		return errors.Errorf("nil credentials loader: %s", manufacturer)
	}

	if r.credentialsLoaders == nil {
		r.credentialsLoaders = make(map[string]CredentialsLoader)
	}
	r.credentialsLoaders[manufacturer] = loader

	return nil
}

// Unregister removes the loaders of manufacturer and returns the one of
// Register.
func (r *Registry) Unregister(manufacturer string) (ProviderLoader, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	delete(r.credentialsLoaders, manufacturer)

	if loader, ok := r.loaders[manufacturer]; ok {
		delete(r.loaders, manufacturer)
		return loader, nil
	}

	return nil, errors.Errorf("not registered: %s", manufacturer)
}

// Registered returns the manufacturer names that have a loader, sorted.
func (r *Registry) Registered() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	list := make([]string, 0, len(r.loaders))
	for m := range r.loaders {
		list = append(list, m)
	}
	slices.Sort(list)
	return list
}

// LoadProvider reads the token configuration at configLocation with
// LoadTokenConfig and loads its provider with LoadProviderFromConfig.
func (r *Registry) LoadProvider(configLocation string) (Provider, error) {
	tc, err := LoadTokenConfig(configLocation)
	if err != nil {
		return nil, err
	}
	return r.LoadProviderFromConfig(tc)
}

// LoadProviderFromConfig loads the provider of cfg with the loader that r has
// for its manufacturer. The function LoadProviderFromConfig describes cfg and
// the errors.
func (r *Registry) LoadProviderFromConfig(cfg TokenConfig) (Provider, error) {
	if isNil(cfg) {
		return nil, errors.New("nil token configuration")
	}
	manufacturer := cfg.Manufacturer()
	r.mu.RLock()
	loader, ok := r.loaders[manufacturer]
	r.mu.RUnlock()
	if !ok {
		return nil, errors.Errorf("provider not registered: %s", manufacturer)
	}

	prov, err := loader(cfg)
	if err != nil {
		return nil, err
	}

	return prov, nil
}

// LoadProviderWithCredentials loads the provider of cfg, which authenticates
// with creds, with the loader that r has for it. The function
// LoadProviderWithCredentials describes the errors and what is refused.
func (r *Registry) LoadProviderWithCredentials(cfg TokenConfig, creds *Credentials) (Provider, error) {
	if isNil(cfg) {
		return nil, errors.New("nil token configuration")
	}
	if err := creds.Validate(); err != nil {
		return nil, err
	}
	manufacturer := cfg.Manufacturer()
	r.mu.RLock()
	loader, ok := r.credentialsLoaders[manufacturer]
	_, registered := r.loaders[manufacturer]
	r.mu.RUnlock()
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

// Load returns Crypto with loaded providers from the given config locations,
// with the loaders of r, as the function Load does.
func (r *Registry) Load(defaultConfig string, providersConfigs []string) (c *Crypto, err error) {
	var loaded []Provider
	defer func() {
		if err != nil {
			closeProviders(loaded)
		}
	}()

	p, err := r.LoadProvider(defaultConfig)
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
		p, err = r.LoadProvider(configLocation)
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
