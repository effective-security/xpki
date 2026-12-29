package loader

import (
	"os"
	"path/filepath"
	"slices"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/crypto11"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/internal/configfile"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/xpki/cryptoprov", "loader")

const (
	// configKind names the configuration in the errors of its content.
	configKind = "crypto config"
	// inmemLocation is the token config location that cryptoprov.Load
	// reads as the in-memory provider, as it does the empty location.
	inmemLocation = "inmem"
)

// notPKCS11 are the manufacturer names of the providers of this module
// that are not PKCS#11 tokens. RegisterPKCS11 refuses them: the name
// keeps the loader of its own provider, so a PKCS#11 token configured
// under it would never load.
var notPKCS11 = []string{
	awskmscrypto.ProviderName,
	gcpkmscrypto.ProviderName,
	inmemcrypto.ProviderName,
}

// errNilRegistry is the error of a function that is given no registry.
var errNilRegistry = errors.New("loader registry is nil")

// loaderRegistry is what the package needs of a registry of loaders: a
// *cryptoprov.Registry, or that of the process.
type loaderRegistry interface {
	Register(manufacturer string, loader cryptoprov.ProviderLoader) error
	Load(defaultConfig string, providersConfigs []string) (*cryptoprov.Crypto, error)
}

// processRegistry is the registry of the process, which cryptoprov has as
// functions.
type processRegistry struct{}

func (processRegistry) Register(manufacturer string, loader cryptoprov.ProviderLoader) error {
	return cryptoprov.Register(manufacturer, loader)
}

func (processRegistry) Load(defaultConfig string, providersConfigs []string) (*cryptoprov.Crypto, error) {
	return cryptoprov.Load(defaultConfig, providersConfigs)
}

// CryptoConfig is the configuration of the crypto providers of an
// application: the token configuration files to load and the manufacturer
// names of the PKCS#11 tokens among them. An application reads it with
// LoadConfig, or embeds it in its own configuration and calls FromConfig.
type CryptoConfig struct {
	// Default is the location of the token configuration file of the
	// default provider. Empty or "inmem" is the in-memory provider.
	Default string `json:"default,omitempty" yaml:"default,omitempty"`

	// Providers are the locations of the token configuration files of the
	// other providers.
	Providers []string `json:"providers,omitempty" yaml:"providers,omitempty"`

	// PKCS11Manufacturers are the manufacturer names that load a token
	// with the PKCS#11 provider (crypto11), in addition to "SoftHSM",
	// which crypto11 registers itself. The Manufacturer of a token
	// configuration selects its loader, so a token of another vendor, such
	// as "Utimaco" or "Thales", is configured under that vendor's name and
	// the name is listed here.
	PKCS11Manufacturers []string `json:"pkcs11_manufacturers,omitempty" yaml:"pkcs11_manufacturers,omitempty"`
}

// LoadConfig reads a CryptoConfig from filename: JSON when the name ends
// with ".json", TOML with ".toml", YAML otherwise. A field the configuration does not have is
// an error, so a misspelled key is not ignored. A relative location in
// Default or Providers is resolved against the directory of filename, so
// the configuration and its token configurations can move together; the
// in-memory locations "" and "inmem" are kept as they are.
func LoadConfig(filename string) (*CryptoConfig, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, errors.Wrapf(err, "unable to read crypto config %s", filename)
	}

	cfg := new(CryptoConfig)
	err = configfile.UnmarshalStrict(filename, configKind, data, cfg)
	if err != nil {
		return nil, errors.Wrapf(err, "unable to decode crypto config %s", filename)
	}

	dir := filepath.Dir(filename)
	cfg.Default = resolveLocation(dir, cfg.Default)
	for i, location := range cfg.Providers {
		cfg.Providers[i] = resolveLocation(dir, location)
	}
	return cfg, nil
}

// resolveLocation returns location relative to dir, unless it is absolute
// or names the in-memory provider.
func resolveLocation(dir, location string) string {
	if location == "" || location == inmemLocation || filepath.IsAbs(location) {
		return location
	}
	return filepath.Join(dir, location)
}

// FromConfig loads the providers of cfg: it registers the PKCS#11 loader
// under cfg.PKCS11Manufacturers (RegisterPKCS11), then loads the default
// provider and the others with cryptoprov.Load, which closes what it has
// loaded when it fails. The locations of cfg are used as they are, so a
// relative one is relative to the working directory.
//
// The registrations are process-global and stay when the load fails;
// FromConfigWith keeps them in a registry of the caller. A
// build that leaves a provider out (see cryptoprov.ErrProviderExcluded)
// fails here when cfg names a token of that provider.
func FromConfig(cfg *CryptoConfig) (*cryptoprov.Crypto, error) {
	return fromConfig(processRegistry{}, cfg)
}

// FromConfigWith loads the providers of cfg as FromConfig does, with the
// loaders of registry, and registers cfg.PKCS11Manufacturers there and not in
// the registry of the process. An application that reads cfg from a file calls
// LoadConfig first. A nil registry is an error.
func FromConfigWith(registry *cryptoprov.Registry, cfg *CryptoConfig) (*cryptoprov.Crypto, error) {
	if registry == nil {
		return nil, errors.WithStack(errNilRegistry)
	}
	return fromConfig(registry, cfg)
}

func fromConfig(registry loaderRegistry, cfg *CryptoConfig) (*cryptoprov.Crypto, error) {
	if cfg == nil {
		return nil, errors.New("crypto config is nil")
	}
	logger.KV(xlog.TRACE,
		"default", cfg.Default,
		"providers", cfg.Providers,
		"pkcs11_manufacturers", cfg.PKCS11Manufacturers,
	)

	if err := registerPKCS11(registry, cfg.PKCS11Manufacturers); err != nil {
		return nil, err
	}
	return registry.Load(cfg.Default, cfg.Providers)
}

// Load reads the configuration at filename with LoadConfig and loads its
// providers with FromConfig. It is what an application calls at start-up,
// with the path of its crypto configuration:
//
//	crypto, err := loader.Load("/etc/myapp/crypto.yaml")
func Load(filename string) (*cryptoprov.Crypto, error) {
	cfg, err := LoadConfig(filename)
	if err != nil {
		return nil, err
	}
	crypto, err := FromConfig(cfg)
	if err != nil {
		return nil, errors.WithMessagef(err, "unable to load crypto providers of %s", filename)
	}
	return crypto, nil
}

// RegisterPKCS11 registers crypto11.LoadProvider with cryptoprov.Register
// under each manufacturer name, so a token configuration with that
// Manufacturer loads a PKCS#11 module. A name that is already registered
// keeps its loader, which makes the call safe to repeat and to make from
// several goroutines; "SoftHSM" is always registered by crypto11. An empty
// name, or the name of a provider of this module that is not PKCS#11
// ("AWSKMS", "GCPKMS", "inmem"), is an error, and then no name is
// registered.
func RegisterPKCS11(manufacturers ...string) error {
	return registerPKCS11(processRegistry{}, manufacturers)
}

// RegisterPKCS11With registers the names as RegisterPKCS11 does, in registry
// and not in the registry of the process. A nil registry is an error.
func RegisterPKCS11With(registry *cryptoprov.Registry, manufacturers ...string) error {
	if registry == nil {
		return errors.WithStack(errNilRegistry)
	}
	return registerPKCS11(registry, manufacturers)
}

func registerPKCS11(registry loaderRegistry, manufacturers []string) error {
	for _, m := range manufacturers {
		if m == "" {
			return errors.New("PKCS#11 manufacturer name is empty")
		}
		if slices.Contains(notPKCS11, m) {
			return errors.Errorf("manufacturer %s is not a PKCS#11 provider", m)
		}
	}

	for _, m := range manufacturers {
		err := registry.Register(m, crypto11.LoadProvider)
		if errors.Is(err, cryptoprov.ErrDuplicateProvider) {
			logger.KV(xlog.DEBUG, "reason", "already_registered", "manufacturer", m)
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}
