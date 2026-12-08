package loader

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/crypto11"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"go.yaml.in/yaml/v3"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/xpki/cryptoprov", "loader")

const (
	// jsonExt is the suffix of a configuration file read as JSON; any other
	// file is read as YAML, as cryptoprov.LoadTokenConfig does.
	jsonExt = ".json"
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
// with ".json", YAML otherwise. A field the configuration does not have is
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
	if strings.HasSuffix(filename, jsonExt) {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		err = dec.Decode(cfg)
	} else {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		err = dec.Decode(cfg)
	}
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
// The registrations are process-global and stay when the load fails. A
// build that leaves a provider out (see cryptoprov.ErrProviderExcluded)
// fails here when cfg names a token of that provider.
func FromConfig(cfg *CryptoConfig) (*cryptoprov.Crypto, error) {
	if cfg == nil {
		return nil, errors.New("crypto config is nil")
	}
	logger.KV(xlog.TRACE,
		"default", cfg.Default,
		"providers", cfg.Providers,
		"pkcs11_manufacturers", cfg.PKCS11Manufacturers,
	)

	if err := RegisterPKCS11(cfg.PKCS11Manufacturers...); err != nil {
		return nil, err
	}
	return cryptoprov.Load(cfg.Default, cfg.Providers)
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
	for _, m := range manufacturers {
		if m == "" {
			return errors.New("PKCS#11 manufacturer name is empty")
		}
		if slices.Contains(notPKCS11, m) {
			return errors.Errorf("manufacturer %s is not a PKCS#11 provider", m)
		}
	}

	for _, m := range manufacturers {
		err := cryptoprov.Register(m, crypto11.LoadProvider)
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
