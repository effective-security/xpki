package cryptoprov

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/xpki/v2/internal/configfile"
)

// pinFilePrefix is the prefix of a PIN that LoadTokenConfig reads from a file.
const pinFilePrefix = "file:"

// TokenConfig holds PKCS#11 configuration information.
//
// A token may be identified by serial number, label, or both; how they are
// used is provider specific. The PKCS#11 provider (crypto11) requires at
// least one of them and selects the first token matching every nonempty one.
//
// Supply this to Configure(), or alternatively use ConfigureFromFile().
type TokenConfig interface {
	// Manufacturer name of the manufacturer
	Manufacturer() string

	// Model name of the device
	Model() string

	// Full path to PKCS#11 library
	Path() string

	// Token serial number
	TokenSerial() string

	// Token label
	TokenLabel() string

	// Pin is a secret to access the token.
	// If it's prefixed with `file:`, then it will be loaded from the file.
	Pin() string

	// Comma separated key=value pair of attributes(e.g. "ServiceName=x,UserName=y")
	Attributes() string
}

type tokenConfig struct {
	Man    string `json:"Manufacturer" yaml:"manufacturer"`
	Mod    string `json:"Model"        yaml:"model"`
	Dir    string `json:"Path"         yaml:"path"`
	Serial string `json:"TokenSerial"  yaml:"token_serial"`
	Label  string `json:"TokenLabel"   yaml:"token_label"`
	Pwd    string `json:"Pin"          yaml:"pin"`
	Attrs  string `json:"Attributes"   yaml:"attributes"`
}

// isEmpty reports whether the file had no field of a token configuration.
func (c *tokenConfig) isEmpty() bool {
	return *c == tokenConfig{}
}

// Manufacturer name of the manufacturer
func (c *tokenConfig) Manufacturer() string {
	return c.Man
}

// Model name of the device
func (c *tokenConfig) Model() string {
	return c.Mod
}

// Full path to PKCS#11 library
func (c *tokenConfig) Path() string {
	return c.Dir
}

// Token serial number
func (c *tokenConfig) TokenSerial() string {
	return c.Serial
}

// Token label
func (c *tokenConfig) TokenLabel() string {
	return c.Label
}

// Pin is a secret to access the token.
// If it's prefixed with `file:`, then it will be loaded from the file.
func (c *tokenConfig) Pin() string {
	return c.Pwd
}

// Attributes is list of additional key=value pairs
func (c *tokenConfig) Attributes() string {
	return c.Attrs
}

// LoadTokenConfig loads a token configuration from a file: JSON, TOML or YAML
// by its extension, as configloader.Unmarshal selects it (.json, .toml, any
// other is YAML). TOML has the keys of YAML. The location "" or "inmem" is
// the in-memory provider and no file.
//
// The PIN is read from a file when it has the prefix "file:"; a relative name
// is looked for in the working directory, then in the directory of
// filename. Nothing else is expanded: "$", "env://" or "secret://" in a value
// is the value itself. The name of a PIN file is not logged, and the error
// for one that can not be read names filename and not the PIN file.
func LoadTokenConfig(filename string) (TokenConfig, error) {
	if filename == "" || filename == "inmem" {
		return &tokenConfig{Man: "inmem"}, nil
	}

	tokenConfig := new(tokenConfig)
	err := configloader.Unmarshal(filename, tokenConfig)
	if err != nil {
		if pathErr := new(fs.PathError); errors.As(err, &pathErr) {
			return nil, errors.WithStack(err)
		}
		return nil, errors.WithMessagef(err, "failed to decode file: %s", filename)
	}
	if tokenConfig.isEmpty() {
		// a file that has only other keys is not an error, one without any is
		var keys map[string]any
		err = configloader.Unmarshal(filename, &keys)
		if err == nil && len(keys) == 0 {
			return nil, errors.Errorf("empty token configuration: %s", filename)
		}
	}

	pin := tokenConfig.Pin()
	if pinfile, ok := strings.CutPrefix(pin, pinFilePrefix); ok {
		pb, err := readPINFile(pinfile, filepath.Dir(filename))
		if err != nil {
			return nil, errors.WithMessagef(err, "unable to load PIN for configuration: %s", filename)
		}
		// PIN files commonly end with a newline, which C_Login would reject.
		// Only line endings are stripped so a PIN containing spaces is kept intact.
		tokenConfig.Pwd = strings.TrimRight(string(pb), "\r\n")
	}

	return tokenConfig, nil
}

// ParseTokenConfig returns the token configuration with the content data, for
// an application that keeps configurations somewhere else than in files. name
// is not read: its extension selects the format, as in LoadTokenConfig, and
// it is in the errors.
//
// The configuration depends on data only. A PIN with the prefix "file:" is an
// error, so that a configuration that comes from a customer can not name a
// file of the process, and no other value is expanded. A configuration
// without any known field is an error.
func ParseTokenConfig(name string, data []byte) (TokenConfig, error) {
	cfg := new(tokenConfig)
	if err := configfile.Unmarshal(name, data, cfg); err != nil {
		return nil, errors.WithMessage(err, "failed to decode token configuration")
	}
	if cfg.isEmpty() {
		return nil, errors.Errorf("empty token configuration: %s", name)
	}
	if strings.HasPrefix(cfg.Pwd, pinFilePrefix) {
		return nil, errors.Errorf("a PIN from a file is not supported: %s", name)
	}
	return cfg, nil
}

// readPINFile returns the content of the PIN file with the given name: a
// relative one is looked for in the working directory, then in configDir. The
// name can tell where a secret of the deployment is, so it is not logged and
// not in the error, which has only the cause.
func readPINFile(name, configDir string) ([]byte, error) {
	relative := name != "" && !filepath.IsAbs(name)
	if relative {
		// as Join does below: "missing/../pin" is the same file in both folders
		name = filepath.Clean(name)
	}
	data, err := os.ReadFile(name)
	if relative && errors.Is(err, fs.ErrNotExist) {
		data, err = os.ReadFile(filepath.Join(configDir, name))
	}
	if pathErr := new(fs.PathError); errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return data, nil
}
