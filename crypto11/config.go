//go:build cgo && !xpki_without_pkcs11

package crypto11

import (
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
	pkcs11 "github.com/miekg/pkcs11"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/xpki", "crypto11")

// DefaultMaxSessions is the default limit of pooled sessions per slot
// of one PKCS11Lib; see WithMaxSessions.
const DefaultMaxSessions = 1024

// Option configures Init and ConfigureFromFile.
type Option func(*options)

type options struct {
	maxSessions int
}

// WithMaxSessions limits the pooled sessions that one PKCS11Lib keeps open
// on each slot (default DefaultMaxSessions). When all of them are in use,
// an operation waits until one is returned. The login session opened by
// Init is not counted. n must be positive.
func WithMaxSessions(n int) Option {
	return func(o *options) {
		o.maxSessions = n
	}
}

// TokenConfig holds PKCS#11 configuration information.
//
// Init selects the token by the configured serial number and label:
// empty fields are ignored, so a token must match every nonempty one, and
// at least one of them is required. If several tokens match, the first
// slot wins.
//
// Supply this to Init, or alternatively use ConfigureFromFile.
type TokenConfig interface {
	// Manufacturer name of the manufacturer
	Manufacturer() string

	// Model name of the device
	Model() string

	// Full path to PKCS#11 library
	Path() string

	// Token serial number; empty matches any serial
	TokenSerial() string

	// Token label; empty matches any label
	TokenLabel() string

	// Pin is a secret to access the token.
	// If it's prefixed with `file:`, then it will be loaded from the file.
	Pin() string

	// Comma separated key=value pair of attributes(e.g. "ServiceName=x,UserName=y")
	Attributes() string
}

// Init configures PKCS#11 from a TokenConfig, opens the token slot and
// logs in when the token requires it.
//
// The library at config.Path() is loaded and initialized by the first
// PKCS11Lib that uses it and shared by later ones. On error Init releases
// everything it acquired. Call Close to release the returned PKCS11Lib.
func Init(config TokenConfig, opts ...Option) (_ *PKCS11Lib, err error) {
	defer func() { err = moduleAnswer(err) }()
	o := options{
		maxSessions: DefaultMaxSessions,
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, errors.New("crypto11: nil option")
		}
		opt(&o)
	}
	if o.maxSessions < 1 {
		return nil, errors.Errorf("crypto11: invalid max sessions: %d", o.maxSessions)
	}
	serial, label := config.TokenSerial(), config.TokenLabel()
	if serial == "" && label == "" {
		return nil, errors.WithStack(errNoTokenSelector)
	}

	mod, err := openModule(config.Path())
	if err != nil {
		return nil, err
	}
	lib := newPKCS11Lib(config, mod.ctx, o.maxSessions, ctxSessionOps(mod.ctx))
	lib.module = mod
	lib.logins = &mod.logins
	defer func() {
		if err != nil {
			if cerr := lib.Close(); cerr != nil {
				err = errors.Join(err, errors.WithMessage(cerr, "release after failed init"))
			}
		}
	}()

	slots, err := lib.TokensInfo()
	if err != nil {
		return nil, errors.WithMessage(err, "TokensInfo failed")
	}

	if lib.Slot, err = selectToken(slots, serial, label); err != nil {
		return nil, err
	}

	if lib.Session, err = lib.NewSession(lib.Slot.id); err != nil {
		return nil, errors.WithMessage(err, "open PKCS#11 session")
	}
	if lib.Slot.flags&pkcs11.CKF_LOGIN_REQUIRED != 0 {
		err = lib.login(lib.Slot.id, lib.Session)
		if err != nil && !errors.Is(err, pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN)) {
			return nil, errors.WithMessage(err, "login into PKCS#11 token")
		}
	}
	return lib, nil
}

// selectToken returns the first token that matches every nonempty selector
// (XPKI-006). It returns errNoTokenSelector when both are empty and
// errTokenNotFound when no token matches.
func selectToken(slots []*SlotTokenInfo, serial, label string) (*SlotTokenInfo, error) {
	if serial == "" && label == "" {
		return nil, errors.WithStack(errNoTokenSelector)
	}
	for _, slot := range slots {
		logger.KV(xlog.TRACE, "state", "search", "slot", slot.id, "serial", slot.serial, "label", slot.label)
		if (serial == "" || slot.serial == serial) && (label == "" || slot.label == label) {
			logger.KV(xlog.TRACE, "state", "found", "slot", slot.id, "serial", slot.serial, "label", slot.label)
			return slot, nil
		}
	}
	return nil, errors.WithStack(errTokenNotFound)
}

func newPKCS11Lib(config TokenConfig, ctx *pkcs11.Ctx, maxSessions int, ops sessionOps) *PKCS11Lib {
	lib := &PKCS11Lib{
		Ctx:         ctx,
		Config:      config,
		maxSessions: maxSessions,
		ops:         ops,
		logins:      &moduleLogins{},
		pools:       map[uint]*sessionPool{},
	}
	lib.drained.L = &lib.mu
	return lib
}

// ConfigureFromFile loads a token configuration with LoadTokenConfig and
// opens it with Init; opts and the returned PKCS11Lib are as for Init.
func ConfigureFromFile(configLocation string, opts ...Option) (*PKCS11Lib, error) {
	cfg, err := LoadTokenConfig(configLocation)
	if err != nil {
		return nil, errors.WithMessagef(err, "load p11 config: %q", configLocation)
	}
	lib, err := Init(cfg, opts...)
	if err != nil {
		return nil, errors.WithMessagef(err, "initialize p11 config: %q", configLocation)
	}
	return lib, nil
}

// LoadTokenConfig loads PKCS#11 token configuration from a file: JSON, TOML
// or YAML, see cryptoprov.LoadTokenConfig.
func LoadTokenConfig(filename string) (TokenConfig, error) {
	return cryptoprov.LoadTokenConfig(filename)
}
