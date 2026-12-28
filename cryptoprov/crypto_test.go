package cryptoprov_test

import (
	stderrors "errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// valueProvider is a provider passed by value whose dynamic type is not
// comparable, so it can never be the same instance as another one.
type valueProvider struct {
	*namedProvider
	tags []string
}

// comparableValueProvider is a provider passed by value whose dynamic type is
// comparable.
type comparableValueProvider struct {
	*namedProvider
}

// assertIs checks err against target with both stdlib and cockroachdb Is.
func assertIs(t *testing.T, err, target error) {
	t.Helper()
	assert.True(t, stderrors.Is(err, target), "stdlib errors.Is(%v, %v)", err, target)
	assert.True(t, errors.Is(err, target), "cockroachdb errors.Is(%v, %v)", err, target)
}

func TestNew_Nil(t *testing.T) {
	t.Parallel()

	var typedNil *namedProvider
	for _, tc := range []struct {
		name string
		def  cryptoprov.Provider
	}{
		{name: "untyped", def: nil},
		{name: "typed", def: typedNil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp, err := cryptoprov.New(tc.def, nil)
			require.EqualError(t, err, "default provider is required: nil provider")
			assertIs(t, err, cryptoprov.ErrNilProvider)
			assert.Nil(t, cp)
		})
	}

	t.Run("nil entry", func(t *testing.T) {
		cp, err := cryptoprov.New(newNamedProvider("default", "m"),
			[]cryptoprov.Provider{newNamedProvider("a", "m"), typedNil})
		require.EqualError(t, err, "unable to add provider at index 1: unable to add provider: nil provider")
		assertIs(t, err, cryptoprov.ErrNilProvider)
		assert.Nil(t, cp)
	})
}

func TestNew_DefaultOnly(t *testing.T) {
	t.Parallel()

	def := newNamedProvider("default", "m")
	cp, err := cryptoprov.New(def, nil)
	require.NoError(t, err)
	assert.Same(t, def, cp.Default())

	got, err := cp.ByManufacturer("default", "m")
	require.NoError(t, err)
	assert.Same(t, def, got)

	_, err = cp.ByManufacturer("default", "other")
	assert.EqualError(t, err, `provider for "default" and model "other" not found`)
}

func TestCryptoAdd_Duplicates(t *testing.T) {
	t.Parallel()

	def := newNamedProvider("default", "m")
	a := newNamedProvider("a", "m")
	cp, err := cryptoprov.New(def, []cryptoprov.Provider{a})
	require.NoError(t, err)

	t.Run("same instance", func(t *testing.T) {
		require.NoError(t, cp.Add(a))
		require.NoError(t, cp.Add(a))
		require.NoError(t, cp.Add(def))
		require.NoError(t, cp.Add(def))
	})

	t.Run("other instance", func(t *testing.T) {
		err := cp.Add(newNamedProvider("a", "m"))
		require.EqualError(t, err, `manufacturer "a" and model "m": duplicate provider`)
		assertIs(t, err, cryptoprov.ErrDuplicateProvider)
	})

	t.Run("other instance of default", func(t *testing.T) {
		err := cp.Add(newNamedProvider("default", "m"))
		require.EqualError(t, err, `manufacturer "default" and model "m": duplicate provider`)
		assertIs(t, err, cryptoprov.ErrDuplicateProvider)
	})

	t.Run("same manufacturer other model", func(t *testing.T) {
		b := newNamedProvider("a", "other")
		require.NoError(t, cp.Add(b))
		got, err := cp.ByManufacturer("a", "other")
		require.NoError(t, err)
		assert.Same(t, b, got)
	})

	t.Run("key parts are not concatenated", func(t *testing.T) {
		// both were "x@y@z" in the old manufacturer + "@" + model key
		xy := newNamedProvider("x@y", "z")
		yz := newNamedProvider("x", "y@z")
		require.NoError(t, cp.Add(xy))
		require.NoError(t, cp.Add(yz))
		got, err := cp.ByManufacturer("x@y", "z")
		require.NoError(t, err)
		assert.Same(t, xy, got)
		got, err = cp.ByManufacturer("x", "y@z")
		require.NoError(t, err)
		assert.Same(t, yz, got)
	})

	t.Run("nil", func(t *testing.T) {
		var typedNil *namedProvider
		assertIs(t, cp.Add(nil), cryptoprov.ErrNilProvider)
		err := cp.Add(typedNil)
		require.EqualError(t, err, "unable to add provider: nil provider")
		assertIs(t, err, cryptoprov.ErrNilProvider)
	})

	// the originals are kept
	got, err := cp.ByManufacturer("a", "m")
	require.NoError(t, err)
	assert.Same(t, a, got)
	got, err = cp.ByManufacturer("default", "m")
	require.NoError(t, err)
	assert.Same(t, def, got)
}

func TestCryptoAdd_ValueProviders(t *testing.T) {
	t.Parallel()

	cp, err := cryptoprov.New(newNamedProvider("default", "m"), nil)
	require.NoError(t, err)

	// a comparable value equal to the registered one is the same provider
	cv := comparableValueProvider{namedProvider: newNamedProvider("cv", "m")}
	require.NoError(t, cp.Add(cv))
	require.NoError(t, cp.Add(cv))

	// a non-comparable value is never the same provider, and must not panic
	vp := valueProvider{namedProvider: newNamedProvider("vp", "m")}
	require.NoError(t, cp.Add(vp))
	assert.NotPanics(t, func() {
		err = cp.Add(vp)
	})
	assertIs(t, err, cryptoprov.ErrDuplicateProvider)
}

// assertProviders checks that got has exactly the instances of want, in
// order.
func assertProviders(t *testing.T, want, got []cryptoprov.Provider) {
	t.Helper()
	require.Len(t, got, len(want))
	for i, p := range want {
		assert.Same(t, p, got[i], "provider %d: %s", i, got[i].Manufacturer())
	}
}

func TestCrypto_Providers(t *testing.T) {
	t.Parallel()

	def := newNamedProvider("default", "m")
	a := newNamedProvider("a", "m")
	b := newNamedProvider("b", "m")

	t.Run("default only", func(t *testing.T) {
		t.Parallel()
		cp, err := cryptoprov.New(def, nil)
		require.NoError(t, err)
		assertProviders(t, []cryptoprov.Provider{def}, cp.Providers())
	})

	t.Run("default first then the order of Add", func(t *testing.T) {
		t.Parallel()
		// the default and b are given twice, and each is listed once
		cp, err := cryptoprov.New(def, []cryptoprov.Provider{b, def, a, b})
		require.NoError(t, err)
		assertProviders(t, []cryptoprov.Provider{def, b, a}, cp.Providers())

		c := newNamedProvider("a", "other")
		require.NoError(t, cp.Add(c))
		require.NoError(t, cp.Add(def))
		require.NoError(t, cp.Add(a))
		assertProviders(t, []cryptoprov.Provider{def, b, a, c}, cp.Providers())

		// a provider that Add refuses is not listed
		require.Error(t, cp.Add(newNamedProvider("a", "m")))
		require.Error(t, cp.Add(newNamedProvider("default", "m")))
		assertProviders(t, []cryptoprov.Provider{def, b, a, c}, cp.Providers())
	})

	t.Run("the result is a copy", func(t *testing.T) {
		t.Parallel()
		cp, err := cryptoprov.New(def, []cryptoprov.Provider{a})
		require.NoError(t, err)

		list := cp.Providers()
		list[0], list[1] = nil, nil
		// an append to the result must not reach the next provider added
		_ = append(list[:len(list):cap(list)], newNamedProvider("x", "m"))
		require.NoError(t, cp.Add(b))
		assertProviders(t, []cryptoprov.Provider{def, a, b}, cp.Providers())
	})

	t.Run("type and region", func(t *testing.T) {
		t.Parallel()
		cp, err := cryptoprov.New(def, []cryptoprov.Provider{a})
		require.NoError(t, err)
		for _, p := range cp.Providers() {
			assert.Equal(t, cryptoprov.ProviderTypeInMemory, p.Type(), p.Manufacturer())
			assert.Equal(t, cryptoprov.RegionLocal, p.Region(), p.Manufacturer())
		}
	})
}

func TestCrypto_ZeroValue(t *testing.T) {
	t.Parallel()

	var cp cryptoprov.Crypto
	assert.Nil(t, cp.Default())
	assert.Empty(t, cp.Providers())

	_, err := cp.ByManufacturer("a", "m")
	assert.EqualError(t, err, `provider for "a" and model "m" not found`)

	a := newNamedProvider("a", "m")
	require.NoError(t, cp.Add(a))
	got, err := cp.ByManufacturer("a", "m")
	require.NoError(t, err)
	assert.Same(t, a, got)
	assertProviders(t, []cryptoprov.Provider{a}, cp.Providers())
}

const closerManufacturer = "cryptoprov-test-closer"

// closerProvider counts Close calls; Load must close what it loaded when it
// fails.
type closerProvider struct {
	*namedProvider
	closed *atomic.Int32
}

func (p *closerProvider) Close() error {
	p.closed.Add(1)
	return errors.New("close failed")
}

// registerCloserLoader registers a loader for closerManufacturer until the
// end of t and returns the count of closed providers.
func registerCloserLoader(t *testing.T) *atomic.Int32 {
	t.Helper()
	closed := &atomic.Int32{}
	require.NoError(t, cryptoprov.Register(closerManufacturer, func(tc cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		return &closerProvider{
			namedProvider: newNamedProvider(tc.Manufacturer(), tc.Model()),
			closed:        closed,
		}, nil
	}))
	t.Cleanup(func() {
		_, err := cryptoprov.Unregister(closerManufacturer)
		assert.NoError(t, err)
	})
	return closed
}

// writeTokenConfig writes a YAML token config with manufacturer, model and
// the optional attributes line.
func writeTokenConfig(t *testing.T, manufacturer, model string, attributes ...string) string {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "token.yaml")
	body := "manufacturer: " + manufacturer + "\nmodel: " + model + "\n"
	for _, attr := range attributes {
		body += "attributes: " + attr + "\n"
	}
	require.NoError(t, os.WriteFile(cfg, []byte(body), 0600))
	return cfg
}

// The registry is process-global, so these tests do not run in parallel.
func TestLoad_ClosesOnError(t *testing.T) {
	closed := registerCloserLoader(t)
	cfgA := writeTokenConfig(t, closerManufacturer, "a")
	cfgB := writeTokenConfig(t, closerManufacturer, "b")

	t.Run("ok", func(t *testing.T) {
		closed.Store(0)
		cp, err := cryptoprov.Load(cfgA, []string{cfgB})
		require.NoError(t, err)
		assert.Equal(t, "a", cp.Default().Model())
		b, err := cp.ByManufacturer(closerManufacturer, "b")
		require.NoError(t, err)
		assert.Equal(t, "b", b.Model())
		assert.Zero(t, closed.Load())
	})

	t.Run("duplicate", func(t *testing.T) {
		closed.Store(0)
		cp, err := cryptoprov.Load(cfgA, []string{cfgB, cfgA})
		require.Error(t, err)
		assert.Equal(t, "unable to add provider from "+cfgA+`: manufacturer "`+closerManufacturer+`" and model "a": duplicate provider`, err.Error())
		assertIs(t, err, cryptoprov.ErrDuplicateProvider)
		assert.Nil(t, cp)
		assert.EqualValues(t, 3, closed.Load())
	})

	t.Run("missing config", func(t *testing.T) {
		closed.Store(0)
		cp, err := cryptoprov.Load(cfgA, []string{filepath.Join(t.TempDir(), "missing.yaml")})
		require.Error(t, err)
		assert.Nil(t, cp)
		assert.EqualValues(t, 1, closed.Load())
	})
}

const excludedManufacturer = "cryptoprov-test-excluded"

// TestLoad_ExcludedProvider registers a loader that fails as the stub of a
// provider package does in a build without the provider: Load and
// LoadProvider return its error unchanged, so the caller finds
// ErrProviderExcluded, and Load closes the provider it had loaded.
func TestLoad_ExcludedProvider(t *testing.T) {
	const excludedError = excludedManufacturer + ": build tag xpki_without_test: provider is excluded from this build"

	closed := registerCloserLoader(t)
	require.NoError(t, cryptoprov.Register(excludedManufacturer, func(tc cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		return nil, errors.Wrapf(cryptoprov.ErrProviderExcluded, "%s: build tag xpki_without_test", tc.Manufacturer())
	}))
	t.Cleanup(func() {
		_, err := cryptoprov.Unregister(excludedManufacturer)
		assert.NoError(t, err)
	})
	assert.Contains(t, cryptoprov.Registered(), excludedManufacturer)

	cfg := writeTokenConfig(t, closerManufacturer, "a")
	excluded := writeTokenConfig(t, excludedManufacturer, "x")

	prov, err := cryptoprov.LoadProvider(excluded)
	assertIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, excludedError)
	assert.Nil(t, prov)

	cp, err := cryptoprov.Load(excluded, []string{cfg})
	assertIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, excludedError)
	assert.Nil(t, cp)
	assert.Zero(t, closed.Load())

	cp, err = cryptoprov.Load(cfg, []string{excluded})
	assertIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.EqualError(t, err, excludedError)
	assert.Nil(t, cp)
	assert.EqualValues(t, 1, closed.Load())
}

const valueManufacturer = "cryptoprov-test-value"

// TestLoad_NonComparableDefault loads a default provider whose dynamic value
// is not comparable; Load must not report it as its own duplicate
// (XPKI-113).
func TestLoad_NonComparableDefault(t *testing.T) {
	require.NoError(t, cryptoprov.Register(valueManufacturer, func(tc cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		return valueProvider{namedProvider: newNamedProvider(tc.Manufacturer(), tc.Model())}, nil
	}))
	t.Cleanup(func() {
		_, err := cryptoprov.Unregister(valueManufacturer)
		assert.NoError(t, err)
	})

	cp, err := cryptoprov.Load(writeTokenConfig(t, valueManufacturer, "a"), []string{
		writeTokenConfig(t, valueManufacturer, "b"),
	})
	require.NoError(t, err)
	assert.IsType(t, valueProvider{}, cp.Default())

	def, err := cp.ByManufacturer(valueManufacturer, "a")
	require.NoError(t, err)
	assert.Equal(t, "a", def.Model())
	b, err := cp.ByManufacturer(valueManufacturer, "b")
	require.NoError(t, err)
	assert.Equal(t, "b", b.Model())
}

func TestLoad_InmemDuplicate(t *testing.T) {
	// inmem_testprov.json names the same manufacturer and model as the
	// default "" config, but loads another instance
	cp, err := cryptoprov.Load("", []string{"testdata/inmem_testprov.json"})
	require.Error(t, err)
	assertIs(t, err, cryptoprov.ErrDuplicateProvider)
	assert.Nil(t, cp)
}

func TestLoadProvider_Registry(t *testing.T) {
	cfg := writeTokenConfig(t, closerManufacturer, "a")

	_, err := cryptoprov.LoadProvider(cfg)
	assert.EqualError(t, err, "provider not registered: "+closerManufacturer)

	registerCloserLoader(t)
	p, err := cryptoprov.LoadProvider(cfg)
	require.NoError(t, err)
	assert.Equal(t, closerManufacturer, p.Manufacturer())
	assert.Equal(t, "a", p.Model())

	err = cryptoprov.Register(closerManufacturer, nil)
	assertIs(t, err, cryptoprov.ErrDuplicateProvider)
	assert.EqualError(t, err, "already registered: "+closerManufacturer+": duplicate provider")
}

// TestRegister_NilLoader checks that a nil loader is refused and leaves the
// name free: the provider is reported as not registered, by an error and not
// by a panic, and a loader can still be registered under the name.
func TestRegister_NilLoader(t *testing.T) {
	const manufacturer = "NilLoader"
	cfg := writeTokenConfig(t, manufacturer, "a")
	t.Cleanup(func() {
		_, _ = cryptoprov.Unregister(manufacturer)
	})

	err := cryptoprov.Register(manufacturer, nil)
	assert.EqualError(t, err, "nil provider loader: "+manufacturer)
	assert.NotContains(t, cryptoprov.Registered(), manufacturer)

	assert.NotPanics(t, func() {
		p, err := cryptoprov.LoadProvider(cfg)
		assert.EqualError(t, err, "provider not registered: "+manufacturer)
		assert.Nil(t, p)
	})

	require.NoError(t, cryptoprov.Register(manufacturer, func(tc cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		return newNamedProvider(tc.Manufacturer(), tc.Model()), nil
	}))
	p, err := cryptoprov.LoadProvider(cfg)
	require.NoError(t, err)
	assert.Equal(t, manufacturer, p.Manufacturer())
}

// pinConfig is a TokenConfig with a PIN of its own over a configuration read
// from a file: what an application passes for a PIN the operator typed.
type pinConfig struct {
	cryptoprov.TokenConfig
	pin string
}

func (c *pinConfig) Pin() string { return c.pin }

// TestLoadProviderFromConfig checks that the loader of the manufacturer gets
// the configuration as it is, and the errors before a loader is called.
func TestLoadProviderFromConfig(t *testing.T) {
	const pin = "typed-pin"
	file, err := cryptoprov.LoadTokenConfig(writeTokenConfig(t, closerManufacturer, "a"))
	require.NoError(t, err)
	cfg := &pinConfig{
		TokenConfig: file,
		pin:         pin,
	}

	_, err = cryptoprov.LoadProviderFromConfig(cfg)
	assert.EqualError(t, err, "provider not registered: "+closerManufacturer)

	var got cryptoprov.TokenConfig
	require.NoError(t, cryptoprov.Register(closerManufacturer, func(tc cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		got = tc
		return newNamedProvider(tc.Manufacturer(), tc.Model()), nil
	}))
	t.Cleanup(func() {
		_, err := cryptoprov.Unregister(closerManufacturer)
		assert.NoError(t, err)
	})

	p, err := cryptoprov.LoadProviderFromConfig(cfg)
	require.NoError(t, err)
	assert.Equal(t, closerManufacturer, p.Manufacturer())
	assert.Equal(t, "a", p.Model())
	assert.Same(t, cfg, got, "the loader gets the configuration itself")
	assert.Equal(t, pin, got.Pin())

	for name, nilCfg := range map[string]cryptoprov.TokenConfig{
		"nil":       nil,
		"typed nil": (*pinConfig)(nil),
	} {
		got = nil
		p, err = cryptoprov.LoadProviderFromConfig(nilCfg)
		assert.EqualError(t, err, "nil token configuration", name)
		assert.Nil(t, p, name)
		assert.Nil(t, got, "%s: no loader is called", name)
	}
}

// TestLoadProviderFromConfig_LoaderError checks that the error of a loader,
// such as the one of a provider the build left out, is returned unchanged.
func TestLoadProviderFromConfig_LoaderError(t *testing.T) {
	excluded := errors.Wrapf(cryptoprov.ErrProviderExcluded, "%s: %s", closerManufacturer, "build tag")
	require.NoError(t, cryptoprov.Register(closerManufacturer, func(cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		return nil, excluded
	}))
	t.Cleanup(func() {
		_, err := cryptoprov.Unregister(closerManufacturer)
		assert.NoError(t, err)
	})
	file, err := cryptoprov.LoadTokenConfig(writeTokenConfig(t, closerManufacturer, "a"))
	require.NoError(t, err)

	p, err := cryptoprov.LoadProviderFromConfig(file)
	assert.Same(t, excluded, err)
	assertIs(t, err, cryptoprov.ErrProviderExcluded)
	assert.Nil(t, p)
}

// TestCrypto_PaddedNames checks that the padding that ParsePrivateKeyURI removes
// from the names of a provider does not matter for a lookup, and that two
// providers whose names differ only in it are refused (XPKI-140).
func TestCrypto_PaddedNames(t *testing.T) {
	t.Parallel()

	const trimmed = "a;b"
	for _, padded := range []string{"a;b ", " a;b", "a;b\x00\x00", "a;b \x00", "a;b \x00 \x00 "} {
		t.Run(fmt.Sprintf("%q", padded), func(t *testing.T) {
			t.Parallel()

			def := newNamedProvider("inmem", "m")
			p, uri := newOrgProvider(t, "AWSKMS ", padded)
			other, _ := newOrgProvider(t, "AWSKMS", trimmed)

			check := func(cp *cryptoprov.Crypto) {
				t.Helper()
				before := p.lookups.Load()
				found, _, err := cp.LoadPrivateKey(t.Context(), []byte(uri))
				require.NoError(t, err)
				assert.Same(t, p, found)
				assert.Equal(t, before+1, p.lookups.Load())
				for _, names := range [][2]string{
					{p.Manufacturer(), p.Model()},
					{"AWSKMS", trimmed},
				} {
					found, err = cp.ByManufacturer(names[0], names[1])
					require.NoError(t, err)
					assert.Same(t, p, found)
				}
			}

			// alone, and before its trimmed equivalent
			cp, err := cryptoprov.New(def, []cryptoprov.Provider{p})
			require.NoError(t, err)
			check(cp)
			assertIs(t, cp.Add(other), cryptoprov.ErrDuplicateProvider)
			check(cp)
			assertProviders(t, []cryptoprov.Provider{def, p}, cp.Providers())

			// as the default provider
			cp, err = cryptoprov.New(p, nil)
			require.NoError(t, err)
			check(cp)
			assertIs(t, cp.Add(other), cryptoprov.ErrDuplicateProvider)
			require.NoError(t, cp.Add(p))
			check(cp)

			// after its trimmed equivalent
			_, err = cryptoprov.New(other, []cryptoprov.Provider{p})
			assertIs(t, err, cryptoprov.ErrDuplicateProvider)
			cp, err = cryptoprov.New(def, []cryptoprov.Provider{other})
			require.NoError(t, err)
			assertIs(t, cp.Add(p), cryptoprov.ErrDuplicateProvider)
			assertProviders(t, []cryptoprov.Provider{def, other}, cp.Providers())

			// an ID keeps them apart, and the given provider is used
			require.NoError(t, cp.AddWithID("padded", p))
			_, err = cryptoprov.LoadPrivateKeyFrom(t.Context(), p, uri)
			require.NoError(t, err)
			assert.Zero(t, other.lookups.Load())
		})
	}
}
