package loader_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// softHSM is the manufacturer name crypto11 registers itself.
	softHSM = "SoftHSM"
	// configFileMode is the mode of the configuration files the tests write.
	configFileMode = 0o600
	// concurrentRegistrations is the number of goroutines that register
	// one manufacturer at once.
	concurrentRegistrations = 16
)

// writeFile writes body to name in dir and returns its path.
func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, []byte(body), configFileMode))
	return path
}

// unregisterAtCleanup unregisters manufacturer at the end of t; the loader
// registry is process-global, so each test registers names of its own.
func unregisterAtCleanup(t *testing.T, manufacturer string) {
	t.Helper()
	t.Cleanup(func() {
		_, err := cryptoprov.Unregister(manufacturer)
		assert.NoError(t, err)
	})
}

func TestLoadConfig(t *testing.T) {
	t.Parallel()

	want := &loader.CryptoConfig{
		Default:             filepath.Join("testdata", "aws-local-kms1.yaml"),
		Providers:           []string{filepath.Join("testdata", "aws-local-kms2.yaml")},
		PKCS11Manufacturers: []string{softHSM},
	}
	for _, file := range []string{
		"testdata/providers.json",
		"testdata/providers.yaml",
		"testdata/providers.toml",
	} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()
			cfg, err := loader.LoadConfig(file)
			require.NoError(t, err)
			assert.Equal(t, want, cfg)
		})
	}
}

// TestLoadConfig_Locations checks which locations are resolved against the
// directory of the configuration.
func TestLoadConfig_Locations(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	abs := filepath.Join(t.TempDir(), "abs.yaml")

	for _, tc := range []struct {
		name string
		body string
		want *loader.CryptoConfig
	}{
		{
			name: "empty.yaml",
			body: "providers: []\n",
			want: &loader.CryptoConfig{
				Providers: []string{},
			},
		},
		{
			name: "mixed.yaml",
			body: "default: inmem\n" +
				"providers:\n" +
				"  - " + abs + "\n" +
				"  - sub/token.json\n" +
				"  - ../up.yaml\n",
			want: &loader.CryptoConfig{
				Default: "inmem",
				Providers: []string{
					abs,
					filepath.Join(dir, "sub", "token.json"),
					filepath.Join(filepath.Dir(dir), "up.yaml"),
				},
			},
		},
		{
			name: "mixed.json",
			body: `{"default":"token.yaml","providers":["","inmem"],"pkcs11_manufacturers":["Utimaco","Thales"]}`,
			want: &loader.CryptoConfig{
				Default:             filepath.Join(dir, "token.yaml"),
				Providers:           []string{"", "inmem"},
				PKCS11Manufacturers: []string{"Utimaco", "Thales"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := loader.LoadConfig(writeFile(t, dir, tc.name, tc.body))
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg)
		})
	}
}

func TestLoadConfig_Errors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	missing := filepath.Join(dir, "missing.yaml")
	cfg, err := loader.LoadConfig(missing)
	assert.ErrorIs(t, err, fs.ErrNotExist)
	assert.ErrorContains(t, err, "unable to read crypto config "+missing+": ")
	assert.Nil(t, cfg)

	for _, tc := range []struct {
		name string
		body string
		err  string
	}{
		{
			name: "unknown.json",
			body: `{"default":"inmem","pkcs11_manufacturer":["Utimaco"]}`,
			err:  `json: unknown field "pkcs11_manufacturer"`,
		},
		{
			name: "unknown.yaml",
			body: "default: inmem\npkcs11_manufacturer: [Utimaco]\n",
			err:  "field pkcs11_manufacturer not found in type loader.CryptoConfig",
		},
		{
			name: "unknown.toml",
			body: "default = 'inmem'\npkcs11_manufacturer = ['Utimaco']\n",
			err:  "field pkcs11_manufacturer not found in type loader.CryptoConfig",
		},
		{
			name: "malformed.toml",
			body: "providers = ['inmem'\n",
			err:  "toml: ",
		},
		{
			name: "empty.toml",
			body: "",
			err:  "empty crypto config",
		},
		{
			name: "trailing.json",
			body: `{"default":"inmem"} {}`,
			err:  "unexpected data after the crypto config",
		},
		{
			name: "second.yaml",
			body: "default: inmem\n---\ndefault: other\n",
			err:  "line 3: a crypto config has one YAML document",
		},
		{
			name: "malformed.json",
			body: `{"default":`,
			err:  "unexpected EOF",
		},
		{
			name: "malformed.yaml",
			body: "providers: [inmem\n",
			err:  "yaml: ",
		},
		{
			name: "empty.yaml",
			body: "",
			err:  "empty crypto config",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := writeFile(t, dir, tc.name, tc.body)
			cfg, err := loader.LoadConfig(path)
			require.Error(t, err)
			assert.ErrorContains(t, err, "unable to decode crypto config "+path+": ")
			assert.ErrorContains(t, err, tc.err)
			assert.Nil(t, cfg)
		})
	}
}

func TestFromConfig_InMemory(t *testing.T) {
	t.Parallel()

	for _, cfg := range []*loader.CryptoConfig{
		{},
		{Default: "inmem"},
		{PKCS11Manufacturers: []string{softHSM}},
	} {
		crypto, err := loader.FromConfig(cfg)
		require.NoError(t, err)
		providers := crypto.Providers()
		require.Len(t, providers, 1)
		assert.Equal(t, inmemcrypto.ProviderName, providers[0].Manufacturer())
		assert.Equal(t, cryptoprov.ProviderTypeInMemory, providers[0].Type())
	}

	crypto, err := loader.FromConfig(nil)
	assert.EqualError(t, err, "crypto config is nil")
	assert.Nil(t, crypto)
}

func TestLoad_InMemory(t *testing.T) {
	t.Parallel()
	path := writeFile(t, t.TempDir(), "crypto.yaml", "default: inmem\n")

	crypto, err := loader.Load(path)
	require.NoError(t, err)
	assert.Equal(t, inmemcrypto.ProviderName, crypto.Default().Manufacturer())
}

func TestLoad_Errors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// the configuration can not be read
	missing := filepath.Join(dir, "missing.yaml")
	crypto, err := loader.Load(missing)
	assert.ErrorIs(t, err, fs.ErrNotExist)
	assert.Nil(t, crypto)

	// a token configuration can not be read
	path := writeFile(t, dir, "no-token.yaml", "providers: [token.yaml]\n")
	crypto, err = loader.Load(path)
	assert.ErrorIs(t, err, fs.ErrNotExist)
	assert.ErrorContains(t, err, "unable to load crypto providers of "+path+": ")
	assert.Nil(t, crypto)

	// a token of a manufacturer that is neither registered nor listed
	writeFile(t, dir, "vendor.yaml", "manufacturer: xpki-loader-test-unlisted\n")
	path = writeFile(t, dir, "unlisted.yaml", "default: vendor.yaml\n")
	crypto, err = loader.Load(path)
	assert.EqualError(t, err, "unable to load crypto providers of "+path+": provider not registered: xpki-loader-test-unlisted")
	assert.Nil(t, crypto)

	// an invalid PKCS#11 manufacturer stops the load before any provider
	path = writeFile(t, dir, "not-pkcs11.yaml", "default: inmem\npkcs11_manufacturers: [AWSKMS]\n")
	crypto, err = loader.Load(path)
	assert.EqualError(t, err, "unable to load crypto providers of "+path+": manufacturer AWSKMS is not a PKCS#11 provider")
	assert.Nil(t, crypto)
}

func TestRegisterPKCS11(t *testing.T) {
	t.Parallel()
	const (
		first  = "xpki-loader-test-register-1"
		second = "xpki-loader-test-register-2"
		never  = "xpki-loader-test-register-never"
	)

	require.NoError(t, loader.RegisterPKCS11(first, second, softHSM))
	unregisterAtCleanup(t, first)
	unregisterAtCleanup(t, second)
	registered := cryptoprov.Registered()
	assert.Contains(t, registered, first)
	assert.Contains(t, registered, second)
	assert.Contains(t, registered, softHSM)

	// a name that is registered keeps its loader
	require.NoError(t, loader.RegisterPKCS11(first))
	require.NoError(t, loader.RegisterPKCS11())

	// an invalid name registers nothing, even the valid names before it
	for _, tc := range []struct {
		names []string
		err   string
	}{
		{names: []string{never, ""}, err: "PKCS#11 manufacturer name is empty"},
		{names: []string{never, "AWSKMS"}, err: "manufacturer AWSKMS is not a PKCS#11 provider"},
		{names: []string{never, "GCPKMS"}, err: "manufacturer GCPKMS is not a PKCS#11 provider"},
		{names: []string{never, "inmem"}, err: "manufacturer inmem is not a PKCS#11 provider"},
	} {
		assert.EqualError(t, loader.RegisterPKCS11(tc.names...), tc.err)
	}
	assert.NotContains(t, cryptoprov.Registered(), never)

	// cryptoprov.Register reports the name that is taken
	err := cryptoprov.Register(first, nil)
	assert.True(t, errors.Is(err, cryptoprov.ErrDuplicateProvider))
	assert.EqualError(t, err, "already registered: "+first+": duplicate provider")
}

// TestRegisterPKCS11_Concurrent registers one name from many goroutines:
// one registers it, the others find it registered, and none fails. Run it
// with -race (make test RACE=true).
func TestRegisterPKCS11_Concurrent(t *testing.T) {
	t.Parallel()
	const name = "xpki-loader-test-concurrent"
	unregisterAtCleanup(t, name)

	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make([]error, concurrentRegistrations)
	for i := range concurrentRegistrations {
		wg.Go(func() {
			<-start
			errs[i] = loader.RegisterPKCS11(name, softHSM)
		})
	}
	close(start)
	wg.Wait()

	for _, err := range errs {
		assert.NoError(t, err)
	}
	assert.Contains(t, cryptoprov.Registered(), name)
}

// TestProviders checks the list of the providers of the module against the
// loaders of this build: a provider the build left out has the reason that
// its registered loader fails with, and a provider the build has none.
func TestProviders(t *testing.T) {
	t.Parallel()

	list := loader.Providers()
	require.Len(t, list, 4)
	assert.Equal(t, []cryptoprov.ProviderType{
		cryptoprov.ProviderTypePKCS11,
		cryptoprov.ProviderTypeAWS,
		cryptoprov.ProviderTypeGCP,
		cryptoprov.ProviderTypeInMemory,
	}, []cryptoprov.ProviderType{list[0].Type, list[1].Type, list[2].Type, list[3].Type})
	assert.Equal(t, []string{softHSM, "AWSKMS", "GCPKMS", inmemcrypto.ProviderName},
		[]string{list[0].Manufacturer, list[1].Manufacturer, list[2].Manufacturer, list[3].Manufacturer})
	assert.True(t, list[3].Built(), "the in-memory provider is in every build")

	registered := cryptoprov.Registered()
	dir := t.TempDir()
	for _, p := range list {
		assert.Contains(t, registered, p.Manufacturer)
		assert.Equal(t, p.Excluded == "", p.Built(), p.Manufacturer)
		if p.Built() {
			continue
		}
		// the stub of an excluded provider fails before it reads anything
		// but the manufacturer, so the configuration has nothing else
		file := writeFile(t, dir, p.Manufacturer+".yaml", "manufacturer: "+p.Manufacturer+"\n")
		prov, err := cryptoprov.LoadProvider(file)
		require.ErrorIs(t, err, cryptoprov.ErrProviderExcluded, p.Manufacturer)
		assert.EqualError(t, err, p.Manufacturer+": "+p.Excluded+": "+cryptoprov.ErrProviderExcluded.Error())
		assert.Nil(t, prov)
	}

	// a copy on each call
	list[0].Excluded = "changed"
	assert.NotEqual(t, "changed", loader.Providers()[0].Excluded)
}
