package cryptoprov_test

import (
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// registryManufacturer is a name that only the registries of these tests have,
// so the tests run in parallel.
const registryManufacturer = "xpki-registry-test"

// namedLoader returns a loader whose providers have the model tag, which says
// which loader made them.
func namedLoader(tag string) cryptoprov.ProviderLoader {
	return func(tc cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		return newNamedProvider(tc.Manufacturer(), tag), nil
	}
}

func namedCredentialsLoader(tag string) cryptoprov.CredentialsLoader {
	return func(tc cryptoprov.TokenConfig, _ *cryptoprov.Credentials) (cryptoprov.Provider, error) {
		return newNamedProvider(tc.Manufacturer(), tag), nil
	}
}

func registryConfig(t *testing.T) cryptoprov.TokenConfig {
	t.Helper()
	cfg, err := cryptoprov.ParseTokenConfig("row.yaml", []byte("manufacturer: "+registryManufacturer+"\n"))
	require.NoError(t, err)
	return cfg
}

// TestNewRegistry checks that a new registry has the loaders of the process,
// and that a change of it is seen by no other registry, nor by the process.
func TestNewRegistry(t *testing.T) {
	t.Parallel()

	first, second := cryptoprov.NewRegistry(), cryptoprov.NewRegistry()
	assert.Contains(t, first.Registered(), "inmem")
	p, err := first.LoadProvider("inmem")
	require.NoError(t, err)
	assert.Equal(t, "inmem", p.Manufacturer())

	require.NoError(t, first.Register(registryManufacturer, namedLoader("first")))
	require.NoError(t, first.RegisterWithCredentials(registryManufacturer, namedCredentialsLoader("first-creds")))
	assert.NotContains(t, second.Registered(), registryManufacturer)
	assert.NotContains(t, cryptoprov.Registered(), registryManufacturer)

	// the same name has another loader in each
	require.NoError(t, second.Register(registryManufacturer, namedLoader("second")))
	cfg := registryConfig(t)
	p, err = first.LoadProviderFromConfig(cfg)
	require.NoError(t, err)
	assert.Equal(t, "first", p.Model())
	p, err = second.LoadProviderFromConfig(cfg)
	require.NoError(t, err)
	assert.Equal(t, "second", p.Model())
	_, err = cryptoprov.LoadProviderFromConfig(cfg)
	assert.EqualError(t, err, "provider not registered: "+registryManufacturer)

	p, err = first.LoadProviderWithCredentials(cfg, awsKeys())
	require.NoError(t, err)
	assert.Equal(t, "first-creds", p.Model())
	_, err = second.LoadProviderWithCredentials(cfg, awsKeys())
	assertIs(t, err, cryptoprov.ErrNotSupported)

	// a loader of the process can be replaced in one registry
	_, err = first.Unregister("inmem")
	require.NoError(t, err)
	_, err = first.LoadProvider("inmem")
	assert.EqualError(t, err, "provider not registered: inmem")
	assert.Contains(t, second.Registered(), "inmem")
	assert.Contains(t, cryptoprov.Registered(), "inmem")
}

// TestNewRegistry_CopiesProcess checks that a registry has both loaders of a
// name of the process, and keeps them when the process changes.
func TestNewRegistry_CopiesProcess(t *testing.T) {
	t.Parallel()

	const name = registryManufacturer + "-process"
	cfg, err := cryptoprov.ParseTokenConfig("row.yaml", []byte("manufacturer: "+name+"\n"))
	require.NoError(t, err)

	before := cryptoprov.NewRegistry()
	require.NoError(t, cryptoprov.Register(name, namedLoader("process")))
	require.NoError(t, cryptoprov.RegisterWithCredentials(name, namedCredentialsLoader("process-creds")))
	after := cryptoprov.NewRegistry()
	_, err = cryptoprov.Unregister(name)
	require.NoError(t, err)

	assert.NotContains(t, before.Registered(), name)
	p, err := after.LoadProviderFromConfig(cfg)
	require.NoError(t, err)
	assert.Equal(t, "process", p.Model())
	p, err = after.LoadProviderWithCredentials(cfg, awsKeys())
	require.NoError(t, err)
	assert.Equal(t, "process-creds", p.Model())
}

// TestRegistry_Zero checks that the zero value is an empty registry.
func TestRegistry_Zero(t *testing.T) {
	t.Parallel()

	var r cryptoprov.Registry
	assert.Equal(t, []string{}, r.Registered())
	_, err := r.LoadProvider("inmem")
	assert.EqualError(t, err, "provider not registered: inmem")
	_, err = r.Unregister(registryManufacturer)
	assert.EqualError(t, err, "not registered: "+registryManufacturer)
	err = r.RegisterWithCredentials(registryManufacturer, namedCredentialsLoader("creds"))
	assert.EqualError(t, err, "provider not registered: "+registryManufacturer)

	require.NoError(t, r.Register(registryManufacturer, namedLoader("zero")))
	require.NoError(t, r.RegisterWithCredentials(registryManufacturer, namedCredentialsLoader("creds")))
	assert.Equal(t, []string{registryManufacturer}, r.Registered())
}

// TestRegistry_Refused checks that a registry refuses what the functions of
// the package do.
func TestRegistry_Refused(t *testing.T) {
	t.Parallel()

	var r cryptoprov.Registry
	err := r.Register(registryManufacturer, nil)
	assert.EqualError(t, err, "nil provider loader: "+registryManufacturer)
	assert.Empty(t, r.Registered())

	require.NoError(t, r.Register(registryManufacturer, namedLoader("a")))
	err = r.Register(registryManufacturer, namedLoader("b"))
	assertIs(t, err, cryptoprov.ErrDuplicateProvider)
	p, err := r.LoadProviderFromConfig(registryConfig(t))
	require.NoError(t, err)
	assert.Equal(t, "a", p.Model(), "the name keeps its loader")

	err = r.RegisterWithCredentials(registryManufacturer, nil)
	assert.EqualError(t, err, "nil credentials loader: "+registryManufacturer)
	_, err = r.LoadProviderFromConfig(nil)
	assert.EqualError(t, err, "nil token configuration")
	_, err = r.LoadProviderWithCredentials(registryConfig(t), nil)
	assertIs(t, err, cryptoprov.ErrInvalidCredentials)
}

// TestRegistered_Sorted checks the order of the names.
func TestRegistered_Sorted(t *testing.T) {
	t.Parallel()

	var r cryptoprov.Registry
	for _, name := range []string{"c", "a", "d", "b"} {
		require.NoError(t, r.Register(name, namedLoader(name)))
	}
	assert.Equal(t, []string{"a", "b", "c", "d"}, r.Registered())
	assert.True(t, slices.IsSorted(cryptoprov.Registered()))
}

// TestRegistry_Load checks that Load uses the loaders of its registry, and
// closes the providers it loaded when it fails.
func TestRegistry_Load(t *testing.T) {
	t.Parallel()

	closed := &atomic.Int32{}
	r := cryptoprov.NewRegistry()
	require.NoError(t, r.Register(registryManufacturer, func(tc cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		return &closerProvider{
			namedProvider: newNamedProvider(tc.Manufacturer(), tc.Model()),
			closed:        closed,
		}, nil
	}))
	cfg := writeTokenConfig(t, registryManufacturer, "a")

	cp, err := r.Load(cfg, []string{"inmem"})
	require.NoError(t, err)
	assert.Equal(t, registryManufacturer, cp.Default().Manufacturer())
	assert.Len(t, cp.Providers(), 2)
	assert.Zero(t, closed.Load())

	cp, err = r.Load(cfg, []string{cfg})
	assertIs(t, err, cryptoprov.ErrDuplicateProvider)
	assert.Nil(t, cp)
	assert.Equal(t, int32(2), closed.Load())

	_, err = cryptoprov.Load(cfg, nil)
	assert.EqualError(t, err, "provider not registered: "+registryManufacturer)
}

// TestRegistry_LoaderUsesRegistry checks that no lock is held while a loader
// runs: one that uses its registry, or that of the process, does not deadlock.
func TestRegistry_LoaderUsesRegistry(t *testing.T) {
	t.Parallel()

	const (
		name    = registryManufacturer + "-nested"
		timeout = 10 * time.Second
	)
	use := func(register func(string, cryptoprov.ProviderLoader) error,
		unregister func(string) (cryptoprov.ProviderLoader, error),
		load func(string) (cryptoprov.Provider, error),
	) (cryptoprov.Provider, error) {
		if err := register(name, namedLoader("nested")); err != nil {
			return nil, err
		}
		if _, err := unregister(name); err != nil {
			return nil, err
		}
		return load("inmem")
	}

	r := cryptoprov.NewRegistry()
	nested := func() (cryptoprov.Provider, error) {
		if _, err := use(cryptoprov.Register, cryptoprov.Unregister, cryptoprov.LoadProvider); err != nil {
			return nil, err
		}
		return use(r.Register, r.Unregister, r.LoadProvider)
	}
	require.NoError(t, r.Register(registryManufacturer, func(cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		return nested()
	}))
	require.NoError(t, r.RegisterWithCredentials(registryManufacturer, func(cryptoprov.TokenConfig, *cryptoprov.Credentials) (cryptoprov.Provider, error) {
		return nested()
	}))

	cfg := registryConfig(t)
	for call, load := range map[string]func() (cryptoprov.Provider, error){
		"LoadProviderFromConfig": func() (cryptoprov.Provider, error) {
			return r.LoadProviderFromConfig(cfg)
		},
		"LoadProviderWithCredentials": func() (cryptoprov.Provider, error) {
			return r.LoadProviderWithCredentials(cfg, awsKeys())
		},
	} {
		done := make(chan error, 1)
		go func() {
			_, err := load()
			done <- err
		}()
		select {
		case err := <-done:
			require.NoError(t, err, call)
		case <-time.After(timeout):
			t.Fatalf("%s: a loader that uses the registry does not return", call)
		}
	}
}

// TestRegistry_Concurrent overlaps registrations, loads and copies of two
// registries and of the process. Run it with -race.
func TestRegistry_Concurrent(t *testing.T) {
	t.Parallel()

	const (
		workers = 16
		rounds  = 50
	)
	cfg := registryConfig(t)
	registries := []*cryptoprov.Registry{cryptoprov.NewRegistry(), cryptoprov.NewRegistry()}
	for i, r := range registries {
		require.NoError(t, r.Register(registryManufacturer, namedLoader(fmt.Sprintf("registry-%d", i))))
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	for w := range workers {
		name := fmt.Sprintf("%s-%d", registryManufacturer, w)
		unexpected := func(cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
			return nil, errors.New("unexpected")
		}
		for i, r := range registries {
			wg.Go(func() {
				<-start
				for range rounds {
					// the same name in both registries
					assert.NoError(t, r.Register(name, unexpected))
					assert.Contains(t, r.Registered(), name)
					_, err := r.Unregister(name)
					assert.NoError(t, err)
				}
			})
			wg.Go(func() {
				<-start
				p, err := r.LoadProviderFromConfig(cfg)
				if assert.NoError(t, err) {
					assert.Equal(t, fmt.Sprintf("registry-%d", i), p.Model())
				}
			})
		}
		wg.Go(func() {
			<-start
			for range rounds {
				assert.NoError(t, cryptoprov.Register(name, unexpected))
				assert.Contains(t, cryptoprov.NewRegistry().Registered(), name)
				_, err := cryptoprov.Unregister(name)
				assert.NoError(t, err)
			}
		})
	}
	close(start)
	wg.Wait()
}
