package testenv_test

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"github.com/effective-security/xpki/v2/internal/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// parallelCallers is the number of goroutines that call UseSoftHSMConf at once.
const parallelCallers = 16

// recorder captures how RequireTCP ends a test.
type recorder struct {
	testing.TB
	skipped string
	failed  string
}

func (r *recorder) Helper() {}

func (r *recorder) Skipf(format string, args ...any) {
	r.skipped = fmt.Sprintf(format, args...)
}

func (r *recorder) Fatalf(format string, args ...any) {
	r.failed = fmt.Sprintf(format, args...)
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	return l
}

// closedAddr returns an address that refuses connections.
func closedAddr(t *testing.T) string {
	t.Helper()
	l := listen(t)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	return addr
}

func TestRequireTCP(t *testing.T) {
	up := listen(t)
	t.Cleanup(func() { _ = up.Close() })
	down := closedAddr(t)

	for _, tc := range []struct {
		name     string
		env      string
		addr     string
		required bool
		skipped  bool
		failed   bool
	}{
		{name: "reachable optional", addr: up.Addr().String()},
		{name: "reachable required", env: testenv.Required, addr: up.Addr().String(), required: true},
		{name: "unreachable optional", addr: down, skipped: true},
		{name: "unreachable other value", env: "yes", addr: down, skipped: true},
		{name: "unreachable required", env: testenv.Required, addr: down, required: true, failed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(testenv.IntegrationEnv, tc.env)
			assert.Equal(t, tc.required, testenv.IntegrationRequired())

			r := &recorder{TB: t}
			testenv.RequireTCP(r, "fixture", tc.addr)
			if tc.skipped {
				assert.Contains(t, r.skipped, "fixture is not reachable at "+down+" (set XPKI_INTEGRATION=required to fail instead): ")
			} else {
				assert.Empty(t, r.skipped)
			}
			if tc.failed {
				assert.Contains(t, r.failed, "fixture is required (XPKI_INTEGRATION=required) but not reachable at "+down+": ")
			} else {
				assert.Empty(t, r.failed)
			}
		})
	}
}

func TestRequireFile(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "present.json")
	require.NoError(t, os.WriteFile(present, []byte("{}"), 0o600))
	missing := filepath.Join(dir, "missing.json")
	// a path below a regular file fails with ENOTDIR, not ErrNotExist
	broken := filepath.Join(present, "child")

	for _, tc := range []struct {
		name    string
		env     string
		path    string
		skipped string
		failed  string
	}{
		{name: "present optional", path: present},
		{name: "present required", env: testenv.Required, path: present},
		{name: "missing optional", path: missing,
			skipped: "fixture is not found at " + missing + " (set XPKI_INTEGRATION=required to fail instead)"},
		{name: "missing required", env: testenv.Required, path: missing,
			failed: "fixture is required (XPKI_INTEGRATION=required) but not found at " + missing},
		{name: "unreadable optional", path: broken,
			failed: "fixture at " + broken + " can not be read: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(testenv.IntegrationEnv, tc.env)

			r := &recorder{TB: t}
			testenv.RequireFile(r, "fixture", tc.path)
			if tc.skipped != "" {
				assert.Equal(t, tc.skipped, r.skipped)
			} else {
				assert.Empty(t, r.skipped)
			}
			if tc.failed != "" {
				assert.Contains(t, r.failed, tc.failed)
			} else {
				assert.Empty(t, r.failed)
			}
		})
	}
}

// TestSoftHSMConfig checks that the SoftHSM configuration, which names a module
// the tests load, is per user and not in the shared /tmp (XPKI-128). The HOME
// variable keeps it from depending on the machine, so it does not run in parallel.
func TestSoftHSMConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	assert.Equal(t, filepath.Join(home, ".xpki", "softhsm_unittest.json"), testenv.SoftHSMConfig())

	// with no home directory the path is relative, and RequireFile reports it
	t.Setenv("HOME", "")
	assert.Equal(t, filepath.Join(".xpki", "softhsm_unittest.json"), testenv.SoftHSMConfig())
}

// softHSMFixture creates the softhsm2.conf of the fixture under a temporary
// HOME and returns its path. The HOME variable is set for the test, so the
// callers do not run in parallel.
func softHSMFixture(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	conf := filepath.Join(home, ".xpki", "softhsm2pqc", "softhsm2.conf")
	require.Equal(t, conf, testenv.SoftHSMConf())
	require.NoError(t, os.MkdirAll(filepath.Dir(conf), 0700))
	require.NoError(t, os.WriteFile(conf, []byte("directories.tokendir = /nonexistent\n"), 0600))
	return conf
}

// unsetenv removes the variable for the rest of the test: t.Setenv records
// the value to restore, and an empty value is not the same as no variable for
// the program that reads it.
func unsetenv(t *testing.T, key string) {
	t.Helper()
	t.Setenv(key, "")
	require.NoError(t, os.Unsetenv(key))
}

// TestUseSoftHSMConf checks which softhsm2.conf a SoftHSM module of the test
// process is given: the one of the fixture, unless the variable is set
// already or the fixture has none.
func TestUseSoftHSMConf(t *testing.T) {
	t.Run("sets the configuration of the fixture", func(t *testing.T) {
		conf := softHSMFixture(t)
		unsetenv(t, testenv.SoftHSMConfEnv)

		require.NoError(t, testenv.UseSoftHSMConf())
		assert.Equal(t, conf, os.Getenv(testenv.SoftHSMConfEnv))
		// again, with the variable set
		require.NoError(t, testenv.UseSoftHSMConf())
		assert.Equal(t, conf, os.Getenv(testenv.SoftHSMConfEnv))
	})
	t.Run("parallel callers", func(t *testing.T) {
		conf := softHSMFixture(t)
		unsetenv(t, testenv.SoftHSMConfEnv)

		errs := make([]error, parallelCallers)
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() {
				errs[i] = testenv.UseSoftHSMConf()
			})
		}
		wg.Wait()
		for _, err := range errs {
			require.NoError(t, err)
		}
		assert.Equal(t, conf, os.Getenv(testenv.SoftHSMConfEnv))
	})
	t.Run("an empty variable is not a configuration", func(t *testing.T) {
		conf := softHSMFixture(t)
		t.Setenv(testenv.SoftHSMConfEnv, "")

		require.NoError(t, testenv.UseSoftHSMConf())
		assert.Equal(t, conf, os.Getenv(testenv.SoftHSMConfEnv))
	})
	t.Run("keeps the caller's value", func(t *testing.T) {
		softHSMFixture(t)
		t.Setenv(testenv.SoftHSMConfEnv, "/etc/softhsm2.conf")

		require.NoError(t, testenv.UseSoftHSMConf())
		assert.Equal(t, "/etc/softhsm2.conf", os.Getenv(testenv.SoftHSMConfEnv))
	})
	t.Run("sets nothing without the file", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		unsetenv(t, testenv.SoftHSMConfEnv)

		require.NoError(t, testenv.UseSoftHSMConf())
		_, set := os.LookupEnv(testenv.SoftHSMConfEnv)
		assert.False(t, set, "SoftHSM must read its default configuration")
	})
	t.Run("a configuration that can not be read is an error", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		unsetenv(t, testenv.SoftHSMConfEnv)
		// a file where the directory of the fixture is expected
		require.NoError(t, os.MkdirAll(filepath.Join(home, ".xpki"), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(home, ".xpki", "softhsm2pqc"), nil, 0600))

		err := testenv.UseSoftHSMConf()
		require.ErrorContains(t, err, "can not be read")
		require.ErrorIs(t, err, syscall.ENOTDIR)
		_, set := os.LookupEnv(testenv.SoftHSMConfEnv)
		assert.False(t, set)
	})
}

// TestRequireSoftHSM checks the gate of the SoftHSM tests: a missing token
// configuration skips or fails, and a present one selects the softhsm2.conf
// of the fixture.
func TestRequireSoftHSM(t *testing.T) {
	t.Run("present", func(t *testing.T) {
		conf := softHSMFixture(t)
		unsetenv(t, testenv.SoftHSMConfEnv)
		t.Setenv(testenv.IntegrationEnv, testenv.Required)
		config := testenv.SoftHSMConfig()
		require.NoError(t, os.WriteFile(config, []byte("{}"), 0600))

		r := &recorder{TB: t}
		assert.Equal(t, config, testenv.RequireSoftHSM(r))
		assert.Empty(t, r.skipped)
		assert.Empty(t, r.failed)
		assert.Equal(t, conf, os.Getenv(testenv.SoftHSMConfEnv))
	})
	t.Run("missing", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv(testenv.IntegrationEnv, "")

		r := &recorder{TB: t}
		testenv.RequireSoftHSM(r)
		assert.Contains(t, r.skipped, "SoftHSM config is not found at "+testenv.SoftHSMConfig())
		assert.Empty(t, r.failed)
	})
	t.Run("missing required", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		t.Setenv(testenv.IntegrationEnv, testenv.Required)

		r := &recorder{TB: t}
		testenv.RequireSoftHSM(r)
		assert.Empty(t, r.skipped)
		assert.Contains(t, r.failed, "SoftHSM config is required")
	})
	t.Run("a softhsm2.conf that can not be read fails", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		unsetenv(t, testenv.SoftHSMConfEnv)
		require.NoError(t, os.MkdirAll(filepath.Join(home, ".xpki"), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(home, ".xpki", "softhsm2pqc"), nil, 0600))
		require.NoError(t, os.WriteFile(testenv.SoftHSMConfig(), []byte("{}"), 0600))

		r := &recorder{TB: t}
		testenv.RequireSoftHSM(r)
		assert.Empty(t, r.skipped)
		assert.Contains(t, r.failed, "can not be read")
	})
}
