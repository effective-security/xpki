package testenv

import (
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
)

const (
	// IntegrationEnv is the environment variable that selects whether a
	// missing fixture skips or fails a test.
	IntegrationEnv = "XPKI_INTEGRATION"
	// Required is the IntegrationEnv value that makes a missing fixture fail.
	Required = "required"

	// SoftHSMConfEnv is the environment variable that names the configuration
	// (softhsm2.conf) a SoftHSM module reads when it is initialized.
	SoftHSMConfEnv = "SOFTHSM2_CONF"

	dialTimeout = time.Second

	// fipsUnsupported starts the panic of a program that can not run in the
	// FIPS 140-3 mode of the Go module.
	fipsUnsupported = "panic: fips140: FIPS 140-3 mode is "

	userDirName       = ".xpki"
	softHSMConfigName = "softhsm_unittest.json"
	softHSMDirName    = "softhsm2pqc"
	softHSMConfName   = "softhsm2.conf"
	softHSMFixture    = "SoftHSM config"
)

// SoftHSMConfig returns the path of the SoftHSM token configuration that `make
// hsmconfig` writes. It is under the home directory and not the shared /tmp,
// because it names the PKCS#11 module the tests load (XPKI-128).
func SoftHSMConfig() string {
	// With no home directory the path is relative, and RequireFile reports it.
	home, _ := os.UserHomeDir()
	return filepath.Join(home, userDirName, softHSMConfigName)
}

// softHSMConfMu serializes UseSoftHSMConf. The C library does not let one
// thread change the environment while another reads it, as the module does.
var softHSMConfMu sync.Mutex

// SoftHSMConf returns the path of the softhsm2.conf that `make hsmconfig`
// writes next to the SoftHSM it installs. The file names the token directory
// of the fixture, which is apart from the tokens of a SoftHSM that the
// distribution installed.
func SoftHSMConf() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, userDirName, softHSMDirName, softHSMConfName)
}

// UseSoftHSMConf makes a SoftHSM module that this process loads read
// SoftHSMConf, so that a test finds the token of the fixture when it runs
// outside make: it sets SoftHSMConfEnv to that path. A value the variable
// already has is kept, and without the file nothing is set: SoftHSM then
// reads ~/.config/softhsm2/softhsm2.conf, as it does for a token that was
// configured by hand.
//
// SoftHSM reads the variable in C_Initialize, so call it before the module
// is loaded. RequireSoftHSM does; a TestMain that loads the module calls it
// itself. Parallel tests may call it: the variable is set once, before any of
// them goes on to load the module, and not again while one of them does.
func UseSoftHSMConf() error {
	softHSMConfMu.Lock()
	defer softHSMConfMu.Unlock()
	if os.Getenv(SoftHSMConfEnv) != "" {
		return nil
	}
	conf := SoftHSMConf()
	if _, err := os.Stat(conf); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return errors.Wrapf(err, "SoftHSM configuration at %s can not be read", conf)
	}
	if err := os.Setenv(SoftHSMConfEnv, conf); err != nil {
		return errors.Wrapf(err, "unable to set %s", SoftHSMConfEnv)
	}
	return nil
}

// RequireSoftHSM gates t on the SoftHSM fixture of `make hsmconfig` and
// returns SoftHSMConfig, the path of its token configuration. It skips or
// fails t as RequireFile does when that file is missing, and then calls
// UseSoftHSMConf, so the module the caller loads finds the token.
func RequireSoftHSM(t testing.TB) string {
	t.Helper()
	path := SoftHSMConfig()
	RequireFile(t, softHSMFixture, path)
	if err := UseSoftHSMConf(); err != nil {
		t.Fatalf("%s: %v", softHSMFixture, err)
	}
	return path
}

// IntegrationRequired reports whether a missing fixture must fail the test.
func IntegrationRequired() bool {
	return os.Getenv(IntegrationEnv) == Required
}

// RequireTCP gates t on the fixture name listening at addr ("host:port").
// It returns when addr accepts a TCP connection. Otherwise it fails t when
// IntegrationRequired, and skips t when not.
func RequireTCP(t testing.TB, name, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err == nil {
		_ = conn.Close()
		return
	}
	if IntegrationRequired() {
		t.Fatalf("%s is required (%s=%s) but not reachable at %s: %v", name, IntegrationEnv, Required, addr, err)
		return
	}
	t.Skipf("%s is not reachable at %s (set %s=%s to fail instead): %v", name, addr, IntegrationEnv, Required, err)
}

// RequireFile gates t on the fixture name whose file is at path, such as the
// SoftHSM token configuration. It returns when path exists. Otherwise it
// fails t when IntegrationRequired, and skips t when not. Any stat error
// other than a missing file fails t, since the fixture is present but broken.
func RequireFile(t testing.TB, name, path string) {
	t.Helper()
	_, err := os.Stat(path)
	if err == nil {
		return
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s at %s can not be read: %v", name, path, err)
		return
	}
	if IntegrationRequired() {
		t.Fatalf("%s is required (%s=%s) but not found at %s", name, IntegrationEnv, Required, path)
		return
	}
	t.Skipf("%s is not found at %s (set %s=%s to fail instead)", name, path, IntegrationEnv, Required)
}

// RequireFIPS140 gates t on a test binary that can run in the FIPS 140-3 mode
// of the Go module, for a test that runs it again with GODEBUG=fips140=only. A
// build with GOEXPERIMENT=boringcrypto, the purego tag or ASAN can not, nor can
// one for some platforms: the program panics when it starts. It skips t then,
// whatever IntegrationEnv says, since no fixture is missing, and fails t on any
// other error.
func RequireFIPS140(t testing.TB) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=on")
	out, err := cmd.CombinedOutput()
	requireFIPS140(t, string(out), err)
}

func requireFIPS140(t testing.TB, out string, err error) {
	t.Helper()
	switch {
	case err == nil:
	case strings.Contains(out, fipsUnsupported):
		t.Skipf("this build has no FIPS 140-3 mode: %s", out)
	default:
		t.Fatalf("the test binary does not start in FIPS 140-3 mode: %v: %s", err, out)
	}
}
