package cryptoprov_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/internal/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const projFolder = "../.."

// SoftHSMConfig provides location for PKCS11 config
var SoftHSMConfig = testenv.SoftHSMConfig()

// requireSoftHSM gates t on the SoftHSM token config (make hsmconfig), and
// has the module read the softhsm2.conf of that fixture.
func requireSoftHSM(t testing.TB) {
	t.Helper()
	testenv.RequireSoftHSM(t)
}

func Test_LoadConfig_Missing(t *testing.T) {
	t.Parallel()
	_, err := cryptoprov.LoadTokenConfig("missing.json")
	assert.True(t, os.IsNotExist(errors.Cause(err)), "LoadConfig with missing file should return a file doesn't exist error")
}

func Test_LoadConfig(t *testing.T) {
	requireSoftHSM(t)

	wd, err := os.Getwd() // package dir
	require.NoError(t, err, "unable to determine current directory")

	binCfg, err := filepath.Abs(filepath.Join(wd, projFolder))
	require.NoError(t, err)

	c, err := cryptoprov.LoadTokenConfig(SoftHSMConfig)
	require.NoError(t, err, "failed to load HSM config in dir: %v", binCfg)

	assert.NotEmpty(t, c.Path())
	assert.NotEmpty(t, c.Pin())
	assert.NotEmpty(t, c.TokenLabel())
	assert.NotNil(t, c.Model())
	assert.NotNil(t, c.Manufacturer())
	assert.NotNil(t, c.TokenSerial())
	assert.NotNil(t, c.Attributes())
}

func Test_LoadTokenConfig_PinFileTrimmed(t *testing.T) {
	dir := t.TempDir()
	pinFile := filepath.Join(dir, "pin.txt")
	// trailing line endings are removed, other whitespace is part of the PIN
	require.NoError(t, os.WriteFile(pinFile, []byte(" s3 cret \r\n\n"), 0600))
	cfgFile := filepath.Join(dir, "token.yaml")
	cfg := "manufacturer: inmem\ntoken_label: unittest\npin: file:" + pinFile + "\n"
	require.NoError(t, os.WriteFile(cfgFile, []byte(cfg), 0600))

	c, err := cryptoprov.LoadTokenConfig(cfgFile)
	require.NoError(t, err)
	assert.Equal(t, " s3 cret ", c.Pin())
	assert.Equal(t, "unittest", c.TokenLabel())
}

// TestLoadTokenConfig_Formats loads one token configuration from each format;
// the PIN is in a file next to it.
func TestLoadTokenConfig_Formats(t *testing.T) {
	t.Parallel()

	want, err := cryptoprov.LoadTokenConfig("testdata/inmem_testprov.yaml")
	require.NoError(t, err)
	assert.Equal(t, "inmem", want.Manufacturer())
	assert.Equal(t, "20764350726", want.TokenSerial())
	assert.Equal(t, "inmem_unittest", want.TokenLabel())
	assert.NotContains(t, want.Pin(), "file:")

	for _, ext := range []string{"json", "toml"} {
		c, err := cryptoprov.LoadTokenConfig("testdata/inmem_testprov." + ext)
		require.NoError(t, err, ext)
		assert.Equal(t, want, c, ext)
	}

	// a value is not expanded: a PIN may have any characters
	dir := t.TempDir()
	const pin = "a${HOME}$b"
	for name, body := range map[string]string{
		"c.JSON": `{"Manufacturer": "x", "Pin": "` + pin + `"}`,
		"c.yml":  "manufacturer: x\npin: " + pin + "\n",
		"c.toml": "manufacturer = 'x'\npin = '" + pin + "'\n",
	} {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(body), 0600))
		c, err := cryptoprov.LoadTokenConfig(path)
		require.NoError(t, err, name)
		assert.Equal(t, "x", c.Manufacturer(), name)
		assert.Equal(t, pin, c.Pin(), name)
	}
}

// Keys that a token configuration does not have are ignored, as the keys of
// the JSON form in YAML.
func TestLoadTokenConfig_UnknownKeys(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "c.yaml")
	require.NoError(t, os.WriteFile(path, []byte("Manufacturer: x\n"), 0600))
	c, err := cryptoprov.LoadTokenConfig(path)
	require.NoError(t, err)
	assert.Empty(t, c.Manufacturer())
}

func TestLoadTokenConfig_Errors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for _, tc := range []struct {
		name, body, err string
	}{
		{"empty.yaml", "", "empty token configuration: "},
		{"empty.toml", "", "empty token configuration: "},
		{"empty.json", "{}", "empty token configuration: "},
		{"bad.json", "{", "failed to decode file: " + filepath.Join(dir, "bad.json") + ": unable parse JSON: "},
		{"bad.yaml", "pin: [", "unable parse YAML: "},
		{"bad.toml", "pin = ", "unable parse TOML: "},
		{"pin.toml", "manufacturer = 'x'\npin = 'file:missing.txt'\n", "unable to load PIN for configuration: "},
	} {
		path := filepath.Join(dir, tc.name)
		require.NoError(t, os.WriteFile(path, []byte(tc.body), 0600))
		c, err := cryptoprov.LoadTokenConfig(path)
		assert.ErrorContains(t, err, tc.err, tc.name)
		assert.Nil(t, c, tc.name)
	}
}
