package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestCli returns a Cli that writes to the returned buffers.
func newTestCli() (*Cli, *bytes.Buffer, *bytes.Buffer) {
	var out, errout bytes.Buffer
	c := (&Cli{}).WithWriter(&out).WithErrWriter(&errout)
	return c, &out, &errout
}

// TestSoftHSMInstallInvalid checks that invalid flags are refused before
// anything is created.
func TestSoftHSMInstallInvalid(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		token string
		dir   string // under the temporary directory, unless empty
		cfg   string // under the temporary directory, unless empty
		err   string
	}{
		{name: "empty label", dir: "d", err: "invalid token label"},
		{name: "long label", token: strings.Repeat("a", 33), dir: "d", err: "invalid token label"},
		{name: "long label in bytes", token: strings.Repeat("é", 17), dir: "d", err: "invalid token label"},
		{name: "quote in label", token: "a\"b", dir: "d", err: "invalid token label"},
		{name: "backslash in label", token: "a\\b", dir: "d", err: "invalid token label"},
		{name: "control character in label", token: "a\tb", dir: "d", err: "invalid token label"},
		{name: "invalid UTF-8 in label", token: "a\xffb", dir: "d", err: "invalid token label"},
		// PKCS#11 pads a label with spaces, so it is read without them
		{name: "trailing space in label", token: "dev ", dir: "d", err: "invalid token label"},
		{name: "spaces as label", token: "  ", dir: "d", err: "invalid token label"},
		// softhsm2.conf would name another directory
		{name: "number sign in directory", token: "test", dir: "a#b", err: "invalid directory"},
		{name: "equals sign in directory", token: "test", dir: "a=b", err: "invalid directory"},
		{name: "empty directory", token: "test", err: "empty --dir"},
		{name: "quote in directory", token: "test", dir: "a\"b", err: "invalid directory"},
		{name: "line feed in directory", token: "test", dir: "a\nb", err: "invalid directory"},
		{name: "quote in configuration", token: "test", dir: "d", cfg: "a\"b.json", err: "invalid configuration file"},
		// cryptoprov.LoadTokenConfig would not read JSON from it
		{name: "YAML configuration", token: "test", dir: "d", cfg: "t.yaml", err: "a name that ends in .json is expected"},
		{name: "TOML configuration", token: "test", dir: "d", cfg: "t.toml", err: "a name that ends in .json is expected"},
		{name: "configuration without extension", token: "test", dir: "d", cfg: "json", err: "a name that ends in .json is expected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmp := t.TempDir()
			cmd := SoftHSMInstallCmd{Token: tc.token}
			if tc.dir != "" {
				cmd.Dir = filepath.Join(tmp, tc.dir)
			}
			if tc.cfg != "" {
				cmd.OutCfg = filepath.Join(tmp, tc.cfg)
			}
			ctl, out, _ := newTestCli()
			require.ErrorContains(t, cmd.Run(ctl), tc.err)
			assert.Empty(t, out.String())
			entries, err := os.ReadDir(tmp)
			require.NoError(t, err)
			assert.Empty(t, entries)
		})
	}
}

// TestDefaultSoftHSMImage checks that the command installs the image this
// repository is tested with.
func TestDefaultSoftHSMImage(t *testing.T) {
	t.Parallel()
	compose, err := os.ReadFile("../../../docker-compose.yml")
	require.NoError(t, err)
	_, service, found := strings.Cut(string(compose), "\n  softhsm:\n")
	require.True(t, found, "docker-compose.yml has no softhsm service")
	image, _, _ := strings.Cut(strings.TrimSpace(service), "\n")
	assert.Equal(t, "image: "+defaultSoftHSMImage, image)

	flag, found := reflect.TypeFor[SoftHSMInstallCmd]().FieldByName("Image")
	require.True(t, found)
	assert.Contains(t, flag.Tag.Get("help"), "(default: "+defaultSoftHSMImage+")")
}
