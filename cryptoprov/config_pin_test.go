package cryptoprov_test

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLoadTokenConfig_PinFileName checks that the name of a PIN file, which
// can tell where a secret of the deployment is, is in no error, and that
// nothing is logged for a folder that does not have the file. The test
// replaces the global log formatter and changes the working directory, so it
// must not run in parallel.
func TestLoadTokenConfig_PinFileName(t *testing.T) {
	const (
		pinName = "hidden-pin-name.txt"
		pin     = "s3cret"
	)
	var out bytes.Buffer
	old := xlog.GetFormatter()
	xlog.SetFormatter(xlog.NewStringFormatter(&out))
	xlog.SetPackageLogLevel("github.com/effective-security/xpki", "cryptoprov", xlog.TRACE)
	t.Cleanup(func() {
		xlog.SetPackageLogLevel("github.com/effective-security/xpki", "cryptoprov", xlog.INFO)
		xlog.SetFormatter(old)
	})

	cwd, dir := t.TempDir(), t.TempDir()
	t.Chdir(cwd)
	require.NoError(t, os.WriteFile(filepath.Join(cwd, "cwd-"+pinName), []byte(pin+"\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "dir-"+pinName), []byte(pin+"\n"), 0600))
	// the one of the working directory is taken when both have the file
	require.NoError(t, os.WriteFile(filepath.Join(cwd, "both-"+pinName), []byte(pin+"\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "both-"+pinName), []byte("other\n"), 0600))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "folder-"+pinName), 0700))

	// the error differs between systems
	_, folderErr := os.ReadFile(dir)
	require.Error(t, folderErr)

	for _, tc := range []struct {
		name, file string
		// err is the cause of the error, or nil for a PIN that is read
		err error
	}{
		{name: "relative to the working directory", file: "cwd-" + pinName},
		{name: "relative to the configuration", file: "dir-" + pinName},
		{name: "in both folders", file: "both-" + pinName},
		{name: "in both folders through a missing one", file: "missing/../both-" + pinName},
		{name: "absolute", file: filepath.Join(dir, "dir-"+pinName)},
		{name: "relative and missing", file: "missing-" + pinName, err: fs.ErrNotExist},
		{name: "absolute and missing", file: filepath.Join(dir, "missing-"+pinName), err: fs.ErrNotExist},
		{name: "folder", file: "folder-" + pinName, err: errors.UnwrapOnce(folderErr)},
		{name: "no name", file: "", err: fs.ErrNotExist},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out.Reset()
			cfgFile := filepath.Join(dir, "token.yaml")
			body := "manufacturer: inmem\npin: 'file:" + tc.file + "'\n"
			require.NoError(t, os.WriteFile(cfgFile, []byte(body), 0600))

			cfg, err := cryptoprov.LoadTokenConfig(cfgFile)
			assert.Empty(t, out.String())
			if tc.err == nil {
				require.NoError(t, err)
				assert.Equal(t, pin, cfg.Pin())
				return
			}
			require.ErrorContains(t, err, "unable to load PIN for configuration: "+cfgFile)
			assert.Nil(t, cfg)
			assert.ErrorIs(t, err, tc.err)
			// the verbose form has the causes and the details of an error
			assert.NotContains(t, fmt.Sprintf("%+v", err), pinName)
			var pathErr *fs.PathError
			assert.False(t, errors.As(err, &pathErr))
		})
	}
}
