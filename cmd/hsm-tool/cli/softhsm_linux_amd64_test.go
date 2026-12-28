package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	modeDir    fs.FileMode = 0o700
	modeFile   fs.FileMode = 0o600
	modeShared fs.FileMode = 0o644
)

// privateDir returns a new directory that only this user can write to, by its
// physical path. The directory of t.TempDir gets its mode from the umask.
func privateDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.Chmod(dir, modeDir))
	return dir
}

// mkdir creates a directory with exactly mode, whatever the umask is.
func mkdir(t *testing.T, dir string, mode fs.FileMode) string {
	t.Helper()
	require.NoError(t, os.Mkdir(dir, modeDir))
	require.NoError(t, os.Chmod(dir, mode))
	return dir
}

// requireMode checks the permissions of a file.
func requireMode(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.Equal(t, mode, info.Mode().Perm(), path)
}

// requireContent checks what a file holds.
func requireContent(t *testing.T, path, content string) {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, content, string(data), path)
}

// names returns the names of the entries of a directory.
func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	list := make([]string, 0, len(entries))
	for _, e := range entries {
		list = append(list, e.Name())
	}
	return list
}

func TestProtectedDir(t *testing.T) {
	t.Parallel()

	t.Run("private", func(t *testing.T) {
		t.Parallel()
		dir := privateDir(t)
		got, err := protectedDir(dir)
		require.NoError(t, err)
		assert.Equal(t, dir, got)
	})
	for name, mode := range map[string]fs.FileMode{
		"group writable": 0o775,
		"other writable": 0o757,
		"world writable": 0o777,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			shared := mkdir(t, filepath.Join(privateDir(t), "shared"), mode)
			// at any depth: whoever renames it replaces what it holds
			deep := mkdir(t, filepath.Join(mkdir(t, filepath.Join(shared, "a"), modeDir), "b"), modeDir)
			for _, dir := range []string{shared, deep} {
				_, err := protectedDir(dir)
				require.EqualError(t, err, "other users can replace "+shared+
					": fix its owner or mode, or choose another location")
			}
			// a symlink does not hide where the directory is
			link := filepath.Join(privateDir(t), "link")
			require.NoError(t, os.Symlink(deep, link))
			_, err := protectedDir(link)
			require.ErrorContains(t, err, "other users can replace "+shared)
		})
	}
	t.Run("sticky", func(t *testing.T) {
		t.Parallel()
		sticky := mkdir(t, filepath.Join(privateDir(t), "sticky"), 0o777|fs.ModeSticky)
		dir := mkdir(t, filepath.Join(sticky, "a"), modeDir)
		got, err := protectedDir(dir)
		require.NoError(t, err)
		assert.Equal(t, dir, got)
	})
	t.Run("symlink", func(t *testing.T) {
		t.Parallel()
		dir := privateDir(t)
		link := filepath.Join(privateDir(t), "link")
		require.NoError(t, os.Symlink(dir, link))
		got, err := protectedDir(link)
		require.NoError(t, err)
		assert.Equal(t, dir, got)
	})
	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		_, err := protectedDir(filepath.Join(privateDir(t), "missing"))
		require.ErrorIs(t, err, fs.ErrNotExist)
	})
}

func TestPublishFile(t *testing.T) {
	t.Parallel()
	const content = "new"

	t.Run("new", func(t *testing.T) {
		t.Parallel()
		file := filepath.Join(privateDir(t), "f.json")
		require.NoError(t, publishFile(file, []byte(content), true))
		requireContent(t, file, content)
		requireMode(t, file, modeFile)
		assert.Equal(t, []string{"f.json"}, names(t, filepath.Dir(file)))
	})
	t.Run("file of others", func(t *testing.T) {
		t.Parallel()
		file := filepath.Join(privateDir(t), "f.json")
		require.NoError(t, os.WriteFile(file, []byte("old"), modeFile))
		require.NoError(t, os.Chmod(file, 0o666))
		require.NoError(t, publishFile(file, []byte(content), true))
		requireContent(t, file, content)
		requireMode(t, file, modeFile)
	})
	t.Run("symlink to a file", func(t *testing.T) {
		t.Parallel()
		dir := privateDir(t)
		file, target := filepath.Join(dir, "f.json"), filepath.Join(dir, "target")
		require.NoError(t, os.WriteFile(target, []byte("keep"), modeFile))
		require.NoError(t, os.Symlink(target, file))
		require.NoError(t, publishFile(file, []byte(content), true))
		requireContent(t, target, "keep")
		requireContent(t, file, content)
		info, err := os.Lstat(file)
		require.NoError(t, err)
		assert.True(t, info.Mode().IsRegular())
	})
	t.Run("symlink to a directory", func(t *testing.T) {
		t.Parallel()
		dir := privateDir(t)
		file, target := filepath.Join(dir, "f.json"), mkdir(t, filepath.Join(dir, "target"), modeDir)
		require.NoError(t, os.Symlink(target, file))
		require.NoError(t, publishFile(file, []byte(content), true))
		assert.Empty(t, names(t, target))
		requireContent(t, file, content)
	})
	t.Run("directory", func(t *testing.T) {
		t.Parallel()
		dir := privateDir(t)
		file := mkdir(t, filepath.Join(dir, "f.json"), modeDir)
		require.ErrorContains(t, publishFile(file, []byte(content), true), "unable to write "+file)
		assert.Equal(t, []string{"f.json"}, names(t, dir), "a temporary file was left")
	})
	t.Run("keep: new", func(t *testing.T) {
		t.Parallel()
		file := filepath.Join(privateDir(t), "f.json")
		require.NoError(t, publishFile(file, []byte(content), false))
		requireContent(t, file, content)
		requireMode(t, file, modeFile)
		assert.Equal(t, []string{"f.json"}, names(t, filepath.Dir(file)))
	})
	t.Run("keep: file", func(t *testing.T) {
		t.Parallel()
		file := filepath.Join(privateDir(t), "f.json")
		require.NoError(t, os.WriteFile(file, []byte("keep"), modeFile))
		require.EqualError(t, publishFile(file, []byte(content), false), file+" exists: use --force to replace it")
		requireContent(t, file, "keep")
		assert.Equal(t, []string{"f.json"}, names(t, filepath.Dir(file)), "a temporary file was left")
	})
	t.Run("keep: symlink to nothing", func(t *testing.T) {
		t.Parallel()
		dir := privateDir(t)
		file := filepath.Join(dir, "f.json")
		require.NoError(t, os.Symlink(filepath.Join(dir, "target"), file))
		require.EqualError(t, publishFile(file, []byte(content), false), file+" exists: use --force to replace it")
		assert.Equal(t, []string{"f.json"}, names(t, dir))
	})
}

// tarEntry is a member of an archive of the tests: a directory when the name
// ends in a slash, a link when link is set, otherwise a file.
type tarEntry struct {
	name string
	body string
	link string
	mode int64
}

// newTar returns an archive of the entries.
func newTar(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     e.mode,
			Typeflag: tar.TypeReg,
			Size:     int64(len(e.body)),
		}
		switch {
		case e.link != "":
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = e.link
		case e.name[len(e.name)-1] == '/':
			hdr.Typeflag = tar.TypeDir
		}
		require.NoError(t, w.WriteHeader(hdr))
		_, err := w.Write([]byte(e.body))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return buf.Bytes()
}

// newTarball returns a compressed archive of the entries.
func newTarball(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, err := w.Write(newTar(t, entries...))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func TestExtractSoftHSM(t *testing.T) {
	t.Parallel()
	const (
		module = "lib/softhsm/libsofthsm2.so"
		util   = "bin/softhsm2-util"
		info   = "share/doc/softhsm2pqc/BUILD_INFO"
	)
	utilEntry := tarEntry{name: util, body: "util", mode: 0o755}
	moduleEntry := tarEntry{name: "./" + module, body: "module", mode: 0o644}

	t.Run("selected files", func(t *testing.T) {
		t.Parallel()
		dir := privateDir(t)
		err := extractSoftHSM(bytes.NewReader(newTar(t,
			tarEntry{name: "./", mode: 0o755},
			tarEntry{name: "bin/", mode: 0o755},
			utilEntry,
			moduleEntry,
			tarEntry{name: info, body: "info", mode: int64(modeShared)},
			tarEntry{name: "share/man/page", body: "man", mode: int64(modeShared)},
			tarEntry{name: "binary", body: "no", mode: 0o755},
			tarEntry{name: "etc/softhsm2.conf", body: "conf", mode: int64(modeShared)},
			tarEntry{name: "var/link", link: "/etc/passwd"},
		)), dir)
		require.NoError(t, err)
		assert.Equal(t, []string{"bin", "lib", "share"}, names(t, dir))
		assert.Equal(t, []string{"doc"}, names(t, filepath.Join(dir, "share")))
		requireContent(t, filepath.Join(dir, util), "util")
		requireContent(t, filepath.Join(dir, module), "module")
		requireContent(t, filepath.Join(dir, info), "info")
		requireMode(t, filepath.Join(dir, util), modeDir)
		requireMode(t, filepath.Join(dir, module), modeFile)
		requireMode(t, filepath.Join(dir, "bin"), modeDir)
		requireMode(t, filepath.Join(dir, "lib", "softhsm"), modeDir)
	})
	for _, tc := range []struct {
		name    string
		entries []tarEntry
		err     string
	}{
		{
			name:    "no module",
			entries: []tarEntry{utilEntry},
			err:     "softhsm2pqc has no " + module,
		},
		{
			name:    "no util",
			entries: []tarEntry{moduleEntry},
			err:     "softhsm2pqc has no " + util,
		},
		{
			name:    "module is a directory",
			entries: []tarEntry{utilEntry, {name: module + "/", mode: 0o755}},
			err:     "softhsm2pqc has no " + module,
		},
		{
			name:    "path outside",
			entries: []tarEntry{utilEntry, moduleEntry, {name: "bin/../../x", body: "x", mode: 0o755}},
			err:     "invalid path in the archive: bin/../../x",
		},
		{
			name:    "absolute path",
			entries: []tarEntry{utilEntry, moduleEntry, {name: "/x", body: "x", mode: 0o755}},
			err:     "invalid path in the archive: /x",
		},
		{
			name:    "link",
			entries: []tarEntry{utilEntry, moduleEntry, {name: "lib/x", link: "../../x"}},
			err:     "not a file or a directory in the archive: lib/x",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			parent := privateDir(t)
			dir := mkdir(t, filepath.Join(parent, "d"), modeDir)
			require.EqualError(t, extractSoftHSM(bytes.NewReader(newTar(t, tc.entries...)), dir), tc.err)
			assert.Equal(t, []string{"d"}, names(t, parent))
		})
	}
	t.Run("truncated", func(t *testing.T) {
		t.Parallel()
		archive := newTar(t, utilEntry, moduleEntry)
		// in the header of the second file
		err := extractSoftHSM(bytes.NewReader(archive[:2*512+100]), privateDir(t))
		require.ErrorContains(t, err, "unable to read the archive")
	})
}

const (
	stubToken     = "stub_token"
	stubBuildInfo = "softhsm2pqc v0.0.0\nSoftHSM:  stub\nOpenSSL:  stub\n"

	// stubDocker serves an archive as the files of the image, after it runs
	// STUB_DOCKER_HOOK: what others do while SoftHSM is fetched.
	stubDocker = `#!/bin/sh
printf 'docker %s\n' "$*" >> "$STUB_DIR/calls"
if [ -n "$STUB_DOCKER_FAIL" ]; then echo 'stub daemon is not running' >&2; exit 1; fi
eval "$STUB_DOCKER_HOOK"
exec cat "$STUB_DIR/image.tar"
`
	// stubUtil is the softhsm2-util of the image: its token is a file in the
	// token directory of the configuration it is given, and it runs
	// STUB_UTIL_HOOK: what others do while the token is created.
	stubUtil = `#!/bin/sh
printf 'softhsm2-util %s\n' "$*" >> "$STUB_DIR/calls"
if [ "$1" = --version ]; then
	[ "$STUB_UTIL_FAIL" != version ] || exit 7
	echo 2.7.0
	exit
fi
if [ "$STUB_UTIL_FAIL" = init ]; then echo "stub failure: $*" >&2; exit 7; fi
printf 'conf %s\n' "$SOFTHSM2_CONF" >> "$STUB_DIR/calls"
token_dir=$(sed -n 's/^directories\.tokendir = //p' "$SOFTHSM2_CONF")
: > "$token_dir/token"
eval "$STUB_UTIL_HOOK"
`
)

// softHSMStub is a docker on PATH that serves a stub softhsm2pqc, and a
// directory to install to.
type softHSMStub struct {
	t *testing.T
	// root holds the stub and dir, which does not exist yet
	root, dir string
}

func newSoftHSMStub(t *testing.T) *softHSMStub {
	t.Helper()
	root := privateDir(t)
	s := &softHSMStub{
		t:    t,
		root: root,
		dir:  filepath.Join(root, "soft hsm"),
	}
	bin := mkdir(t, filepath.Join(root, "bin"), modeDir)
	require.NoError(t, os.WriteFile(filepath.Join(bin, "docker"), []byte(stubDocker), modeDir))
	require.NoError(t, os.WriteFile(filepath.Join(root, "image.tar"), newTar(t, stubFiles()...), modeFile))
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("STUB_DIR", root)
	for _, name := range []string{"STUB_DOCKER_FAIL", "STUB_DOCKER_HOOK", "STUB_UTIL_FAIL", "STUB_UTIL_HOOK", "SOFTHSM2_CONF"} {
		t.Setenv(name, "")
	}
	return s
}

func stubFiles() []tarEntry {
	return []tarEntry{
		{name: "bin/softhsm2-util", body: stubUtil, mode: 0o755},
		{name: "lib/softhsm/libsofthsm2.so", mode: 0o755},
		{name: "share/doc/softhsm2pqc/BUILD_INFO", body: stubBuildInfo, mode: 0o644},
	}
}

func (s *softHSMStub) path(elem ...string) string {
	return filepath.Join(append([]string{s.dir}, elem...)...)
}

// run runs the command with s.dir and a label, unless they are set, and
// returns its standard and error output.
func (s *softHSMStub) run(cmd SoftHSMInstallCmd) (string, string, error) {
	s.t.Helper()
	if cmd.Dir == "" {
		cmd.Dir = s.dir
	}
	if cmd.Token == "" {
		cmd.Token = stubToken
	}
	ctl, out, errout := newTestCli()
	err := cmd.Run(ctl)
	return out.String(), errout.String(), err
}

func (s *softHSMStub) install(cmd SoftHSMInstallCmd) string {
	s.t.Helper()
	out, _, err := s.run(cmd)
	require.NoError(s.t, err)
	return out
}

// calls returns what ran since the last call, one command per line.
func (s *softHSMStub) calls() string {
	s.t.Helper()
	file := filepath.Join(s.root, "calls")
	data, err := os.ReadFile(file)
	if err != nil {
		require.ErrorIs(s.t, err, fs.ErrNotExist)
		return ""
	}
	require.NoError(s.t, os.Remove(file))
	return string(data)
}

func (s *softHSMStub) pin() string {
	s.t.Helper()
	data, err := os.ReadFile(s.path("pin.txt"))
	require.NoError(s.t, err)
	return strings.TrimSpace(string(data))
}

// config returns the configuration of the token in s.dir.
func (s *softHSMStub) config() string {
	return `{"Manufacturer":"SoftHSM","Path":"` + s.path("lib/softhsm/libsofthsm2.so") +
		`","TokenLabel":"` + stubToken + `","Pin":"file:` + s.path("pin.txt") + "\"}\n"
}

func TestSoftHSMInstall(t *testing.T) {
	s := newSoftHSMStub(t)
	// that of another SoftHSM, whose tokens the command leaves alone
	other := filepath.Join(s.root, "other.conf")
	t.Setenv("SOFTHSM2_CONF", other)

	out := s.install(SoftHSMInstallCmd{})
	pin := s.pin()
	assert.Regexp(t, "^[0-9a-f]{32}$", pin)
	assert.Equal(t, "docker run --rm --network none --quiet "+defaultSoftHSMImage+
		" tar -C /usr/local -cf - bin lib share/doc/softhsm2pqc\n"+
		"softhsm2-util --version\n"+
		"softhsm2-util --module "+s.path("install.tmp/lib/softhsm/libsofthsm2.so")+" --init-token --free --label "+stubToken+
		" --pin "+pin+" --so-pin so"+pin+"\n"+
		"conf "+s.path("install.tmp/init.conf")+"\n", s.calls())

	requireContent(t, s.path("token.json"), s.config())
	requireContent(t, s.path("softhsm2.conf"), "directories.tokendir = "+s.path("tokens")+
		"\nobjectstore.backend = file\nobjectstore.umask = 0077\nlog.level = ERROR\n")
	assert.Equal(t, []string{".xpki-softhsm", "bin", "lib", "pin.txt", "share", "softhsm2.conf", "token.json", "tokens"},
		names(t, s.dir))
	assert.Equal(t, []string{"token"}, names(t, s.path("tokens")))
	for _, file := range []string{".xpki-softhsm", "pin.txt", "softhsm2.conf", "token.json"} {
		requireMode(t, s.path(file), modeFile)
	}
	requireMode(t, s.dir, modeDir)
	requireMode(t, s.path("tokens"), modeDir)

	assert.Equal(t, "Installing SoftHSM from "+defaultSoftHSMImage+"\n"+
		"softhsm2pqc v0.0.0\nSoftHSM:  stub\n"+
		"Token configuration written to "+s.path("token.json")+"\n"+
		"Run with: SOFTHSM2_CONF="+s.path("softhsm2.conf")+"\n", out)

	// the configuration is one that the providers read
	cfg, err := cryptoprov.LoadTokenConfig(s.path("token.json"))
	require.NoError(t, err)
	assert.Equal(t, stubToken, cfg.TokenLabel())
	assert.Equal(t, pin, cfg.Pin())
}

// TestSoftHSMInstallExisting checks that what an application may still use is
// replaced only with --force.
func TestSoftHSMInstallExisting(t *testing.T) {
	s := newSoftHSMStub(t)
	s.install(SoftHSMInstallCmd{})
	pin := s.pin()
	s.calls()
	key := s.path("tokens", "key")
	require.NoError(t, os.WriteFile(key, nil, modeFile))

	_, _, err := s.run(SoftHSMInstallCmd{OutCfg: s.path("other.json")})
	require.EqualError(t, err, s.dir+" has a token: use --force to erase it and its keys")
	_, _, err = s.run(SoftHSMInstallCmd{Dir: filepath.Join(s.root, "new"), OutCfg: s.path("token.json")})
	require.EqualError(t, err, s.path("token.json")+" exists: use --force to replace it")
	assert.NoDirExists(t, filepath.Join(s.root, "new"))
	assert.Empty(t, s.calls())
	assert.FileExists(t, key)
	assert.Equal(t, pin, s.pin())
	requireContent(t, s.path("token.json"), s.config())

	// what a permissive run left is repaired, and a symlink is not followed
	target := filepath.Join(s.root, "target")
	require.NoError(t, os.WriteFile(target, []byte("keep"), modeFile))
	require.NoError(t, os.Remove(s.path("pin.txt")))
	require.NoError(t, os.Symlink(target, s.path("pin.txt")))
	require.NoError(t, os.WriteFile(s.path("bin", "stale"), nil, modeFile))
	require.NoError(t, os.Chmod(s.dir, 0o755))
	for _, file := range []string{"softhsm2.conf", "token.json"} {
		require.NoError(t, os.Chmod(s.path(file), modeShared))
	}
	s.install(SoftHSMInstallCmd{Force: true})
	requireContent(t, target, "keep")
	assert.NotEqual(t, pin, s.pin())
	assert.NoFileExists(t, s.path("bin", "stale"))
	assert.Equal(t, []string{"token"}, names(t, s.path("tokens")))
	requireMode(t, s.dir, modeDir)
	for _, file := range []string{"pin.txt", "softhsm2.conf", "token.json"} {
		requireMode(t, s.path(file), modeFile)
	}
}

// TestSoftHSMInstallKeepsOnFailure checks that a run with --force that cannot
// get a SoftHSM that works leaves the earlier token as it was.
func TestSoftHSMInstallKeepsOnFailure(t *testing.T) {
	s := newSoftHSMStub(t)
	s.install(SoftHSMInstallCmd{})
	pin := s.pin()
	invalid := filepath.Join(s.root, "invalid.tar.gz")
	require.NoError(t, os.WriteFile(invalid, nil, modeFile))
	// the files can be read, and their checksum at the end is another
	corrupt := filepath.Join(s.root, "corrupt.tar.gz")
	archive := newTarball(t, stubFiles()...)
	archive[len(archive)-8] ^= 0xff
	require.NoError(t, os.WriteFile(corrupt, archive, modeFile))

	for _, tc := range []struct {
		name string
		env  string
		val  string
		cmd  SoftHSMInstallCmd
		err  string
		out  string
	}{
		{
			name: "docker fails",
			env:  "STUB_DOCKER_FAIL",
			val:  "1",
			err: "unable to copy SoftHSM from the image " + defaultSoftHSMImage +
				" with docker, --tarball installs without it: exit status 1",
			out: "stub daemon is not running\n",
		},
		{
			name: "docker is not installed",
			env:  "PATH",
			val:  s.root,
			err:  "docker is not found, install it or use --tarball with a softhsm2pqc release",
		},
		{
			name: "SoftHSM does not run",
			env:  "STUB_UTIL_FAIL",
			val:  "version",
			err:  "softhsm2pqc does not run on this machine, it needs glibc 2.38 or newer: exit status 7",
		},
		{
			// the module is loaded for the first time
			name: "SoftHSM creates no token",
			env:  "STUB_UTIL_FAIL",
			val:  "init",
			err:  "unable to create the token",
		},
		{
			name: "invalid tarball",
			env:  "STUB_UTIL_FAIL",
			cmd:  SoftHSMInstallCmd{Tarball: invalid},
			err:  "unable to read " + invalid,
		},
		{
			name: "corrupt tarball",
			env:  "STUB_UTIL_FAIL",
			cmd:  SoftHSMInstallCmd{Tarball: corrupt},
			err:  "unable to read " + corrupt,
		},
		{
			name: "missing tarball",
			env:  "STUB_UTIL_FAIL",
			cmd:  SoftHSMInstallCmd{Tarball: filepath.Join(s.root, "missing")},
			err:  "unable to open the tarball",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.env, tc.val)
			tc.cmd.Force = true
			_, errout, err := s.run(tc.cmd)
			require.ErrorContains(t, err, tc.err)
			// kong would exit with the status of the command that failed
			var exit *exec.ExitError
			assert.False(t, errors.As(err, &exit))
			assert.Equal(t, tc.out, errout)
			assert.Equal(t, pin, s.pin())
			assert.Equal(t, []string{"token"}, names(t, s.path("tokens")))
			assert.FileExists(t, s.path(softHSMModule))
			requireContent(t, s.path("token.json"), s.config())
			assert.NoDirExists(t, s.path("install.tmp"))
		})
	}
}

// TestSoftHSMInstallTokenFailure checks that a run that fails later leaves no
// configuration of an unfinished token, does not show the PIN, and can be
// repeated.
func TestSoftHSMInstallTokenFailure(t *testing.T) {
	s := newSoftHSMStub(t)
	t.Setenv("STUB_UTIL_FAIL", "init")
	out, errout, err := s.run(SoftHSMInstallCmd{})
	require.ErrorContains(t, err, "unable to create the token")
	require.ErrorContains(t, err, "stub failure: --module")
	var exit *exec.ExitError
	assert.False(t, errors.As(err, &exit))
	_, args, found := strings.Cut(s.calls(), " --pin ")
	require.True(t, found)
	pin, _, _ := strings.Cut(args, " ")
	assert.Regexp(t, "^[0-9a-f]{32}$", pin)
	assert.NotContains(t, out+errout+err.Error(), pin)
	assert.Equal(t, []string{".xpki-softhsm"}, names(t, s.dir))

	t.Setenv("STUB_UTIL_FAIL", "")
	s.install(SoftHSMInstallCmd{})
	requireContent(t, s.path("token.json"), s.config())
}

func TestSoftHSMInstallTarball(t *testing.T) {
	s := newSoftHSMStub(t)
	tarball := newTarball(t, append(stubFiles(), tarEntry{name: "etc/softhsm2.conf", mode: 0o644})...)
	require.NoError(t, os.WriteFile(filepath.Join(s.root, "s.tar.gz"), tarball, modeFile))

	// relative paths too: the module is loaded from other directories
	t.Chdir(s.root)
	out := s.install(SoftHSMInstallCmd{Dir: "soft hsm", OutCfg: "cfg/t.json", Tarball: "s.tar.gz"})
	assert.Contains(t, out, "Installing SoftHSM from "+filepath.Join(s.root, "s.tar.gz")+"\n")
	assert.NotContains(t, s.calls(), "docker")
	requireContent(t, filepath.Join(s.root, "cfg", "t.json"), s.config())
	assert.NoDirExists(t, s.path("etc"))
}

func TestSoftHSMInstallImage(t *testing.T) {
	s := newSoftHSMStub(t)
	s.install(SoftHSMInstallCmd{Image: "example.com/softhsm:1"})
	assert.Contains(t, s.calls(), " example.com/softhsm:1 tar ")
}

// TestSoftHSMInstallLocation checks the directories the command refuses, with
// --force too, without changing them.
func TestSoftHSMInstallLocation(t *testing.T) {
	s := newSoftHSMStub(t)
	foreign := mkdir(t, filepath.Join(s.root, "foreign"), modeDir)
	mkdir(t, filepath.Join(foreign, "bin"), modeDir)
	link := filepath.Join(s.root, "link")
	require.NoError(t, os.Symlink(mkdir(t, filepath.Join(s.root, "empty"), modeDir), link))
	shared := mkdir(t, filepath.Join(s.root, "shared"), 0o777)
	folder := mkdir(t, filepath.Join(s.root, "folder.json"), modeDir)
	file := filepath.Join(s.root, "file")
	require.NoError(t, os.WriteFile(file, nil, modeFile))

	for _, tc := range []struct {
		name string
		cmd  SoftHSMInstallCmd
		err  string
	}{
		{
			name: "directory of something else",
			cmd:  SoftHSMInstallCmd{Dir: foreign},
			err:  foreign + " is not a SoftHSM installation: it is not empty and has no .xpki-softhsm file",
		},
		{
			name: "symlink",
			cmd:  SoftHSMInstallCmd{Dir: link},
			err:  "not a directory owned by this user: " + link,
		},
		{
			name: "file",
			cmd:  SoftHSMInstallCmd{Dir: file},
			err:  "not a directory owned by this user: " + file,
		},
		{
			name: "shared directory",
			cmd:  SoftHSMInstallCmd{Dir: filepath.Join(shared, "d")},
			err:  "other users can replace " + shared,
		},
		{
			name: "configuration in a shared directory",
			cmd:  SoftHSMInstallCmd{OutCfg: filepath.Join(shared, "t.json")},
			err:  "other users can replace " + shared,
		},
		{
			name: "configuration is a directory",
			cmd:  SoftHSMInstallCmd{OutCfg: folder},
			err:  "not a file: " + folder,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.cmd.Force = true
			_, _, err := s.run(tc.cmd)
			require.ErrorContains(t, err, tc.err)
			assert.Empty(t, s.calls())
			assert.Equal(t, []string{"bin"}, names(t, foreign))
			assert.NoFileExists(t, filepath.Join(shared, "t.json"))
			assert.NoFileExists(t, filepath.Join(shared, "d", "pin.txt"))
		})
	}
}

// TestSoftHSMInstallDotDot checks that a ".." after a symlink does not hide a
// token or a configuration that exists: the path that is checked is the one
// that is replaced.
func TestSoftHSMInstallDotDot(t *testing.T) {
	s := newSoftHSMStub(t)
	s.install(SoftHSMInstallCmd{})
	pin := s.pin()
	deep := mkdir(t, filepath.Join(mkdir(t, filepath.Join(s.root, "x"), modeDir), "y"), modeDir)
	require.NoError(t, os.Symlink(deep, filepath.Join(s.root, "link")))
	// root/link/../name is root/x/name for the system
	dotdot := s.root + "/link/../"

	_, _, err := s.run(SoftHSMInstallCmd{Dir: dotdot + filepath.Base(s.dir), OutCfg: filepath.Join(s.root, "new.json")})
	require.EqualError(t, err, s.dir+" has a token: use --force to erase it and its keys")

	cfg := filepath.Join(s.root, "c.json")
	require.NoError(t, os.WriteFile(cfg, []byte("keep"), modeFile))
	_, _, err = s.run(SoftHSMInstallCmd{Dir: filepath.Join(s.root, "new"), OutCfg: dotdot + "c.json"})
	require.EqualError(t, err, cfg+" exists: use --force to replace it")
	requireContent(t, cfg, "keep")
	assert.Equal(t, pin, s.pin())
}

// TestSoftHSMInstallConfigPath checks where in the directory the
// configuration can be: not at or under a name the command uses, also through
// a symlink, and nothing is erased when it is refused.
func TestSoftHSMInstallConfigPath(t *testing.T) {
	s := newSoftHSMStub(t)
	s.install(SoftHSMInstallCmd{})
	pin := s.pin()
	alias := filepath.Join(s.root, "alias")
	require.NoError(t, os.Symlink(s.dir, alias))

	for _, cfg := range []string{
		s.path("pin.txt", "t.json"),
		s.path("softhsm2.conf", "t.json"),
		s.path(".xpki-softhsm", "t.json"),
		s.path("install.tmp", "t.json"),
		s.path("bin", "t.json"),
		s.path("lib", "cfg", "t.json"),
		s.path("share", "cfg", "t.json"),
		s.path("tokens", "cfg", "t.json"),
		filepath.Join(alias, "tokens", "t.json"),
	} {
		t.Run(cfg, func(t *testing.T) {
			_, _, err := s.run(SoftHSMInstallCmd{OutCfg: cfg, Force: true})
			require.ErrorContains(t, err, "in the directory is used by the installation")
			assert.Equal(t, pin, s.pin())
			assert.Equal(t, []string{"token"}, names(t, s.path("tokens")))
			requireContent(t, s.path("token.json"), s.config())
		})
	}

	for name, elem := range map[string]string{
		"directory": "",
		"parent":    "d",
	} {
		t.Run(name, func(t *testing.T) {
			parent := filepath.Join(s.root, name+".json")
			dir := filepath.Join(parent, elem)
			_, _, err := s.run(SoftHSMInstallCmd{Dir: dir, OutCfg: parent})
			require.ErrorContains(t, err, "it is the directory or a parent of it")
			assert.NoDirExists(t, parent)
		})
	}
	// a directory of its own, on the first run and after one that stopped
	t.Run("nested", func(t *testing.T) {
		s := newSoftHSMStub(t)
		cmd := SoftHSMInstallCmd{OutCfg: s.path("config", "t.json")}
		t.Setenv("STUB_DOCKER_FAIL", "1")
		_, _, err := s.run(cmd)
		require.Error(t, err)
		t.Setenv("STUB_DOCKER_FAIL", "")
		s.install(cmd)
		requireContent(t, cmd.OutCfg, s.config())
	})
}

// TestSoftHSMInstallRedirect checks that another user of a sticky directory
// does not redirect the configuration while SoftHSM is installed.
func TestSoftHSMInstallRedirect(t *testing.T) {
	s := newSoftHSMStub(t)
	sticky := mkdir(t, filepath.Join(s.root, "sticky"), 0o777|fs.ModeSticky)
	target, cfg := filepath.Join(s.root, "target"), filepath.Join(sticky, "t.json")
	require.NoError(t, os.WriteFile(target, []byte("keep"), modeFile))
	t.Setenv("STUB_UTIL_HOOK", "ln -sf '"+target+"' '"+cfg+"'")

	_, _, err := s.run(SoftHSMInstallCmd{OutCfg: cfg})
	require.EqualError(t, err, cfg+" exists: use --force to replace it")
	requireContent(t, target, "keep")

	s.install(SoftHSMInstallCmd{OutCfg: cfg, Force: true})
	requireContent(t, target, "keep")
	requireContent(t, cfg, s.config())
	requireMode(t, cfg, modeFile)
	assert.Equal(t, []string{"t.json"}, names(t, sticky))
}

// TestSoftHSMInstallCompeting checks that a configuration and a token that
// appear while the command runs are kept without --force, like those that were
// there before, and that nothing is installed then.
func TestSoftHSMInstallCompeting(t *testing.T) {
	for name, hook := range map[string]string{
		"extraction":     "STUB_DOCKER_HOOK",
		"token creation": "STUB_UTIL_HOOK",
	} {
		t.Run("configuration during "+name, func(t *testing.T) {
			s := newSoftHSMStub(t)
			cfg := filepath.Join(s.root, "t.json")
			t.Setenv(hook, "printf keep > '"+cfg+"'")
			_, _, err := s.run(SoftHSMInstallCmd{OutCfg: cfg})
			require.EqualError(t, err, cfg+" exists: use --force to replace it")
			requireContent(t, cfg, "keep")
			assert.Equal(t, []string{".xpki-softhsm"}, names(t, s.dir))

			// another name needs no --force
			t.Setenv(hook, "")
			s.install(SoftHSMInstallCmd{})
			requireContent(t, cfg, "keep")
		})
		t.Run("token during "+name, func(t *testing.T) {
			s := newSoftHSMStub(t)
			t.Setenv(hook, "mkdir '"+s.path("tokens")+"' && : > '"+s.path("tokens", "key")+"'")
			_, _, err := s.run(SoftHSMInstallCmd{})
			require.EqualError(t, err, s.dir+" has a token: use --force to erase it and its keys")
			assert.Equal(t, []string{".xpki-softhsm", "tokens"}, names(t, s.dir))
			assert.Equal(t, []string{"key"}, names(t, s.path("tokens")))
		})
	}
}

// TestSoftHSMInstallMarker checks that only a marker the command can have made
// lets it take a directory, and that it does not write to one that exists.
func TestSoftHSMInstallMarker(t *testing.T) {
	for name, mark := range map[string]func(target, marker string) error{
		"symlink":   os.Symlink,
		"hard link": os.Link,
		"directory": func(_, marker string) error { return os.Mkdir(marker, modeDir) },
	} {
		t.Run(name, func(t *testing.T) {
			s := newSoftHSMStub(t)
			target := filepath.Join(s.root, "target")
			require.NoError(t, os.WriteFile(target, []byte("keep"), modeFile))
			mkdir(t, s.dir, modeDir)
			require.NoError(t, mark(target, s.path(".xpki-softhsm")))
			mkdir(t, s.path("bin"), modeDir)
			require.NoError(t, os.WriteFile(s.path("bin", "tool"), []byte("keep"), modeFile))

			for _, force := range []bool{false, true} {
				_, _, err := s.run(SoftHSMInstallCmd{Force: force})
				require.EqualError(t, err, s.dir+
					" is not a SoftHSM installation: .xpki-softhsm is a link or not a file of this user")
				requireContent(t, target, "keep")
				requireContent(t, s.path("bin", "tool"), "keep")
				assert.Equal(t, []string{".xpki-softhsm", "bin"}, names(t, s.dir))
			}
			assert.Empty(t, s.calls())
		})
	}
	t.Run("symlink to nothing", func(t *testing.T) {
		s := newSoftHSMStub(t)
		mkdir(t, s.dir, modeDir)
		target := filepath.Join(s.root, "target")
		require.NoError(t, os.Symlink(target, s.path(".xpki-softhsm")))
		_, _, err := s.run(SoftHSMInstallCmd{})
		require.ErrorContains(t, err, "is not a SoftHSM installation")
		assert.NoFileExists(t, target)
	})
	t.Run("untouched", func(t *testing.T) {
		s := newSoftHSMStub(t)
		mkdir(t, s.dir, modeDir)
		require.NoError(t, os.WriteFile(s.path(".xpki-softhsm"), []byte("note"), modeFile))
		s.install(SoftHSMInstallCmd{})
		requireContent(t, s.path(".xpki-softhsm"), "note")
	})
}

// TestSoftHSMInstallLoads checks that the providers read the configuration
// from each name that is accepted, and with a label of several words.
func TestSoftHSMInstallLoads(t *testing.T) {
	const label = " my dev  token"
	for _, name := range []string{"t.json", "t.JSON", ".json"} {
		t.Run(name, func(t *testing.T) {
			s := newSoftHSMStub(t)
			s.install(SoftHSMInstallCmd{Token: label, OutCfg: s.path(name)})
			cfg, err := cryptoprov.LoadTokenConfig(s.path(name))
			require.NoError(t, err)
			assert.Equal(t, "SoftHSM", cfg.Manufacturer())
			assert.Equal(t, s.path(softHSMModule), cfg.Path())
			assert.Equal(t, label, cfg.TokenLabel())
			assert.Equal(t, s.pin(), cfg.Pin())
		})
	}
}
