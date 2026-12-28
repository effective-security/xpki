package cli

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/cockroachdb/errors"
)

const (
	// softHSMModule and softHSMUtil are the files of softhsm2pqc the command
	// needs, relative to the installation directory.
	softHSMModule    = "lib/softhsm/libsofthsm2.so"
	softHSMUtil      = "bin/softhsm2-util"
	softHSMBuildInfo = "share/doc/softhsm2pqc/BUILD_INFO"

	// softHSMMarker marks a directory this command installed to, the only kind
	// it replaces, and softHSMTokens is the token directory there.
	softHSMMarker = ".xpki-softhsm"
	softHSMTokens = "tokens"

	// softHSMStage is the directory an installation is made in before it
	// replaces an earlier one. The token is created there too, with the
	// configuration softHSMInitConf.
	softHSMStage    = "install.tmp"
	softHSMInitConf = "init.conf"

	softHSMConf    = "softhsm2.conf"
	softHSMPinFile = "pin.txt"
	softHSMShare   = "share"

	// softHSMConfEnv names the configuration a SoftHSM module reads.
	softHSMConfEnv = "SOFTHSM2_CONF"

	// buildInfoLines is how much of softHSMBuildInfo is printed.
	buildInfoLines = 2

	pinBytes = 16
	// soPINPrefix derives the SO PIN from the user PIN.
	soPINPrefix = "so"

	// what the command creates is for this user only
	dirMode  fs.FileMode = 0o700
	fileMode fs.FileMode = 0o600

	executableBits  fs.FileMode = 0o111
	writableByOther fs.FileMode = 0o022
)

// softHSMFiles are the directories of softhsm2pqc that are installed, from
// /usr/local of the image or from the root of a release tarball.
var softHSMFiles = []string{"bin", "lib", "share/doc/softhsm2pqc"}

// softHSMInstalled are the files and directories an installation replaces.
var softHSMInstalled = []string{softHSMConf, softHSMPinFile, softHSMTokens, "bin", "lib", softHSMShare}

// softHSMInstall are the paths of an installation, absolute and without
// symlinks.
type softHSMInstall struct {
	dir    string
	config string
	stage  string
}

// softHSMTokenConfig is the token configuration cryptoprov.LoadTokenConfig
// reads.
type softHSMTokenConfig struct {
	Manufacturer string
	Path         string
	TokenLabel   string
	Pin          string
}

// install installs SoftHSM and creates the token. The flags are checked and
// the paths are absolute (Run).
func (a *SoftHSMInstallCmd) install(ctx *Cli) error {
	source, err := a.openSource(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()

	paths, err := a.prepare()
	if err != nil {
		return err
	}

	// Nothing of an earlier installation is removed until the new one is
	// complete, with a token that the new module created.
	defer func() { _ = os.RemoveAll(paths.stage) }()
	if err := os.RemoveAll(paths.stage); err != nil {
		return errors.Wrapf(err, "unable to remove %s", paths.stage)
	}
	if err := os.Mkdir(paths.stage, dirMode); err != nil {
		return errors.Wrapf(err, "unable to create %s", paths.stage)
	}
	out := ctx.Writer()
	_, _ = fmt.Fprintf(out, "Installing SoftHSM from %s\n", cmp.Or(a.Tarball, a.Image))
	if err := source.extract(paths.stage); err != nil {
		return err
	}
	if output, err := exec.CommandContext(ctx.Context(), filepath.Join(paths.stage, softHSMUtil), "--version").CombinedOutput(); err != nil {
		return errors.Wrapf(errors.Handled(err), "softhsm2pqc does not run on this machine, it needs glibc 2.38 or newer%s", commandOutput(output))
	}

	if err := paths.createToken(ctx.Context(), a.Token); err != nil {
		return err
	}
	// what was not there at the start may be there now
	if err := a.checkExisting(); err != nil {
		return err
	}
	if err := paths.replace(a.Force); err != nil {
		return err
	}
	if info, err := os.ReadFile(filepath.Join(paths.dir, softHSMBuildInfo)); err == nil {
		// the versions of softhsm2pqc and of SoftHSM
		for i, line := range strings.SplitAfter(string(info), "\n") {
			if i < buildInfoLines {
				_, _ = io.WriteString(out, line)
			}
		}
	}
	if err := paths.writeConfig(a.Token, a.Force); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "Token configuration written to %s\nRun with: %s=%s\n",
		paths.config, softHSMConfEnv, filepath.Join(paths.dir, softHSMConf))
	return nil
}

// prepare checks the directory and the configuration file, creates what does
// not exist, and marks the directory as one of this command.
func (a *SoftHSMInstallCmd) prepare() (*softHSMInstall, error) {
	if err := a.checkExisting(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(a.Dir, dirMode); err != nil {
		return nil, errors.Wrapf(err, "unable to create directory %s", a.Dir)
	}
	// it holds a PIN and a library that gets loaded
	if err := os.Chmod(a.Dir, dirMode); err != nil {
		return nil, errors.Wrapf(err, "unable to protect directory %s", a.Dir)
	}
	dir, err := protectedDir(a.Dir)
	if err != nil {
		return nil, err
	}
	if err := checkDirPath(dir); err != nil {
		return nil, err
	}
	// marked now, so that the run after one that fails takes the directory
	if err := markInstallation(dir); err != nil {
		return nil, err
	}

	configDir := filepath.Dir(a.OutCfg)
	if err := os.MkdirAll(configDir, dirMode); err != nil {
		return nil, errors.Wrapf(err, "unable to create directory %s", configDir)
	}
	if configDir, err = protectedDir(configDir); err != nil {
		return nil, err
	}
	config := filepath.Join(configDir, filepath.Base(a.OutCfg))
	if err := checkPlainPath("configuration file", config); err != nil {
		return nil, err
	}
	// again, on the paths without symlinks
	if err := checkConfigPath(dir, config); err != nil {
		return nil, err
	}
	return &softHSMInstall{
		dir:    dir,
		config: config,
		stage:  filepath.Join(dir, softHSMStage),
	}, nil
}

// checkExisting refuses a directory or a configuration file that is not one
// to replace, and without --force a token and a configuration that exist.
func (a *SoftHSMInstallCmd) checkExisting() error {
	if err := checkConfigPath(a.Dir, a.OutCfg); err != nil {
		return err
	}
	info, err := os.Lstat(a.Dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// a new one
	case err != nil:
		return errors.Wrapf(err, "unable to check directory %s", a.Dir)
	case !info.IsDir() || !ownedBy(info, os.Geteuid()):
		return errors.Errorf("not a directory owned by this user: %s", a.Dir)
	default:
		if err := a.checkInstallation(); err != nil {
			return err
		}
	}

	info, err = os.Lstat(a.OutCfg)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return errors.Wrapf(err, "unable to check %s", a.OutCfg)
	case info.IsDir():
		return errors.Errorf("not a file: %s", a.OutCfg)
	case !a.Force:
		return configExists(a.OutCfg)
	}
	return nil
}

// configExists is the error of a configuration file that is kept.
func configExists(path string) error {
	return errors.Errorf("%s exists: use --force to replace it", path)
}

// checkConfigPath refuses a configuration file that is dir or a parent of it,
// or at or under a name in dir that an installation replaces: the file would
// be lost, or take the place of the PIN.
func checkConfigPath(dir, config string) error {
	if rel, err := filepath.Rel(config, dir); err == nil && filepath.IsLocal(rel) {
		return errors.Errorf("invalid configuration file, it is the directory or a parent of it: %s", config)
	}
	rel, err := filepath.Rel(dir, config)
	if err != nil || !filepath.IsLocal(rel) {
		return nil // elsewhere
	}
	name, _, _ := strings.Cut(rel, "/")
	if name == softHSMMarker || name == softHSMStage || slices.Contains(softHSMInstalled, name) {
		return errors.Errorf("invalid configuration file, %s in the directory is used by the installation: %s", name, config)
	}
	return nil
}

// checkInstallation refuses a directory that holds something else, since the
// command removes a bin and a lib there, and without --force one with a token.
func (a *SoftHSMInstallCmd) checkInstallation() error {
	if _, err := isInstallation(a.Dir); err != nil {
		return err
	}
	if a.Force {
		return nil
	}
	tokens, err := os.ReadDir(filepath.Join(a.Dir, softHSMTokens))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.Wrapf(err, "unable to read the tokens of %s", a.Dir)
	}
	if len(tokens) > 0 {
		return errors.Errorf("%s has a token: use --force to erase it and its keys", a.Dir)
	}
	return nil
}

// isInstallation reports whether the directory has the marker of this command.
// It is an error if it has none and is not empty, or if the marker is not one
// that the command can have made: a link to another file is no evidence.
func isInstallation(dir string) (bool, error) {
	info, err := os.Lstat(filepath.Join(dir, softHSMMarker))
	switch {
	case err == nil:
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || !ownedBy(info, os.Geteuid()) || !ok || stat.Nlink != 1 {
			return false, errors.Errorf("%s is not a SoftHSM installation: %s is a link or not a file of this user", dir, softHSMMarker)
		}
		return true, nil
	case !errors.Is(err, fs.ErrNotExist):
		return false, errors.Wrapf(err, "unable to check directory %s", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, errors.Wrapf(err, "unable to read directory %s", dir)
	}
	if len(entries) > 0 {
		return false, errors.Errorf("%s is not a SoftHSM installation: it is not empty and has no %s file", dir, softHSMMarker)
	}
	return false, nil
}

// markInstallation marks an empty directory as one of this command. A marker
// that exists is left as it is. The directory is checked again, since others
// may have been able to write to it until it was protected.
func markInstallation(dir string) error {
	marked, err := isInstallation(dir)
	if err != nil || marked {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, softHSMMarker), os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return errors.WithMessage(err, "unable to mark the directory")
	}
	return errors.WithMessage(f.Close(), "unable to mark the directory")
}

// replace removes the earlier installation and moves the new one into place.
// The configuration goes first and is written last (writeConfig), so that a run
// that fails here leaves none of an unfinished installation. Without force
// there was none, and one that appeared since then is not removed.
func (p *softHSMInstall) replace(force bool) error {
	if force {
		if err := os.Remove(p.config); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return errors.Wrapf(err, "unable to remove %s", p.config)
		}
	}
	for _, name := range softHSMInstalled {
		path := filepath.Join(p.dir, name)
		if err := os.RemoveAll(path); err != nil {
			return errors.Wrapf(err, "unable to remove %s", path)
		}
	}
	for _, name := range softHSMInstalled {
		err := os.Rename(filepath.Join(p.stage, name), filepath.Join(p.dir, name))
		// a softhsm2pqc without its documents has no share
		if err != nil && (name != softHSMShare || !errors.Is(err, fs.ErrNotExist)) {
			return errors.Wrapf(err, "unable to install %s", name)
		}
	}
	return nil
}

// createToken creates the token with a new PIN in the stage, with the SoftHSM
// that is there: a module that can not be loaded fails here, and the earlier
// installation is still in place. A token does not hold the path of its
// directory, so it can be moved. Files are new ones, in a new directory.
func (p *softHSMInstall) createToken(ctx context.Context, label string) error {
	tokens := filepath.Join(p.stage, softHSMTokens)
	if err := os.Mkdir(tokens, dirMode); err != nil {
		return errors.Wrapf(err, "unable to create %s", tokens)
	}
	random := make([]byte, pinBytes)
	if _, err := rand.Read(random); err != nil {
		return errors.WithMessage(err, "unable to generate the PIN")
	}
	pin := hex.EncodeToString(random)
	initConf := filepath.Join(p.stage, softHSMInitConf)
	for path, content := range map[string]string{
		initConf:                               softHSMConfig(tokens),
		filepath.Join(p.stage, softHSMConf):    softHSMConfig(filepath.Join(p.dir, softHSMTokens)),
		filepath.Join(p.stage, softHSMPinFile): pin + "\n",
	} {
		if err := os.WriteFile(path, []byte(content), fileMode); err != nil {
			return errors.Wrapf(err, "unable to write %s", path)
		}
	}

	// softhsm2-util takes a PIN as an argument only, so it shows in the
	// process list of this machine while the token is created
	cmd := exec.CommandContext(ctx, filepath.Join(p.stage, softHSMUtil),
		"--module", filepath.Join(p.stage, softHSMModule),
		"--init-token", "--free",
		"--label", label,
		"--pin", pin,
		"--so-pin", soPINPrefix+pin,
	)
	cmd.Env = append(os.Environ(), softHSMConfEnv+"="+initConf)
	if output, err := cmd.CombinedOutput(); err != nil {
		redacted := bytes.ReplaceAll(output, []byte(pin), []byte("***"))
		return errors.Wrapf(errors.Handled(err), "unable to create the token%s", commandOutput(redacted))
	}
	return nil
}

// softHSMConfig returns a configuration of SoftHSM with the token directory.
func softHSMConfig(tokens string) string {
	return "directories.tokendir = " + tokens +
		"\nobjectstore.backend = file\nobjectstore.umask = 0077\nlog.level = ERROR\n"
}

// writeConfig writes the configuration of the token that is in place. Without
// force it does not replace one, also one that has just appeared.
func (p *softHSMInstall) writeConfig(label string, force bool) error {
	config, err := json.Marshal(softHSMTokenConfig{
		Manufacturer: "SoftHSM",
		Path:         filepath.Join(p.dir, softHSMModule),
		TokenLabel:   label,
		Pin:          "file:" + filepath.Join(p.dir, softHSMPinFile),
	})
	if err != nil {
		return errors.WithMessage(err, "unable to encode the token configuration")
	}
	return publishFile(p.config, append(config, '\n'), force)
}

// commandOutput returns what a command that failed printed, for its error. The
// error of the command itself goes through errors.Handled: kong exits with the
// status of an *exec.ExitError it finds, and a command of hsm-tool that fails
// exits with 1.
func commandOutput(output []byte) string {
	if output = bytes.TrimSpace(output); len(output) > 0 {
		return ": " + string(output)
	}
	return ""
}

// softHSMSource is where softhsm2pqc comes from: a tarball that is open, or
// the image that docker reads.
type softHSMSource struct {
	tarball *os.File
	docker  *exec.Cmd
	image   string
}

// openSource finds the tarball or docker, before anything is changed.
func (a *SoftHSMInstallCmd) openSource(ctx *Cli) (*softHSMSource, error) {
	if a.Tarball != "" {
		f, err := os.Open(a.Tarball)
		if err != nil {
			return nil, errors.WithMessage(err, "unable to open the tarball")
		}
		return &softHSMSource{tarball: f}, nil
	}
	docker, err := exec.LookPath("docker")
	if err != nil {
		return nil, errors.WithMessage(err, "docker is not found, install it or use --tarball with a softhsm2pqc release")
	}
	// The module is loaded into the process that uses it, so the container is
	// not a service to connect to: it runs once, to print its files.
	args := []string{"run", "--rm", "--network", "none", "--quiet", a.Image, "tar", "-C", "/usr/local", "-cf", "-"}
	cmd := exec.CommandContext(ctx.Context(), docker, append(args, softHSMFiles...)...)
	cmd.Stderr = ctx.ErrWriter()
	return &softHSMSource{docker: cmd, image: a.Image}, nil
}

// Close closes the tarball.
func (s *softHSMSource) Close() error {
	if s.tarball == nil {
		return nil
	}
	return s.tarball.Close()
}

// extract unpacks softhsm2pqc into dir.
func (s *softHSMSource) extract(dir string) error {
	if s.tarball != nil {
		name := s.tarball.Name()
		archive, err := gzip.NewReader(s.tarball)
		if err != nil {
			return errors.Wrapf(err, "unable to read %s", name)
		}
		if err := extractSoftHSM(archive, dir); err != nil {
			return errors.WithMessagef(err, "unable to install %s", name)
		}
		// the checksum is at the end, after what the archive reader reads
		_, err = io.Copy(io.Discard, archive)
		return errors.Wrapf(err, "unable to read %s", name)
	}

	stdout, err := s.docker.StdoutPipe()
	if err != nil {
		return errors.WithMessage(err, "unable to run docker")
	}
	if err := s.docker.Start(); err != nil {
		return errors.WithMessage(err, "unable to run docker")
	}
	extractErr := extractSoftHSM(stdout, dir)
	// the end of the archive, so that tar does not fail to write it
	_, _ = io.Copy(io.Discard, stdout)
	// the reason why the archive is not whole
	if err := s.docker.Wait(); err != nil {
		return errors.Wrapf(errors.Handled(err), "unable to copy SoftHSM from the image %s with docker, --tarball installs without it", s.image)
	}
	return errors.WithMessagef(extractErr, "unable to install the image %s", s.image)
}

// protectedDir returns the physical path of a directory, which has no symlink
// left to swap, after checking it and every ancestor: each must be owned by
// this user or root, and not writable by others unless it is sticky, like
// /tmp. Whoever can rename one of them can substitute what it holds, whatever
// the mode of the directory itself is.
func protectedDir(dir string) (string, error) {
	physical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", errors.Wrapf(err, "unable to resolve directory %s", dir)
	}
	for current := physical; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return "", errors.Wrapf(err, "unable to check directory %s", current)
		}
		if !info.IsDir() {
			return "", errors.Errorf("not a directory: %s", current)
		}
		mode := info.Mode()
		shared := mode&writableByOther != 0 && mode&fs.ModeSticky == 0
		if shared || !ownedBy(info, 0, os.Geteuid()) {
			return "", errors.Errorf("other users can replace %s: fix its owner or mode, or choose another location", current)
		}
		if current == filepath.Dir(current) {
			return physical, nil
		}
	}
}

// ownedBy reports whether one of the users owns the file.
func ownedBy(info fs.FileInfo, uids ...int) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && slices.Contains(uids, int(stat.Uid))
}

// publishFile writes a file for this user only, in a directory that others
// may write to if it is sticky, like /tmp. The data goes to a new file that
// gets the name when it is whole: neither a rename nor a link follows a symlink
// that another user put there, or writes into their file. Without replace a name
// that exists is an error, which only a link finds out in one step.
func publishFile(path string, data []byte, replace bool) error {
	// created exclusively and with mode 0600
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return errors.Wrapf(err, "unable to create a file next to %s", path)
	}
	// gone already after a rename
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(data)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return errors.Wrapf(err, "unable to write %s", path)
	}
	if replace {
		return errors.Wrapf(os.Rename(tmp.Name(), path), "unable to write %s", path)
	}
	err = os.Link(tmp.Name(), path)
	if errors.Is(err, fs.ErrExist) {
		return configExists(path)
	}
	return errors.Wrapf(err, "unable to write %s", path)
}

// extractSoftHSM unpacks softHSMFiles from a tar archive into dir and checks
// that SoftHSM is there. Other files of the archive are skipped. Links are
// not in softhsm2pqc and are refused, and so is a path outside dir.
func extractSoftHSM(r io.Reader, dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errors.Wrapf(err, "unable to open directory %s", dir)
	}
	defer func() { _ = root.Close() }()

	archive := tar.NewReader(r)
	for {
		hdr, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return errors.WithMessage(err, "unable to read the archive")
		}
		if !filepath.IsLocal(hdr.Name) {
			return errors.Errorf("invalid path in the archive: %s", hdr.Name)
		}
		name := filepath.Clean(hdr.Name)
		if !slices.ContainsFunc(softHSMFiles, func(prefix string) bool {
			return name == prefix || strings.HasPrefix(name, prefix+"/")
		}) {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			err = root.MkdirAll(name, dirMode)
		case tar.TypeReg:
			err = extractFile(root, name, hdr.FileInfo().Mode(), archive)
		default:
			return errors.Errorf("not a file or a directory in the archive: %s", hdr.Name)
		}
		if err != nil {
			return errors.Wrapf(err, "unable to extract %s", hdr.Name)
		}
	}

	for _, name := range []string{softHSMModule, softHSMUtil} {
		if info, err := root.Lstat(name); err != nil || !info.Mode().IsRegular() {
			return errors.Errorf("softhsm2pqc has no %s", name)
		}
	}
	return nil
}

// extractFile writes one file of an archive, executable for this user if it is
// executable in the archive.
func extractFile(root *os.Root, name string, mode fs.FileMode, r io.Reader) error {
	if err := root.MkdirAll(filepath.Dir(name), dirMode); err != nil {
		return err
	}
	perm := fileMode
	if mode&executableBits != 0 {
		perm = dirMode
	}
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}
