package cli

import (
	"cmp"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/alecthomas/kong"
	"github.com/cockroachdb/errors"
)

const (
	// defaultSoftHSMImage is the image SoftHSM is installed from without
	// --image or --tarball. It is the image of the softhsm service in
	// docker-compose.yml, the version this module is tested with. A test
	// compares it with that file and with the help of --image.
	defaultSoftHSMImage = "effectivesecurity/softhsm2pqc:0.1.6"

	// softHSMConfigName is the name of the token configuration in the
	// installation directory without --out-cfg.
	softHSMConfigName = "token.json"

	// softHSMConfigExt is the extension of a token configuration in JSON, by
	// which cryptoprov.LoadTokenConfig selects the format in any case.
	softHSMConfigExt = ".json"

	// maxTokenLabel is the size of a PKCS#11 token label in bytes, and
	// tokenLabelPad fills the rest of it, so a label can not end in one.
	maxTokenLabel = 32
	tokenLabelPad = " "
)

// SoftHSMCmd is the parent of the SoftHSM commands.
type SoftHSMCmd struct {
	Install SoftHSMInstallCmd `cmd:"" help:"install SoftHSM with post-quantum algorithms and create a token, for development and tests"`
}

// SoftHSMInstallCmd installs softhsm2pqc, a build of SoftHSM with ML-DSA
// (https://github.com/effective-security/softhsm2pqc), in a directory of the
// user, creates a token there, and writes the token configuration that --cfg
// and cryptoprov.Load take. It loads no provider, so it needs no --cfg.
//
// The design is in Documentation/design/softhsm-install.md.
type SoftHSMInstallCmd struct {
	Dir     string `help:"directory to install to: a new or an empty one, or that of an earlier installation" required:""`
	Token   string `help:"label of the token to create" required:""`
	OutCfg  string `help:"file to write the token configuration to, a .json one (default: token.json in the directory)"`
	Image   string `help:"softhsm2pqc image to install from, with Docker (default: effectivesecurity/softhsm2pqc:0.1.6)" xor:"source"`
	Tarball string `help:"softhsm2pqc release tarball to install from, without Docker" xor:"source"`
	Force   bool   `help:"replace the token, erasing its keys, and the token configuration if they exist"`
}

// Run the command
func (a *SoftHSMInstallCmd) Run(ctx *Cli) error {
	if a.Token == "" || len(a.Token) > maxTokenLabel || !isPlain(a.Token) || strings.HasSuffix(a.Token, tokenLabelPad) {
		return errors.Errorf("invalid token label, 1 to %d bytes of UTF-8 without quotes, backslashes, control characters or a space at the end are expected: %q",
			maxTokenLabel, a.Token)
	}
	// an unset variable of a script, which must not name the working directory
	if a.Dir == "" {
		return errors.New("empty --dir")
	}
	req := *a
	req.Dir = absolutePath(a.Dir)
	req.OutCfg = absolutePath(cmp.Or(a.OutCfg, filepath.Join(req.Dir, softHSMConfigName)))
	req.Image = cmp.Or(a.Image, defaultSoftHSMImage)
	if a.Tarball != "" {
		req.Tarball = absolutePath(a.Tarball)
	}
	if err := checkDirPath(req.Dir); err != nil {
		return err
	}
	if err := checkPlainPath("configuration file", req.OutCfg); err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Ext(req.OutCfg), softHSMConfigExt) {
		return errors.Errorf("invalid configuration file, a name that ends in %s is expected: %s", softHSMConfigExt, req.OutCfg)
	}
	return req.install(ctx)
}

// absolutePath returns the path with ~ expanded, since the module is loaded from
// other directories. It is clean: the system resolves a ".." after a symlink in
// another way than filepath.Join and Dir do, and the path that is checked has to
// be the one that is replaced.
func absolutePath(path string) string {
	return filepath.Clean(kong.ExpandPath(path))
}

// isPlain reports whether s has no character that would break the
// configuration files the command writes (softhsm2.conf and JSON).
func isPlain(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsAny(s, "\"\\") && !strings.ContainsFunc(s, unicode.IsControl)
}

// checkPlainPath returns an error naming what path is for, unless it isPlain.
func checkPlainPath(name, path string) error {
	if !isPlain(path) {
		return errors.Errorf("invalid %s, quotes, backslashes and control characters are not supported: %q", name, path)
	}
	return nil
}

// checkDirPath returns an error unless softhsm2.conf can name the directory:
// SoftHSM cuts the value at a number or an equals sign (seen with softhsm2pqc
// 0.1.6), and would look for the tokens in another directory.
func checkDirPath(dir string) error {
	if strings.ContainsAny(dir, "#=") {
		return errors.Errorf("invalid directory, # and = are not supported: %q", dir)
	}
	return checkPlainPath("directory", dir)
}
