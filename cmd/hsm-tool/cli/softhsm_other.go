//go:build !(linux && amd64)

package cli

import "github.com/cockroachdb/errors"

// install fails: softhsm2pqc is built for x86-64 Linux.
func (a *SoftHSMInstallCmd) install(_ *Cli) error {
	return errors.New("SoftHSM can be installed on linux/amd64 only")
}
