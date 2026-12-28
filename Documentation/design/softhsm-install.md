# Installing SoftHSM with hsm-tool

Status: implemented in v2.1 (`cmd/hsm-tool/cli/softhsm.go` and
`softhsm_linux_amd64.go`), designed on 2026-12-27.

## Purpose

A repository that uses this module, trustyca first, needs a SoftHSM token for
its local stack and its tests. `scripts/config-softhsm.sh` made one, but a
client had the script in its module cache only, where Go keeps no execute
permission (checked on v2.1.350, 2026-12-27). Clients install `hsm-tool`
already, so the tool does it:

```sh
hsm-tool softhsm install --dir ~/.trustyca/softhsm --token trustyca_dev \
    [--image effectivesecurity/softhsm2pqc:0.1.6 | --tarball FILE] \
    [--out-cfg FILE] [--force]
```

## Approaches

| Approach | Trade-off | |
| -------- | --------- | - |
| A command written in Go that replaces the script | One implementation; a client needs neither `openssl` nor `tar`. The checks of the script and their tests are ported | Chosen by Denis, 2026-12-27 |
| A command that embeds the script | Less work, but a public tool then depends on bash and GNU tools | No |
| The script with `--compose-file` | The smallest change, but a client has to find the script in the module cache | No |

## Behavior

- `--dir` and `--token` are required, so that two repositories do not share a
  token by accident. `--out-cfg` defaults to `token.json` in `--dir`.
- `--image` is the pin of the caller. The default is the image of the
  `softhsm` service of `docker-compose.yml`, and a test compares the two.
  `--tarball` installs from a release tarball of softhsm2pqc without Docker.
  The two flags exclude each other.
- Without `--force`, a directory that has a token is refused, and so is a
  configuration file that exists: an application may keep keys in the token.
  With `--force` both are replaced and the keys are lost. Both are checked again
  when the new installation is ready, and the configuration is then published
  with a hard link, which fails if the name exists: a file that appears while the
  command runs is kept too.
- A directory that is not empty and has no `.xpki-softhsm` file is refused
  with `--force` too: the command did not make it. The file must be a regular
  one of this user without other links, and one that exists is not written to.
- `--out-cfg` can not be the directory, a parent of it, or a name in it that an
  installation replaces (`bin`, `tokens`, `pin.txt` and so on): the file would
  be lost, or take the place of the PIN.
- `--out-cfg` has to end in `.json`, in any case: the providers select the
  format by the extension, and the command writes JSON.
- A label can not end in a space. PKCS#11 pads labels with spaces, so it would be
  read without them and the token not found.
- SoftHSM is fetched and unpacked, and creates the new token, in
  `install.tmp` of the directory before anything is removed. A pull that fails
  and a module that does not load leave the earlier token as it was; the script
  removed it first. The token is then moved with the rest: SoftHSM keeps no path
  in it (checked with softhsm2pqc 0.1.6).
- From then on the configuration is removed first and written last, so a run
  that fails leaves none for an unfinished installation.
- Paths are made absolute and clean before they are checked, so that a `..`
  after a symlink does not hide a token from the check. The directory can have no
  `#` or `=`, where SoftHSM cuts the path in `softhsm2.conf`.
- The other rules of the script stay: no directory on the way to `--dir` or
  `--out-cfg` may be replaceable by another user, files are `0600` and
  directories `0700`, the configuration gets its name when it is whole, and the PIN is
  never printed. `softhsm2-util` takes the PIN as an argument, so it shows in
  the process list while the token is created.
- The command prints the version, the path of the configuration and the
  `SOFTHSM2_CONF` that a process loading the module needs.
- softhsm2pqc is built for x86-64 Linux with glibc 2.38 or newer. Another
  platform gets an error.

## Changes elsewhere

- `--cfg` was required by the parser for every command. It is now required by
  the commands that load a provider, which fail with `use --cfg flag to specify
  PKCS11 config file` and exit status 1; the parser failed with `missing flags:
  --cfg=STRING` and 80.
- `make hsmconfig` runs the command with `--force` and the paths it had.
  `config-softhsm.sh` and its test are removed. `fixture-lib.sh` stays, for
  `config-kryoptic.sh`.

## Not included

- Kryoptic, which is built from source and only by this repository.
- Downloading a release tarball: the caller does.
- Installing into a container. The configuration has absolute paths, so a
  volume with the directory has to be mounted at the same path.

## For a client

`hsm-tool@latest` may be newer than the module of the client. The version of
its `go.mod` is installed with:

```sh
go install github.com/effective-security/xpki/v2/cmd/hsm-tool@$(go list -m -f '{{.Version}}' github.com/effective-security/xpki/v2)
```
