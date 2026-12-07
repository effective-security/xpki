#!/bin/bash
set -euo pipefail
# Restrict new PIN, token and configuration files even under a permissive umask.
umask 077

# Provisions the SoftHSM token of the PKCS#11 tests (crypto11, cryptoprov, csr)
# from softhsm2pqc, a build of SoftHSM v2 with ML-DSA, ML-KEM and SLH-DSA
# (https://github.com/effective-security/softhsm2pqc). The version is the image
# of the `softhsm` service in docker-compose.yml.
#
# A PKCS#11 module is loaded into the process that uses it, so the container is
# not a service to connect to: this script copies the module and softhsm2-util
# out of the image into the fixture directory and creates the token there, on
# this machine, which has to be x86-64 Linux with glibc 2.38 or newer. The
# fixture has its own softhsm2.conf and token directory, apart from those of a
# SoftHSM the distribution installed. It holds a PIN and a module that gets
# loaded, so it lives under HOME by default, not the shared /tmp.

FIXTURE_DIR_DEFAULT=.xpki/softhsm2pqc
CONFIG_NAME_DEFAULT=token.json
TOKEN_LABEL_DEFAULT=xpki_unittest
# PKCS#11 pads a token label to 32 characters.
TOKEN_LABEL_MAX=32
COMPOSE_SERVICE=softhsm
# What is copied from /usr/local of the image.
IMAGE_FILES=(bin lib share/doc/softhsm2pqc)
# What a run installs in the fixture directory, and the next run replaces.
INSTALLED=(bin lib share)
# Marks a directory this script created, the only kind it empties.
MARKER=.xpki-softhsm

usage() {
    cat <<'USAGE'
Usage: config-softhsm.sh [options]
  -d, --dir DIR        Fixture directory (default: ~/.xpki/softhsm2pqc)
  -s, --slot LABEL     Token label (default: xpki_unittest)
  -o, --out-cfg FILE   Token JSON configuration (default: DIR/token.json)
  -t, --tarball FILE   Install SoftHSM from a softhsm2pqc release tarball
                       (otherwise from the image of the softhsm service in
                       docker-compose.yml, which needs Docker)
  -h, --help           Show this help
SoftHSM is installed anew and the token is created anew, erasing the previous
one. Set SOFTHSM2_CONF to DIR/softhsm2.conf for the process that loads the
module. PINs are never printed.
DIR must be empty or a directory of an earlier run. A location other users can
replace is refused: every directory on the way to DIR and FILE must be owned by
this user or root, and not writable by group or others unless sticky, like /tmp.
USAGE
}

script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
# die, require_tool, absolute, protected_dir, require_plain_path, publish_file
. "$script_dir/fixture-lib.sh"

DIR=$HOME/$FIXTURE_DIR_DEFAULT
LABEL=$TOKEN_LABEL_DEFAULT
CONFIG_FILE=
TARBALL=

while [[ $# -gt 0 ]]; do
    case "$1" in
        -d|--dir|-s|--slot|-o|--out-cfg|-t|--tarball)
            [[ $# -ge 2 && "$2" != --* ]] || die "$1 requires a value"
            case "$1" in
                -d|--dir) DIR=$2 ;;
                -s|--slot) LABEL=$2 ;;
                -o|--out-cfg) CONFIG_FILE=$2 ;;
                -t|--tarball) TARBALL=$2 ;;
            esac
            shift 2
            ;;
        -h|--help) usage; exit 0 ;;
        *) die "invalid argument $1: use --help to see the options" ;;
    esac
done

[[ -n "$LABEL" && ${#LABEL} -le $TOKEN_LABEL_MAX ]] \
    || die "invalid token label, 1 to $TOKEN_LABEL_MAX characters are expected: $LABEL"
# the label is written to JSON as it is
require_plain_path 'token label' "$LABEL"
DIR=$(absolute "$DIR")
CONFIG_FILE=$(absolute "${CONFIG_FILE:-$DIR/$CONFIG_NAME_DEFAULT}")
if [[ -n "$TARBALL" ]]; then
    TARBALL=$(absolute "$TARBALL")
    [[ -f "$TARBALL" ]] || die "tarball not found: $TARBALL"
else
    require_tool docker
fi
require_tool tar
require_tool openssl
require_tool mktemp

mkdir -p -- "$DIR"
# The directory holds a PIN and binaries that get run: it has to be this user's
# own and closed to the others, and so does everything on the way to it.
[[ -d "$DIR" && ! -L "$DIR" && -O "$DIR" ]] || die "not a directory owned by this user: $DIR"
# This script removes what it installed before, so it takes no directory that
# holds something else: DIR could be HOME, with a bin and a lib of its own.
# Checked before this run creates anything in DIR, such as the directory of a
# configuration that goes under it.
if [[ ! -e "$DIR/$MARKER" ]]; then
    shopt -s nullglob dotglob
    entries=("$DIR"/*)
    shopt -u nullglob dotglob
    [[ ${#entries[@]} -eq 0 ]] \
        || die "not a SoftHSM fixture directory: $DIR is not empty and has no $MARKER file"
fi
chmod 700 -- "$DIR"
DIR=$(protected_dir "$DIR")
require_plain_path 'fixture directory' "$DIR"
# Marked now, so the run after one that stops below finds its directory again.
: > "$DIR/$MARKER"
config_dir=$(dirname -- "$CONFIG_FILE")
mkdir -p -- "$config_dir"
config_dir=$(protected_dir "$config_dir")
CONFIG_FILE=$config_dir/$(basename -- "$CONFIG_FILE")
require_plain_path 'configuration file' "$CONFIG_FILE"

MODULE="$DIR/lib/softhsm/libsofthsm2.so"
SOFTHSM_UTIL="$DIR/bin/softhsm2-util"
BUILD_INFO="$DIR/share/doc/softhsm2pqc/BUILD_INFO"
TOKEN_DIR="$DIR/tokens"
PIN_FILE="$DIR/pin.txt"
STAGE_DIR="$DIR/install.tmp"
export SOFTHSM2_CONF="$DIR/softhsm2.conf"

# Removed, not truncated: a file left behind keeps its mode, and a symlink would
# send the PIN elsewhere. The configuration goes first and is written last, so
# a run that fails leaves none that names a fixture it did not finish.
rm -f -- "$CONFIG_FILE" "$PIN_FILE" "$SOFTHSM2_CONF"
rm -rf -- "$STAGE_DIR" "$TOKEN_DIR"

# Through a temporary name, so an interrupted copy is not used later.
mkdir -- "$STAGE_DIR"
if [[ -n "$TARBALL" ]]; then
    printf 'Installing SoftHSM from %s\n' "$TARBALL"
    tar -xzf "$TARBALL" -C "$STAGE_DIR"
else
    printf 'Installing SoftHSM from the image of the %s service in docker-compose.yml\n' "$COMPOSE_SERVICE"
    # --no-TTY: the archive is the standard output of the container, which
    # reads nothing
    docker compose -f "$script_dir/../docker-compose.yml" run --rm --no-TTY --quiet-pull \
        "$COMPOSE_SERVICE" tar -C /usr/local -cf - "${IMAGE_FILES[@]}" < /dev/null \
        | tar -xf - -C "$STAGE_DIR"
fi
for file in lib/softhsm/libsofthsm2.so bin/softhsm2-util; do
    [[ -f "$STAGE_DIR/$file" && ! -L "$STAGE_DIR/$file" ]] || die "softhsm2pqc has no $file"
done
for name in "${INSTALLED[@]}"; do
    rm -rf -- "${DIR:?}/$name"
    if [[ -e "$STAGE_DIR/$name" ]]; then mv -- "$STAGE_DIR/$name" "$DIR/$name"; fi
done
rm -rf -- "$STAGE_DIR"

"$SOFTHSM_UTIL" --version >/dev/null \
    || die "softhsm2pqc does not run on this machine: it needs x86-64 Linux with glibc 2.38 or newer"
if [[ -f "$BUILD_INFO" ]]; then head -n 2 -- "$BUILD_INFO"; fi

mkdir -- "$TOKEN_DIR"
printf 'directories.tokendir = %s\nobjectstore.backend = file\nobjectstore.umask = 0077\nlog.level = ERROR\n' \
    "$TOKEN_DIR" > "$SOFTHSM2_CONF"

openssl rand -hex 16 > "$PIN_FILE"
[[ -s "$PIN_FILE" ]] || die 'PIN generation returned an empty value'
pin=$(<"$PIN_FILE")
# softhsm2-util takes a PIN as an argument only, so it shows in the process
# list of this machine while the token is created.
"$SOFTHSM_UTIL" --module "$MODULE" --init-token --free --label "$LABEL" \
    --pin "$pin" --so-pin "so$pin"

# Its directory may be shared with other users, unlike DIR: see publish_file.
printf -v config '{"Manufacturer":"SoftHSM","Path":"%s","TokenLabel":"%s","Pin":"file:%s"}' \
    "$MODULE" "$LABEL" "$PIN_FILE"
publish_file "$CONFIG_FILE" "$config"
printf 'Token configuration written to %s\n' "$CONFIG_FILE"
printf 'Run with: SOFTHSM2_CONF=%s\n' "$SOFTHSM2_CONF"
