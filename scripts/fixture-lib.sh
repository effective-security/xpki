# Functions of config-kryoptic.sh, which sources this file. It provisions a test
# fixture that holds a PIN and a PKCS#11 module that gets loaded, so it refuses a
# location another user can replace, and publishes its configuration so that
# another user cannot redirect it. `hsm-tool softhsm install` has the same checks
# in Go (cmd/hsm-tool/cli/softhsm_linux_amd64.go).

die() { printf '%s\n' "$*" >&2; exit 1; }
require_tool() { command -v "$1" >/dev/null || die "Please install $1"; }

# The configuration is read from other directories, so its paths are absolute.
absolute() {
    case "$1" in
        /*) printf '%s' "$1" ;;
        *) printf '%s/%s' "$PWD" "$1" ;;
    esac
}

# protected_dir prints the physical path of the directory $1, which has no
# symlink left to swap, after checking it and every ancestor. Whoever can rename
# one of them can substitute what it holds, whatever the fixture's own owner and
# mode say. Assign its output on its own line, for set -e to see a refusal.
protected_dir() {
    local physical dir
    physical=$(cd -- "$1" && pwd -P) || die "not a directory: $1"
    dir=$physical
    while :; do
        [[ -n $(find "$dir" -maxdepth 0 \( -user 0 -o -user "$UID" \) \
            \( \( ! -perm -020 ! -perm -002 \) -o -perm -1000 \)) ]] \
            || die "other users can replace $dir: fix its owner or mode, or choose another location"
        [[ "$dir" != / ]] || break
        dir=$(dirname -- "$dir")
    done
    printf '%s' "$physical"
}

# A quote, backslash or control character would break the configuration files
# the scripts write (TOML, JSON, softhsm2.conf).
require_plain_path() {
    [[ "$2" != *[\"\\[:cntrl:]]* ]] || die "invalid $1: $2"
}

# publish_file FILE LINE writes LINE to FILE, whose directory may be one that
# other users write to, sticky like /tmp. Whoever does can put a symlink or a
# file of their own at the name of FILE once this script has removed it, and a
# redirection to FILE would then write through the symlink or into their file.
# So the line goes to a new file (mktemp creates it exclusively, mode 0600)
# that is renamed onto FILE: a rename follows no symlink, replaces an entry
# of this user, and in a sticky directory is refused for one of another user.
# The scripts publish the configuration that names the module to load this way.
publish_file() {
    local file=$1 tmp
    tmp=$(mktemp -- "$(dirname -- "$file")/.$(basename -- "$file").XXXXXX") \
        || die "unable to create a file next to $file"
    # -T: FILE is the name to replace, also when it is a symlink to a
    # directory, which mv would otherwise move the new file into
    if ! { printf '%s\n' "$2" > "$tmp" && mv -f -T -- "$tmp" "$file"; }; then
        rm -f -- "$tmp"
        die "unable to write $file"
    fi
}
