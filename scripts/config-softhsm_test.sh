#!/bin/bash
# Isolated checks of config-softhsm.sh with stub tools: no Docker, SoftHSM or
# network is needed. A stub docker serves a stub softhsm2pqc, and the stubs
# record their arguments.
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(cd -- "$script_dir/.." && pwd)
script=$script_dir/config-softhsm.sh
# Under /tmp and not TMPDIR, which may be one the script refuses to use. The
# physical path, because the script reports paths without symlinks.
test_dir=$(cd -- "$(mktemp -d /tmp/config-softhsm-test.XXXXXX)" && pwd -P)
trap 'rm -rf -- "$test_dir"' EXIT
export CALLS="$test_dir/calls"
# what the stub docker serves as /usr/local of the image
export STUB_IMAGE="$test_dir/image"
stub_pin=0123456789abcdef0123456789abcdef

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
private() { [[ -n $(find "$1" -maxdepth 0 -perm "$2") ]]; }

mkdir -p "$test_dir/bin" "$STUB_IMAGE/bin" "$STUB_IMAGE/lib/softhsm" "$STUB_IMAGE/share/doc/softhsm2pqc"
: > "$STUB_IMAGE/lib/softhsm/libsofthsm2.so"
printf 'softhsm2pqc v0.0.0\nSoftHSM:  stub\nOpenSSL:  stub\n' > "$STUB_IMAGE/share/doc/softhsm2pqc/BUILD_INFO"

cat > "$test_dir/bin/docker" <<'STUB'
#!/bin/bash
printf 'docker %s\n' "$*" >> "$CALLS"
[[ -z "${STUB_DOCKER_FAIL:-}" ]] || exit 7
# docker compose -f FILE run ... SERVICE tar -C /usr/local -cf - MEMBER...
while [[ $# -gt 0 && "$1" != /usr/local ]]; do shift; done
shift 3
exec tar -C "$STUB_IMAGE" -cf - "$@"
STUB
cat > "$test_dir/bin/openssl" <<STUB
#!/bin/bash
printf 'openssl %s\n' "\$*" >> "\$CALLS"
printf '$stub_pin\n'
STUB
# the softhsm2-util of the image: it records the configuration it was given,
# its token is a file in the token directory of that configuration, and it
# runs STUB_UTIL_HOOK, the last moment before the script writes the token JSON
cat > "$STUB_IMAGE/bin/softhsm2-util" <<'STUB'
#!/bin/bash
printf 'softhsm2-util %s\n' "$*" >> "$CALLS"
case " $* " in
    *' --version '*)
        [[ "${STUB_UTIL_FAIL:-}" != version ]] || exit 7
        printf '2.7.0\n'
        ;;
    *' --init-token '*)
        [[ "${STUB_UTIL_FAIL:-}" != init ]] || exit 7
        printf 'conf %s\n' "${SOFTHSM2_CONF:-}" >> "$CALLS"
        token_dir=$(sed -n 's/^directories\.tokendir = //p' "$SOFTHSM2_CONF")
        : > "$token_dir/token"
        # what another user does while the fixture is installed
        if [[ -n "${STUB_UTIL_HOOK:-}" ]]; then eval "$STUB_UTIL_HOOK"; fi
        ;;
esac
STUB
chmod +x "$test_dir/bin/docker" "$test_dir/bin/openssl" "$STUB_IMAGE/bin/softhsm2-util"
export PATH="$test_dir/bin:$PATH"

# the service the script runs is the one docker-compose.yml defines
grep -qE '^  softhsm:$' "$repo_root/docker-compose.yml" || fail 'docker-compose.yml has no softhsm service'

# from the image: SoftHSM is installed, the token is created, the files are private
fixture="$test_dir/from image"
out=$("$script" --dir "$fixture" --out-cfg "$fixture/token.json")
grep -qF "docker compose -f $script_dir/../docker-compose.yml run --rm --no-TTY --quiet-pull softhsm tar -C /usr/local -cf - bin lib share/doc/softhsm2pqc" "$CALLS" \
    || fail 'the image was not asked for the files'
[[ -x "$fixture/bin/softhsm2-util" && -f "$fixture/lib/softhsm/libsofthsm2.so" ]] || fail 'SoftHSM was not installed'
[[ ! -e "$fixture/install.tmp" ]] || fail 'the staging directory was left behind'
grep -qF "softhsm2-util --module $fixture/lib/softhsm/libsofthsm2.so --init-token --free --label xpki_unittest --pin $stub_pin --so-pin so$stub_pin" "$CALLS" \
    || fail 'the token was not initialized'
grep -qFx "conf $fixture/softhsm2.conf" "$CALLS" || fail 'softhsm2-util did not get the fixture configuration'
grep -qFx "directories.tokendir = $fixture/tokens" "$fixture/softhsm2.conf" || fail 'softhsm2.conf has no token directory'
[[ -e "$fixture/tokens/token" ]] || fail 'the token is not in the fixture'
[[ $(cat "$fixture/pin.txt") == "$stub_pin" ]] || fail 'the PIN was not saved'
expected='{"Manufacturer":"SoftHSM","Path":"'$fixture'/lib/softhsm/libsofthsm2.so","TokenLabel":"xpki_unittest","Pin":"file:'$fixture'/pin.txt"}'
[[ $(cat "$fixture/token.json") == "$expected" ]] || fail "unexpected configuration: $(cat "$fixture/token.json")"
for file in pin.txt softhsm2.conf token.json; do
    private "$fixture/$file" 600 || fail "$file is not private"
done
private "$fixture" 700 || fail 'the fixture directory is not private'
private "$fixture/tokens" 700 || fail 'the token directory is not private'
case "$out" in *"$stub_pin"*) fail 'the PIN was printed' ;; esac
case "$out" in *'softhsm2pqc v0.0.0'*) ;; *) fail 'the installed version was not reported' ;; esac
case "$out" in *"SOFTHSM2_CONF=$fixture/softhsm2.conf"*) ;; *) fail 'SOFTHSM2_CONF was not reported' ;; esac

# a second run installs anew, replaces the token, and repairs what a
# permissive run left
: > "$fixture/bin/stale"
: > "$fixture/tokens/old-token"
rm "$fixture/tokens/token"
chmod 755 "$fixture"
chmod 644 "$fixture/pin.txt" "$fixture/softhsm2.conf" "$fixture/token.json"
"$script" --dir "$fixture" --out-cfg "$fixture/token.json" >/dev/null
[[ ! -e "$fixture/bin/stale" ]] || fail 'the old installation was kept'
[[ ! -e "$fixture/tokens/old-token" ]] || fail 'the old token was kept'
[[ -e "$fixture/tokens/token" ]] || fail 'the token was not created again'
private "$fixture" 700 || fail 'the directory mode was not repaired'
for file in pin.txt softhsm2.conf token.json; do
    private "$fixture/$file" 600 || fail "the $file mode was not repaired"
done

# a symlink does not send the PIN elsewhere
target="$test_dir/world-readable"
: > "$target"
chmod 644 "$target"
rm -f "$fixture/pin.txt"
ln -s "$target" "$fixture/pin.txt"
"$script" --dir "$fixture" --out-cfg "$fixture/token.json" >/dev/null
[[ ! -s "$target" ]] || fail 'the PIN followed a symlink'
[[ ! -L "$fixture/pin.txt" ]] || fail 'the PIN file is still a symlink'

# The configuration can have a directory of its own under the fixture, on the
# first run too: the script creates it after it found the fixture empty. A
# run that stops next leaves a fixture directory the following run takes.
fixture="$test_dir/nested"
if "$script" --dir "$fixture" --out-cfg "$fixture/config/quote\"d.json" >/dev/null 2>&1; then
    fail 'an invalid configuration name must fail'
fi
[[ -d "$fixture/config" ]] || fail 'the directory of the configuration was not created'
"$script" --dir "$fixture" --out-cfg "$fixture/config/token.json" >/dev/null \
    || fail 'a configuration under the fixture directory was refused'
grep -qF "\"Path\":\"$fixture/lib/softhsm/libsofthsm2.so\"" "$fixture/config/token.json" \
    || fail 'the configuration under the fixture directory was not written'

# Another user of the directory of the configuration, which can be a sticky
# one like /tmp, does not redirect it: what is put at its name while the
# fixture is installed is replaced, not followed or written into. The stub
# softhsm2-util does the putting.
fixture="$test_dir/redirected"
shared="$test_dir/out"
victim="$test_dir/victim"
mkdir -m 1777 "$shared"
mkdir "$victim.d"
printf 'keep\n' > "$victim"
expected='{"Manufacturer":"SoftHSM","Path":"'$fixture'/lib/softhsm/libsofthsm2.so","TokenLabel":"xpki_unittest","Pin":"file:'$fixture'/pin.txt"}'
# published CASE: the configuration is this run's own private file
published() {
    [[ -f "$shared/token.json" && ! -L "$shared/token.json" ]] || fail "$1: the configuration is not a file of its own"
    [[ $(cat "$shared/token.json") == "$expected" ]] || fail "$1: unexpected configuration: $(cat "$shared/token.json")"
    private "$shared/token.json" 600 || fail "$1: the configuration is not private"
    [[ -z $(find "$shared" -name '.token.json.*') ]] || fail "$1: a temporary file was left"
}
STUB_UTIL_HOOK="ln -s '$victim' '$shared/token.json'" \
    "$script" --dir "$fixture" --out-cfg "$shared/token.json" >/dev/null || fail 'a symlink to a file stopped the run'
published 'a symlink to a file'
[[ $(cat "$victim") == keep ]] || fail 'the configuration was written through a symlink'
STUB_UTIL_HOOK="ln -s '$victim.d' '$shared/token.json'" \
    "$script" --dir "$fixture" --out-cfg "$shared/token.json" >/dev/null || fail 'a symlink to a directory stopped the run'
published 'a symlink to a directory'
[[ -z $(find "$victim.d" -mindepth 1) ]] || fail 'the configuration was moved through a symlink'
STUB_UTIL_HOOK="printf 'theirs\n' > '$shared/token.json'; chmod 666 '$shared/token.json'" \
    "$script" --dir "$fixture" --out-cfg "$shared/token.json" >/dev/null || fail 'a file at the name stopped the run'
published 'a writable file'
# a name that cannot be replaced fails the run, and leaves nothing behind
if out=$(STUB_UTIL_HOOK="mkdir '$shared/token.json'" \
    "$script" --dir "$fixture" --out-cfg "$shared/token.json" 2>&1); then
    fail 'a directory at the name of the configuration must fail'
fi
case "$out" in *"unable to write $shared/token.json"*) ;; *) fail "the configuration was not named: $out" ;; esac
[[ -z $(find "$shared" -name '.token.json.*') ]] || fail 'a temporary file was left after a failure'
rmdir "$shared/token.json"

# relative paths are made absolute, since the module is loaded from elsewhere
(
    cd "$test_dir"
    "$script" --dir relative --out-cfg relative/token.json --slot other_label >/dev/null
)
expected='{"Manufacturer":"SoftHSM","Path":"'$test_dir'/relative/lib/softhsm/libsofthsm2.so","TokenLabel":"other_label","Pin":"file:'$test_dir'/relative/pin.txt"}'
[[ $(cat "$test_dir/relative/token.json") == "$expected" ]] || fail 'the paths are relative, or the label is not the given one'
grep -qFx "directories.tokendir = $test_dir/relative/tokens" "$test_dir/relative/softhsm2.conf" || fail 'the token directory is relative'

# from a release tarball: Docker is not asked, and only bin, lib and share of
# the tarball are installed
tarball="$test_dir/softhsm2pqc-0.0.0-linux-amd64.tar.gz"
mkdir -p "$test_dir/release/etc" "$test_dir/release/var/lib/softhsm/tokens"
cp -R "$STUB_IMAGE/bin" "$STUB_IMAGE/lib" "$STUB_IMAGE/share" "$test_dir/release/"
: > "$test_dir/release/etc/softhsm2.conf"
tar -C "$test_dir/release" -czf "$tarball" bin lib share etc var
: > "$CALLS"
fixture="$test_dir/from tarball"
"$script" --tarball "$tarball" --dir "$fixture" --out-cfg "$fixture/token.json" >/dev/null
if grep -q '^docker ' "$CALLS"; then fail '--tarball must not ask Docker'; fi
[[ -x "$fixture/bin/softhsm2-util" && -f "$fixture/lib/softhsm/libsofthsm2.so" ]] || fail 'the tarball was not installed'
[[ ! -e "$fixture/etc" && ! -e "$fixture/var" ]] || fail 'the configuration of the tarball was installed'
grep -qF "\"Path\":\"$fixture/lib/softhsm/libsofthsm2.so\"" "$fixture/token.json" || fail 'the JSON has no module'
# without Docker on the machine
mkdir "$test_dir/no-docker"
for tool in bash tar gzip openssl; do ln -s "$(command -v "$tool")" "$test_dir/no-docker/$tool"; done
for tool in cat chmod dirname basename find head mkdir mktemp mv rm sed; do
    ln -s "$(command -v "$tool")" "$test_dir/no-docker/$tool"
done
fixture="$test_dir/no docker"
PATH="$test_dir/no-docker" "$script" --tarball "$tarball" --dir "$fixture" >/dev/null
[[ -e "$fixture/token.json" ]] || fail '--tarball needs Docker'
out=$(PATH="$test_dir/no-docker" "$script" --dir "$test_dir/needs-docker" 2>&1) && fail 'the image needs Docker'
case "$out" in *'Please install docker'*) ;; *) fail "Docker was not named: $out" ;; esac

# the default location is per user, not the shared /tmp, and the configuration
# is written next to the token
home="$test_dir/home"
mkdir -m 700 "$home"
HOME=$home "$script" >/dev/null
default_dir="$home/.xpki/softhsm2pqc"
grep -qFx "directories.tokendir = $default_dir/tokens" "$default_dir/softhsm2.conf" || fail 'the default directory is not in HOME'
grep -qF "\"Pin\":\"file:$default_dir/pin.txt\"" "$default_dir/token.json" || fail 'the default configuration is not in the fixture'
private "$default_dir" 700 || fail 'the default directory is not private'

# A directory that holds something else is not emptied: with --dir "$HOME" the
# script would remove the user's own bin and lib.
other="$test_dir/not a fixture"
mkdir -p "$other/bin" "$other/tokens"
: > "$other/bin/keep"
: > "$other/tokens/keep"
out=$("$script" --dir "$other" --out-cfg "$test_dir/other.json" 2>&1) && fail 'a directory that is not a fixture must fail'
case "$out" in *'not a SoftHSM fixture directory'*) ;; *) fail "the directory was not refused: $out" ;; esac
[[ -e "$other/bin/keep" && -e "$other/tokens/keep" ]] || fail 'files of another directory were removed'
[[ ! -e "$test_dir/other.json" && ! -e "$other/pin.txt" ]] || fail 'a refused directory was written to'
if grep -q "$other" "$CALLS"; then fail 'a refused directory was used'; fi

# refuse_location NEEDLE ARGS...: the run fails naming NEEDLE and writes no PIN
refuse_location() {
    local needle=$1 out
    shift
    if out=$("$script" "$@" 2>&1); then fail "this location must fail: $*"; fi
    case "$out" in
        *"other users can replace $needle"*) ;;
        *) fail "$needle was not named: $out" ;;
    esac
}

# A directory others can write lets them rename the fixture and substitute a
# symlink, which the checks on the fixture itself cannot see.
for mode in 775 757 777; do
    shared="$test_dir/shared-$mode"
    mkdir -m "$mode" "$shared"
    refuse_location "$shared" --dir "$shared/fixture" --out-cfg "$shared/fixture/token.json"
    [[ ! -e "$shared/fixture/pin.txt" ]] || fail "a PIN was written under a $mode directory"
    [[ ! -e "$shared/fixture/bin" ]] || fail "SoftHSM was installed under a $mode directory"
    # at any depth
    mkdir -p "$shared/a/b"
    refuse_location "$shared" --dir "$shared/a/b/fixture" --out-cfg "$shared/a/b/fixture/token.json"
done
shared="$test_dir/shared-775"
safe="$test_dir/safe"
mkdir -m 700 "$safe"
# the configuration names the module to load, and the module gets loaded
refuse_location "$shared" --dir "$safe/fixture" --out-cfg "$shared/token.json"
[[ ! -e "$shared/token.json" ]] || fail 'a configuration was written under a shared directory'
# a symlink does not hide where the fixture really is
ln -s "$shared" "$test_dir/shared-link"
refuse_location "$shared" --dir "$test_dir/shared-link/fixture" --out-cfg "$safe/fixture/token.json"

# sticky, like /tmp: others cannot rename what they do not own
mkdir -m 1777 "$test_dir/sticky"
"$script" --dir "$test_dir/sticky/fixture" --out-cfg "$test_dir/sticky/fixture/token.json" >/dev/null
# a safe location behind a symlink is used by its physical path, so the symlink
# cannot be swapped later
ln -s "$safe" "$test_dir/safe-link"
"$script" --dir "$test_dir/safe-link/fixture" --out-cfg "$test_dir/safe-link/fixture/token.json" >/dev/null
grep -qFx "directories.tokendir = $safe/fixture/tokens" "$safe/fixture/softhsm2.conf" || fail 'the symlink was kept in softhsm2.conf'
grep -qF "\"Path\":\"$safe/fixture/lib/softhsm/libsofthsm2.so\"" "$safe/fixture/token.json" || fail 'the symlink was kept in the configuration'

# failed_run NEEDLE ARGS...: after a good run, this one fails naming NEEDLE and
# leaves no configuration for a fixture it did not finish, not even the one
# of the good run
fixture="$test_dir/failures"
failed_run() {
    local needle=$1 out
    shift
    STUB_DOCKER_FAIL='' STUB_UTIL_FAIL='' "$script" --dir "$fixture" --out-cfg "$fixture/token.json" >/dev/null
    if out=$("$script" --dir "$fixture" --out-cfg "$fixture/token.json" "$@" 2>&1); then
        fail "this run must fail: $needle"
    fi
    case "$out" in *"$needle"*) ;; *) fail "$needle was not named: $out" ;; esac
    case "$out" in *"$stub_pin"*) fail 'the PIN was printed' ;; esac
    [[ ! -e "$fixture/token.json" ]] || fail "a configuration was left after: $needle"
}
STUB_DOCKER_FAIL=1 failed_run ''
STUB_UTIL_FAIL=version failed_run 'does not run on this machine'
STUB_UTIL_FAIL=init failed_run ''
: > "$test_dir/empty.tar.gz"
failed_run '' --tarball "$test_dir/empty.tar.gz"
# an image without the module
mv "$STUB_IMAGE/lib/softhsm/libsofthsm2.so" "$test_dir/libsofthsm2.so"
if out=$("$script" --dir "$fixture" --out-cfg "$fixture/token.json" 2>&1); then fail 'an image without the module must fail'; fi
case "$out" in *'softhsm2pqc has no lib/softhsm/libsofthsm2.so'*) ;; *) fail "the module was not named: $out" ;; esac
[[ ! -e "$fixture/token.json" ]] || fail 'a configuration was left for an image without the module'
mv "$test_dir/libsofthsm2.so" "$STUB_IMAGE/lib/softhsm/libsofthsm2.so"
# the run after a failure installs and configures again
"$script" --dir "$fixture" --out-cfg "$fixture/token.json" >/dev/null
[[ -x "$fixture/bin/softhsm2-util" && -e "$fixture/token.json" ]] || fail 'the run after a failure did not install'

# invalid arguments are refused before anything is installed
: > "$CALLS"
invalid() {
    local needle=$1 out
    shift
    if out=$("$script" "$@" 2>&1); then fail "these arguments must fail: $*"; fi
    case "$out" in *"$needle"*) ;; *) fail "$needle was not named: $out" ;; esac
}
invalid 'invalid argument' --bad
invalid 'invalid argument' positional
for flag in -d --dir -s --slot -o --out-cfg -t --tarball; do
    invalid 'requires a value' "$flag"
    invalid 'requires a value' "$flag" --help
done
invalid 'tarball not found' --tarball "$test_dir/missing.tar.gz" --dir "$test_dir/invalid"
invalid 'invalid token label' --slot '' --dir "$test_dir/invalid"
invalid 'invalid token label' --slot 'a label of more than 32 characters' --dir "$test_dir/invalid"
invalid 'invalid token label' --slot 'quote"d' --dir "$test_dir/invalid"
invalid 'invalid fixture directory' --dir "$test_dir/quote\"d"
invalid 'invalid fixture directory' --dir "$test_dir/tab	bed"
invalid 'invalid configuration file' --dir "$test_dir/invalid" --out-cfg "$test_dir/quote\"d.json"
ln -s "$fixture" "$test_dir/link"
invalid 'not a directory owned by this user' --dir "$test_dir/link"
[[ ! -s "$CALLS" ]] || fail "invalid arguments reached a tool: $(cat "$CALLS")"
"$script" --help | grep -q -- '--tarball' || fail 'the help does not name --tarball'

printf 'SoftHSM setup: isolated cases passed\n'
