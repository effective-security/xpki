#!/usr/bin/env bash
#
# Checks which packages of the module link a key backend SDK (roadmap item
# 14). It reads the package graph with `go list` and never modifies the
# checkout, so `make lint` and CI can run it.
#
#   1. Library packages: no package but the provider packages,
#      cryptoprov/loader and cmd/hsm-tool depends on a backend SDK or on a
#      provider package that brings one. An application that imports
#      cryptoprov, csr, authority, certutil or jwt links only the providers
#      it imports itself; one that imports cryptoprov/loader links them all.
#   2. Reduced builds: with the build tag of a provider, and for PKCS#11
#      also without cgo, no package and no test depends on the SDK of that
#      provider.
#
# A `go list` that fails, or that lists nothing, fails the check: a package
# graph that could not be read is not a graph without the SDK.
#
# Usage: scripts/check-provider-deps.sh   (from the module root)

set -euo pipefail

MODULE=$(go list -m)

AWS_SDK='^github\.com/aws/'
# google.golang.org/protobuf is not listed: it is the runtime of Protocol
# Buffers, which packages that know nothing of GCP import too, such as
# effective-security/x/enum (behind x/values and x/ctl). Every package of the
# SDK that makes a request depends on one of these.
GCP_SDK='^(cloud\.google\.com|google\.golang\.org/(api|genproto|grpc)|github\.com/googleapis)/|^google\.golang\.org/grpc$|^github\.com/google/s2a-go'
PKCS11_SDK='^github\.com/miekg/pkcs11'

# The packages that may link an SDK: the providers, the loader of all of
# them, and the tool for all of them.
PROVIDER_PACKAGES="^${MODULE}/(crypto11|cryptoprov/awskmscrypto|cryptoprov/gcpkmscrypto)\$"
SDK_USERS="^${MODULE}/(crypto11|cryptoprov/awskmscrypto|cryptoprov/gcpkmscrypto|cryptoprov/loader|cmd/hsm-tool|cmd/hsm-tool/cli)\$"

failed=0

fail() {
	echo "check-provider-deps: $*" >&2
	failed=1
}

# list_graph runs the `go list` command of a check into the variable graph,
# and stops the script when the command fails or lists nothing. The command
# runs on its own, not in a pipeline or a process substitution, which would
# hide its exit status, and go prints the reason itself.
graph=""
list_graph() {
	local name=$1
	shift
	if ! graph=$("$@"); then
		echo "check-provider-deps: ${name}: go list failed, nothing was checked: $*" >&2
		exit 1
	fi
	if [ -z "${graph}" ]; then
		echo "check-provider-deps: ${name}: go list found no package, nothing was checked: $*" >&2
		exit 1
	fi
}

# 1. library packages, in the default build, without tests
echo "check-provider-deps: library packages"
sdks="${AWS_SDK}|${GCP_SDK}|${PKCS11_SDK}"
list_graph "library packages" go list -f '{{.ImportPath}} {{join .Deps " "}}' ./...
while read -r pkg deps; do
	if [[ "${pkg}" =~ ${SDK_USERS} ]]; then
		continue
	fi
	# name the provider packages first: they are what the package imports
	found=$(tr ' ' '\n' <<<"${deps}" | { grep -E "${PROVIDER_PACKAGES}" || true; } | tr '\n' ' ')
	found+=$(tr ' ' '\n' <<<"${deps}" | { grep -E "${sdks}" || true; } | head -3 | tr '\n' ' ')
	if [ -n "${found}" ]; then
		fail "${pkg} depends on a key backend: ${found}"
	fi
done <<<"${graph}"

# 2. reduced builds, with tests
check_build() {
	local name=$1 sdk=$2 found
	shift 2
	echo "check-provider-deps: ${name}"
	list_graph "${name}" "$@"
	# only grep may fail here, when no package matches
	found=$({ grep -E "${sdk}" <<<"${graph}" || true; } | head -3 | tr '\n' ' ')
	if [ -n "${found}" ]; then
		fail "${name} still links its SDK: ${found}"
	fi
}

check_build "build tag xpki_without_aws" "${AWS_SDK}" go list -deps -test -tags xpki_without_aws ./...
check_build "build tag xpki_without_gcp" "${GCP_SDK}" go list -deps -test -tags xpki_without_gcp ./...
check_build "build tag xpki_without_pkcs11" "${PKCS11_SDK}" go list -deps -test -tags xpki_without_pkcs11 ./...
check_build "build without cgo" "${PKCS11_SDK}" env CGO_ENABLED=0 go list -deps -test ./...

if [ "${failed}" -ne 0 ]; then
	exit 1
fi
echo "check-provider-deps: ok"
