include .project/gomod-project.mk
# The module is major version 2: package paths carry the /v2 suffix, the
# repository name (REPO_NAME) does not.
PROJ_PACKAGE := ${REPO_NAME}/v2
BUILD_FLAGS=
# LDFLAGS sets the build version reported by the CLIs (internal/version).
LDFLAGS=-ldflags "-X github.com/effective-security/xpki/v2/internal/version.build=$(GIT_VERSION)"

export COVERAGE_EXCLUSIONS="tests|testca|main\.go|clisuite|testsuite\.go|mocks\.go"
export XPKI_INTEGRATION=required

export AWS_ACCESS_KEY_ID=notusedbyemulator
export AWS_SECRET_ACCESS_KEY=notusedbyemulator
export AWS_DEFAULT_REGION=us-west-2
# make test/covtest (and CI) fail when a test fixture is missing (internal/testenv)

.PHONY: *

.SILENT:

default: help

all: clean tools generate change_log start-local-kms hsmconfig covtest

#
# clean produced files
#
clean:
	go clean ./...
	rm -rf \
		${COVPATH} \
		${PROJ_BIN}

# Tool versions (XPKI-096). They are pinned to releases tested with this
# module's Go version and .golangci.yaml; `@latest` let a golangci-lint major
# bump break the lint configuration. To update: change the version here, run
# `make tools lint covtest docs` on a clean checkout, and commit the result
# together with any .golangci.yaml change the new release needs.
GOLANGCI_LINT_VERSION ?= v2.15.0
COV_REPORT_VERSION ?= v1.2.1
GOVULNCHECK_VERSION ?= v1.8.0
GOMARKDOC_VERSION ?= v1.1.0

tools:
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	go install github.com/effective-security/cov-report/cmd/cov-report@$(COV_REPORT_VERSION)
	go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	go install github.com/princjef/gomarkdoc/cmd/gomarkdoc@$(GOMARKDOC_VERSION)

version:
	echo "$(GIT_VERSION)"

change_log:
	echo "Recent changes" > ./change_log.txt
	echo "Build Version: $(GIT_VERSION)" >> ./change_log.txt
	echo "Commit: $(GIT_HASH)" >> ./change_log.txt
	echo "==================================" >> ./change_log.txt
	git log -n 20 --pretty=oneline --abbrev-commit >> ./change_log.txt

hashbin:
	mkdir -p bin && echo "hash:" > ./build_log.txt

build: hashbin
	echo "*** Building hsm-tool"
	go build ${BUILD_FLAGS} ${LDFLAGS} -o ${PROJ_ROOT}/bin/hsm-tool ./cmd/hsm-tool
	md5sum ./bin/hsm-tool >> ./build_log.txt
	echo "*** Building xpki-tool"
	go build ${BUILD_FLAGS} ${LDFLAGS} -o ${PROJ_ROOT}/bin/xpki-tool ./cmd/xpki-tool
	md5sum ./bin/xpki-tool >> ./build_log.txt

.PHONY: test-scripts
test-scripts:
	bash scripts/config-kryoptic_test.sh

# Reduced builds (roadmap 14). A build tag leaves one provider out of a
# binary, and a build without cgo leaves out crypto11. test-tags vets every
# package with each tag alone, runs the tests with the three tags, then vets
# and runs the tests without cgo. XPKI_INTEGRATION is cleared for it: the
# tests that need an excluded provider are not in these builds, and a test
# that needs a fixture skips when the fixture is missing, so the target
# needs neither SoftHSM nor local-kms.
PROVIDER_TAGS := xpki_without_aws,xpki_without_gcp,xpki_without_pkcs11
comma := ,

test-tags:
	echo "*** Running tests of the reduced builds"
	for tag in $(subst ${comma}, ,${PROVIDER_TAGS}); do \
		echo "vet -tags $$tag" ; \
		go vet -tags $$tag ./... || exit 1 ; \
	done
	echo "test -tags ${PROVIDER_TAGS}"
	XPKI_INTEGRATION= go test -tags ${PROVIDER_TAGS} ./...
	echo "vet and test with CGO_ENABLED=0"
	CGO_ENABLED=0 go vet ./...
	XPKI_INTEGRATION= CGO_ENABLED=0 go test ./...

# check-provider-deps fails when a library package links a key backend SDK,
# when a reduced build still links the SDK it leaves out, and when `go list`
# cannot read a package graph. lint-tags lints the files that only a reduced
# build compiles. Both are part of `make lint`.
check-provider-deps:
	echo "Running check-provider-deps"
	bash scripts/check-provider-deps.sh

lint-tags:
	echo "Running lint of the reduced builds"
	golangci-lint run --timeout 20m0s --build-tags ${PROVIDER_TAGS} ./...

lint: check-provider-deps lint-tags

# Per-user locations, not the shared /tmp: these fixtures hold a PKCS#11 module
# that gets loaded. SOFTHSM_CONFIG is the path of testenv.SoftHSMConfig, and
# SOFTHSM_DIR/softhsm2.conf that of testenv.SoftHSMConf.
XPKI_USER_DIR := ${HOME}/.xpki
SOFTHSM_DIR := ${XPKI_USER_DIR}/softhsm2pqc
SOFTHSM_CONFIG := ${XPKI_USER_DIR}/softhsm_unittest.json
KRYOPTIC_DIR ?= ${XPKI_USER_DIR}/kryoptic
# A softhsm2pqc release tarball to install SoftHSM from, for a machine without
# Docker; empty for the image of the softhsm service in docker-compose.yml,
# which is the default of `hsm-tool softhsm install`.
SOFTHSM_TARBALL ?=

# SoftHSM with the post-quantum algorithms (softhsm2pqc) is copied out of its
# image into SOFTHSM_DIR, which gets its own softhsm2.conf and token: the
# machine needs Docker, x86-64 Linux and glibc 2.38 or newer, and no installed
# SoftHSM. The tests find that softhsm2.conf themselves (testenv); another
# program that loads the module needs SOFTHSM2_CONF, as hsm-tool below.
# --force: each run erases the token of the earlier one.
hsmconfig: test-scripts
	echo "*** Running hsmconfig"
	go build ${BUILD_FLAGS} ${LDFLAGS} -o "${PROJ_ROOT}/bin/hsm-tool" ./cmd/hsm-tool
	mkdir -p "${XPKI_USER_DIR}"
	chmod 700 "${XPKI_USER_DIR}"
	"${PROJ_ROOT}/bin/hsm-tool" softhsm install --force \
		--dir "${SOFTHSM_DIR}" \
		--token xpki_unittest \
		--out-cfg "${SOFTHSM_CONFIG}" \
		$(if ${SOFTHSM_TARBALL},--tarball "${SOFTHSM_TARBALL}")
	SOFTHSM2_CONF="${SOFTHSM_DIR}/softhsm2.conf" \
		"${PROJ_ROOT}/bin/hsm-tool" --cfg "${SOFTHSM_CONFIG}" hsm key list
	echo ""

# A second PKCS#11 v3.2 token with ML-DSA for crypto11, next to SoftHSM; not part
# of `all` or CI: it builds Kryoptic from source (Rust, libclang, OpenSSL 3.5 and
# SQLite headers), see scripts/config-kryoptic.sh
kryoptic-config:
	echo "*** Running kryoptic-config"
	./scripts/config-kryoptic.sh --dir "${KRYOPTIC_DIR}"

test-kryoptic:
	echo "*** Running ML-DSA tests on the Kryoptic token"
	KRYOPTIC_CONF="${KRYOPTIC_DIR}/token.conf" \
		XPKI_PKCS11_V32_CONFIG="${KRYOPTIC_DIR}/token.json" \
		go test ./crypto11/ -run TestMLDSAOnPKCS11v32Token -count=1 -v

start-local-kms:
	echo "*** starting local-kms"
	docker compose -f docker-compose.yml -p xpki-kms up -d --force-recreate --remove-orphans

docs:
	echo "*** generating Docs"
	rm -rf Documentation/api
	mkdir -p Documentation/api
	for pkg in $$(go list ./... | grep -v '/tests/'); do \
		out=Documentation/api/$$(echo $$pkg | sed 's#${PROJ_PACKAGE}/##; s#/#_#g').md; \
		gomarkdoc --output $$out --repository.default-branch main $$pkg || exit 1; \
	done
	echo "API reference written to Documentation/api"
	# hsm-tool
	echo "\`\`\`bash" > ./Documentation/cli/hsm-tool.md
	bin/hsm-tool --help >> ./Documentation/cli/hsm-tool.md
	echo "\`\`\`" >> ./Documentation/cli/hsm-tool.md
	# xpki-tool
	echo "\`\`\`bash" > ./Documentation/cli/xpki-tool.md
	bin/xpki-tool --help >> ./Documentation/cli/xpki-tool.md
	echo "\`\`\`" >> ./Documentation/cli/xpki-tool.md
