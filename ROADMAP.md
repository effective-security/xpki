# Roadmap

Open work. Shipped behavior is documented in [README.md](README.md) and
[`Documentation/codemap.md`](Documentation/codemap.md), and open
defects in [FINDINGS.md](FINDINGS.md). Completed milestones live in git history.

Items here are larger than a bug fix: they change an API, a contract, or the
shape of the module. A defect that can be fixed in place belongs in FINDINGS.

Every work item has a number, never reused. A finished item keeps its row in
the table below as `Done` with the release notes that describe it, and loses
its text in the section.

## Status

`Open` can be picked up, `Blocked` is waiting for what the row names, `Later`
is deliberately not started, `Done` shipped in the named version.

| #    | Work item                                                                                              | Status                                                                                 |
| ---- | ------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------- |
| 1    | Provider interface: context propagation                                                                | Done (v2.0, [release notes](Documentation/RELEASE_NOTES_2.0.md))                       |
| 2    | [KMS encryption keys](#2-kms-encryption-keys)                                                          | Open                                                                                   |
| 3    | [Post-quantum signatures: ML-DSA (FIPS 204)](#3-post-quantum-signatures-ml-dsa-fips-204)               | See 3.1 to 3.7                                                                         |
| 3.1  | `crypto11` verification on a PKCS#11 v3.2 token                                                        | Done (v1.1, [release notes](Documentation/RELEASE_NOTES_1.1.md))                       |
| 3.2  | Live KMS confirmation                                                                                  | Blocked: no ML-DSA for HSM keys on Cloud KMS (2026-11-12); AWS passed on 2026-11-09    |
| 3.3  | OCSP with an ML-DSA responder                                                                          | Done (v1.1, [release notes](Documentation/RELEASE_NOTES_1.1.md))                       |
| 3.4  | ML-DSA in `jwt` and `jwt/dpop`                                                                         | Done (v1.1, [release notes](Documentation/RELEASE_NOTES_1.1.md))                       |
| 3.5  | Composite/hybrid signatures                                                                            | Later                                                                                  |
| 3.6  | SLH-DSA (FIPS 205)                                                                                     | Later                                                                                  |
| 3.7  | ML-KEM (FIPS 203)                                                                                      | Later                                                                                  |
| 4    | DPoP: replay protection and access-token binding                                                       | Done (v2.0, [release notes](Documentation/RELEASE_NOTES_2.0.md))                       |
| 4.1  | Shared `ReplayCache` implementation                                                                    | Done (v2.0, [release notes](Documentation/RELEASE_NOTES_2.0.md))                       |
| 4.2  | Server-issued nonces                                                                                   | Done (v2.0, [release notes](Documentation/RELEASE_NOTES_2.0.md))                       |
| 5    | JWKS client hardening                                                                                  | Done (v2.0, [release notes](Documentation/RELEASE_NOTES_2.0.md))                       |
| 6    | PKCS#11 session management                                                                             | Done (v2.0, [release notes](Documentation/RELEASE_NOTES_2.0.md))                       |
| 7    | [certutil bundler concurrency](#7-certutil-bundler-concurrency)                                        | Open                                                                                   |
| 8    | Dependency hygiene                                                                                     | Done (v2.0, [release notes](Documentation/RELEASE_NOTES_2.0.md))                       |
| 8.1  | Replace `gopkg.in/yaml.v3`                                                                             | Done (v2.0, [release notes](Documentation/RELEASE_NOTES_2.0.md))                       |
| 8.2  | Move to `crypto/hkdf`                                                                                  | Done (v2.0, [release notes](Documentation/RELEASE_NOTES_2.0.md))                       |
| 9    | [dataprotection: versioned blobs and key rotation](#9-dataprotection-versioned-blobs-and-key-rotation) | Open                                                                                   |
| 10   | [Tooling and CI](#10-tooling-and-ci)                                                                   | See 10.1                                                                               |
| 10.1 | Regenerate `cmd/*/README.md` from `--help`                                                             | Open                                                                                   |
| 11   | OCSP responder authorization                                                                           | Done (v2.0, [release notes](Documentation/RELEASE_NOTES_2.0.md))                       |
| 12   | [Key management interfaces (v2)](#12-key-management-interfaces-keymanager-and-keygenerator-v2)         | Done (v2.0, [release notes](Documentation/RELEASE_NOTES_2.0.md)); live runs in PLAN.md |
| 13   | [Typed extensions: remaining types and uses](#13-typed-extensions-remaining-types-and-uses)            | Open                                                                                   |
| 14   | [Provider selection at build time](#14-provider-selection-at-build-time)                               | See 14.4 and 14.5; stage 1 (14.1 to 14.3) is done                                      |
| 14.1 | Build tags for the KMS providers                                                                       | Done (v2.0, [release notes](Documentation/RELEASE_NOTES_2.0.md))                       |
| 14.2 | `crypto11` under a build tag and without cgo                                                           | Done (v2.0, [release notes](Documentation/RELEASE_NOTES_2.0.md))                       |
| 14.3 | Tagged builds in CI, dependency check                                                                  | Done (v2.0, [release notes](Documentation/RELEASE_NOTES_2.0.md))                       |
| 14.4 | Provider modules: check through the module proxy                                                       | Blocked: approval of decisions S5 and S6                                               |
| 14.5 | Provider modules for the KMS providers and `hsm-tool`                                                  | Blocked: 14.4                                                                          |

## 2. KMS encryption keys

`awskmscrypto` and `gcpkmscrypto` answer `GenerateKeyRequest.Usage:
KeyUsageEncrypt` with `cryptoprov.ErrNotSupported` and return no handle for
an `ENCRYPT_DECRYPT` key, since neither implements `crypto.Decrypter`. A
KMS-backed decrypter (AWS `RSAES_OAEP_SHA_256`, GCP `RSA_DECRYPT_OAEP_*`)
needs `GetKey` to return a decrypter for such keys and
`crypto11`-compatible `*rsa.OAEPOptions` handling; add it when a caller needs
KMS-held encryption keys.

The contract is ready for it since v2.0: `KeyFilter.Usage` lists encryption
keys on both providers, and `KeyInfo.Usage` reports them. This item is
additive.

## 3. Post-quantum signatures: ML-DSA (FIPS 204)

v1.1 ships ML-DSA-44/65/87 keys through every provider, CSRs,
certificates, CRLs, proofs, OCSP responders, `jwt` and `jwt/dpop`, detection
helpers, an `allowed_key_algorithms` profile policy and `hsm-tool` support (see
[`Documentation/RELEASE_NOTES_1.1.md`](Documentation/RELEASE_NOTES_1.1.md)
and [`Documentation/design/pqc.md`](Documentation/design/pqc.md)). Open
work, each item its own change when wanted:

- **3.2 Live KMS confirmation** (PLAN.md PQ7): AWS is confirmed,
  `TestLiveKMSMLDSA` passed for all three parameter sets on 2026-11-09. On
  Google Cloud the run of 2026-11-12 (`us-central1`) could not create a key:
  Cloud KMS answered `PQ_SIGN_ML_DSA_*_EXTERNAL_MU` with "not supported for
  protection level: HSM", and `genKey` creates HSM keys only. `GenerateKey`
  reports that as `cryptoprov.ErrNotSupported`. The GCP request shapes
  (`PQ_SIGN_ML_DSA_*`, `data`/`data_crc32c`) therefore still follow the SDK
  types and documentation only, and are exercised against an in-process fake.
  This stays open until Cloud KMS offers ML-DSA for HSM keys; then run
  `TestLiveKMSMLDSA` in `gcpkmscrypto` once with an existing key ring
  (`XPKI_LIVE_GCP_KMS_KEYRING`; it creates billable keys and schedules them for
  deletion) and record the result. The Cloud KMS
  [algorithms page](https://docs.cloud.google.com/kms/docs/algorithms) lists
  ML-DSA under the `software` protection level only, so the alternative is a
  provider setting for the protection level that creates ML-DSA keys as
  software keys; that is not decided.
- **3.5 Composite/hybrid signatures**: draft-ietf-lamps-pq-composite-sigs.
- **3.6 SLH-DSA**: FIPS 205.
- **3.7 ML-KEM**: FIPS 203, `crypto/mlkem`, for `dataprotection` or TLS.

## 7. certutil bundler concurrency

Remaining after v2.0, which replaced the exported pool fields with accessors:
coalescing concurrent AIA fetches of the same URL across calls (each call
still fetches once). Encrypted PKCS#8 supports PBES2 with
PBKDF2 and AES-CBC only; scrypt and PBES1 are not planned unless a caller
needs them. Drop legacy RFC 1423 PEM decryption
(`x509.DecryptPEMBlock`) once callers have migrated to PKCS#8.

## 9. dataprotection: versioned blobs and key rotation

`NewSymmetric` blobs are `nonce || ciphertext || tag` with no version or key
id, so callers track which secret protected a blob and re-protect on read
(v1.0 documents the limits: key material of 32 bytes or more, at most 2^32
messages per secret). Add a versioned format (`version || key-id || nonce ||
ciphertext || tag`), a multi-key provider that decrypts with retired secrets
and encrypts with the current one, and a per-secret `Protect` counter or
time-based rotation hook against the message budget; keep `Unprotect`
accepting the legacy unversioned blob during migration.

## 10. Tooling and CI

- **10.1** Regenerate `cmd/*/README.md` from `--help` output and add per-command
  examples.

## 12. Key management interfaces: `KeyManager` and `KeyGenerator` (v2)

Done in v2.0: see
[`Documentation/RELEASE_NOTES_2.0.md`](Documentation/RELEASE_NOTES_2.0.md) and
[`Documentation/design/keymanager.md`](Documentation/design/keymanager.md).
The runs against the real AWS and Google Cloud services, the `release-v1`
branch and the migration of the client repositories are in
[PLAN.md](PLAN.md#key-management-interfaces-xpki-v2-remaining-work).

## 13. Typed extensions: remaining types and uses

v2.0 gave the common certificate extensions Go types in `oid`, typed
`content` in profile and request extensions, and decoded printing
([design](Documentation/design/extensions.md)). Not built:

- Types for the extensions registered with a name only: RFC 3779 IP address
  blocks and AS identifiers, Logotype (RFC 3709), Subject Directory
  Attributes, Private Key Usage Period, and the CRL and CRL entry extensions
  (CRL Number, Reason, Invalidity Date, Issuing Distribution Point).
- Decoded extensions in `print.CertificateList` and `print.OCSPResponse`,
  which still print none.
- One path for profile extensions in `authority`: `usages`, `ca_constraint`,
  `policies` and `ocsp_no_check` have their own encoders
  (`authority/extensions.go`, `crypto/x509`); they could be expressed as
  typed extensions, which changes the precedence table of
  `authority/README.md` and needs a compatibility decision.
- A profile-level check of typed content against the issuer, for example a
  `tn auth list` that must stay within the list of the CA certificate.

## 14. Provider selection at build time

An application runs on one key backend and links all of them. The client
applications import `crypto11` and both KMS providers in one file and build
the same source for every environment, and the module has one `go.mod`.

Stage 1 (14.1 to 14.3, decisions S1 to S4 approved on 2026-12-06) is done in
v2.0: the build of a binary leaves a provider out with
`-tags xpki_without_aws,xpki_without_gcp,xpki_without_pkcs11` or by building
without cgo, and a build with no tag has the providers it had. See the
[release notes](Documentation/RELEASE_NOTES_2.0.md) and
[Providers of a build](Documentation/codemap.md#providers-of-a-build). The
client applications can now build for each deployment; that is a change of
their build files, tracked with them, and no source change.

What the tags cannot change is the module graph, since `go mod tidy` reads
every file whatever its build constraints: the one `go.mod` requires both
cloud SDKs, and a client that imports no provider has 17 AWS and 19 Google
modules in its module graph (measured on 2026-12-06, Go 1.27.4). That is
stage 2. Its design is in
[`Documentation/design/cryptoprov.md`](Documentation/design/cryptoprov.md#stage-2-provider-modules),
with the decisions S5 and S6, which are **not approved**: the open question
is whether the module graph is worth a second release process, and it
includes where `hsm-tool` lives (see
[Why `hsm-tool` cannot stay in the root module](Documentation/design/cryptoprov.md#why-hsm-tool-cannot-stay-in-the-root-module)).

One rule holds for every step: a build with no tag and an unchanged build
command has the providers it has today. Each step updates the code map, the
`doc.go` of the packages it touches, the status in the design and the
release notes in the same change.

**Stage 2: provider modules.** Changes the release process; its own
release.

- **14.4 Provider modules: check through the module proxy.** The layout of
  decision S5 (a root module `…/v2` at the repository root, nested modules
  under a `v2/` directory at the present import paths) worked on a scratch
  repository with a direct fetch from git. Repeat it on a throwaway public
  repository through `proxy.golang.org`, look at the module pages on
  pkg.go.dev, and run Dependabot on it; record the result in the design. If
  it fails, 14.5 is dropped and the split waits for the next major version,
  with new import paths.
- **14.5 Provider modules for the KMS providers and `hsm-tool`.** `git mv`
  of `cryptoprov/awskmscrypto`, `cryptoprov/gcpkmscrypto` and
  `cmd/hsm-tool` under `v2/`, each with a `go.mod` that requires the root
  module at the split release. That release has a tag chosen in advance
  (`.VERSION` moves to `v2.1`, the release is `v2.1.0`), because the
  provider modules name it in the commit that creates it. The KMS tests of
  `authority`, `jwt`, `certutil` and `cryptoprov` move into the provider
  modules. A `go.work` for the four modules; the Makefile targets (`build`,
  `test`, `covtest` with one merged report for `MIN_TESTCOV`, `lint`,
  `vulns`, `docs`, `hsmconfig`) cover all of them; CI adds `GOWORK=off go
  build ./...` in each provider module; `settag.yml` and the tag step of
  `unittest.yml` create the tags of the three modules
  (`v2/cryptoprov/awskmscrypto/v1.<minor>.<patch>` and so on) with each
  root tag; Dependabot gets an entry for each `go.mod`. Done when the root
  `go.mod` requires nothing of `github.com/aws/`, `cloud.google.com/` or
  `google.golang.org/` (77 requirements become about 30), a scratch client
  written for the previous release builds after `go mod tidy` with no
  source change, and `go install github.com/effective-security/xpki/v2/cmd/hsm-tool@latest`
  installs the tool. The release notes tell a client to run `go mod tidy`.
