# Findings remediation plan

Pending remediation batches for the open items in [FINDINGS.md](FINDINGS.md).
Every batch of the 2026-09-20 audit is complete and summarized in
[`Documentation/RELEASE_NOTES_1.0.md`](Documentation/RELEASE_NOTES_1.0.md);
their plans, validation and benchmarks are in git history. When a batch is
fixed, remove it and its assessment rows from this file, remove its findings
from FINDINGS.md, and summarize the change in the next release notes.

## Classification and priority

The findings index still calls its classification column `Severity`, but its
values are **types**. This plan preserves those types and assigns **proposed
severity** independently. Severity estimates assume the affected feature is
used; deployment exposure can change the estimate. They are not CVSS scores.

| Severity | Meaning for this library                                                                                             | Priority                   |
| -------- | -------------------------------------------------------------------------------------------------------------------- | -------------------------- |
| CRITICAL | Untrusted input can bypass certificate issuance policy at a trust boundary                                           | P0: address first          |
| HIGH     | Authentication/trust protection fails, a normal feature hangs/crashes, or concurrent use can stop a process          | P1: next remediation cycle |
| MEDIUM   | A supported operation fails under particular inputs/configuration, or reliability/performance is materially impaired | P2: scheduled remediation  |
| LOW      | Limited interoperability, metadata, documentation, or tooling impact                                                 | P3: follow-up              |

**Importance = severity first, then type.** For a sortable score, assign
severity CRITICAL=4, HIGH=3, MEDIUM=2, LOW=1 and type security=6, bug=5,
race=4, correctness=3, performance=2, docs=1. Score = `10 × severity + type`;
higher scores go first. Thus HIGH/correctness (33) precedes MEDIUM/security
(26), and HIGH/security (36) precedes HIGH/bug (35). This makes the combination
explicit without letting a cosmetic security-related item outrank an outage.

A batch inherits its highest item score; lower-priority companions do not
acquire a higher severity. Break ties by production exposure, dependencies,
then smaller reviewable scope. Regression risk below describes the **change**,
not the severity of the existing defect.

Every implementation batch has **one package owner**. Scripts, workflow, and
build configuration have separate non-Go owners. Multi-package findings are
split into linked portions; an ID is complete only after all portions are
complete. The suffixes in this plan are scope labels, not replacement IDs.

`Decision` means the existing FINDINGS compatibility decision must be resolved
before implementing the changed contract. It does not block test design,
reproduction, or this plan. Do not silently change public APIs to make an
implementation easier; record larger contract work in [ROADMAP.md](ROADMAP.md).

## Batch queue

New findings get a batch here with the columns below when they are recorded
in FINDINGS.md:

| Batch | Owner          | Findings (package portion where split) | Priority / score             | Regression risk                                                                                                                                                                                                                                                                                                                                                                                                                          | Decision |
| ----- | -------------- | -------------------------------------- | ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- |
| DP2   | dataprotection | XPKI-132                               | P3 / LOW correctness (13)    | Low: the blob layout stays the same, and `TestNewSymmetricKnownAnswer` pins the key. `Unprotect` of a blob shorter than 12 bytes would report the authentication error instead of `invalid data: less than nonce size`; `TestNewSymmetricFIPS140Only` must expect success                                                                                                                                                                | None     |
| CR5   | cryptoprov     | XPKI-134                               | P3 / LOW correctness (13)    | Low: `Register` would return an error for a nil loader, after the check for a taken name, which the tests of a duplicate use with a nil loader | None     |
| PK5   | crypto11       | XPKI-142                               | P3 / LOW correctness (13)    | Low to medium: a page token with the login it was made under would be refused after another login, so a caller would have to start the listing again. `moduleLogins` also counts a login that finds the token logged in, and is of one process, while a page token may be used in another | Needed: whether a page token may stop working after a logout |
| PK6   | crypto11       | XPKI-143                               | P3 / LOW correctness (13)    | Low: `withSessionCtx` would compare the count of `moduleLogins` as well as `loginGen`, and `relogin` finds the token logged in then. An operation still runs at most twice for a logout, and one marked `noRetry` once | None     |

Conventions that carry over to the next batches:

- For a fixture-dependent test, gate with `internal/testenv` (`RequireTCP`,
  `RequireFile` for a fixture file, or `RequireSoftHSM` for the SoftHSM
  token, which also selects the `softhsm2.conf` of the fixture); the
  Makefile exports `XPKI_INTEGRATION=required`, so a missing fixture fails
  `make test`/`covtest` and CI while a local run without the fixture skips.
  Keep unit tests fixture-free with `inmemcrypto` and `testca`.
- Prove the pre-fix failure (a `git worktree` of HEAD, or the new test
  against the old code) before changing the implementation, and record only
  verified claims.
- The coverage gate in CI is `MIN_TESTCOV=90` with a strict `>` comparison
  (`.github/workflows/unittest.yml`); `make lint` runs in CI and must stay
  clean.

## Benchmark and race-test protocol

No open findings batch needs a before-fix benchmark.

Performance fixes require an existing-behavior reproduction plus a baseline
before optimization. Use generated fixtures and local/fake HTTP/KMS services;
keep service latency controlled. Compare the same scenarios/toolchain/machine
before and after, for example `go test ./<package> -run '^$' -bench <name>
-benchmem -count=5 -cpu=1,4,8`. For pool/network work, request/resource counts
and bounded completion are acceptance criteria alongside timing.

Do **not** run a known racy map or hanging pool unbounded to obtain a baseline.
Use a safe serial baseline or isolated, time-bounded reproduction, then measure
the concurrent implementation once it is correct. Record that limitation.
Run race detection separately from timing; race-instrumented timings are not
comparable production-performance measurements.

For every shared-state fix, add a test with overlapping reads and writes
(barriers/channels, not merely t.Parallel on independent objects), assert
results, and run `make test RACE=true` with required fixtures provisioned.
Keep testca defaults, entity fields and option data immutable
during concurrent generation and use a signer supporting concurrent calls. Passing the
existing mostly serial race suite is insufficient evidence that these races
are fixed.

## Completion and validation

For each batch:

1. Reproduce the finding or correct its premise first. Write the missing
   behavioral assertions before changing the implementation; update existing
   characterization tests in the same batch. Do not close a finding solely
   because statement coverage is high.
2. Resolve the listed contract decisions with concrete API/config examples.
   Preserve the existing Needs Approval statuses until those decisions exist.
   Security/outage fixes in independent batches can proceed meanwhile.
3. Run the owning package's targeted tests and affected consumers, with local
   servers/generated fixtures wherever possible. Perform the required
   benchmark comparison and concurrency validation for that batch.
4. Run required integration checks using the established SoftHSM and local-kms
   fixtures. Use `make lint`; shared-state changes also require `make test
RACE=true`.
   Overlapping CLI coverage and race runs need separate output files.
   Preserve the actual CI coverage gate and exclusions; adding skips must not
   hide integration execution in CI.
5. In the same change, remove the fixed finding from `FINDINGS.md` and its
   batch and assessment rows from this plan, and summarize the fix, its
   compatibility impact and the client changes it needs in the next
   `Documentation/RELEASE_NOTES_<version>.md`. Keep both files synchronized,
   even when `PLAN.md` is ignored by Git. Remove a finding only when every
   linked package portion is complete; otherwise record partial progress and
   remaining work. Never reuse IDs, and state any validation limitations in
   the commit or PR.
6. Update the codemap for changed APIs, ownership, locking, formats, algorithms,
   fixture conventions, and compatibility decisions. Put larger API
   designs/migrations in ROADMAP and keep examples compiling.

## PQC execution plan (ML-DSA)

Open part of the roadmap item
[3. Post-quantum signatures: ML-DSA (FIPS 204)](ROADMAP.md#3-post-quantum-signatures-ml-dsa-fips-204);
the design is in [`Documentation/design/pqc.md`](Documentation/design/pqc.md).
The code and the tests of the batch below are in place; it waits for the
service.

### Remaining batches

| Batch | Owner package(s) | Scope                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Depends on                                                                                                                                                              | Regression risk                                                                                      |
| ----- | ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| PQ7   | `gcpkmscrypto`   | Run `TestLiveKMSMLDSA` against the real service once Cloud KMS offers ML-DSA for HSM keys (`XPKI_LIVE_GCP_KMS_KEYRING=projects/<project>/locations/<location>/keyRings/<ring>`, on `go test` directly). The run of 2026-11-12 in `us-central1` was refused for all three parameter sets: `INVALID_ARGUMENT`, "Algorithm PQ_SIGN_ML_DSA_44_EXTERNAL_MU is not supported for protection level: HSM" (reason `ALGORITHM_NOT_SUPPORTED_FOR_PROTECTION_LEVEL`). `GenerateKey` now reports that as `cryptoprov.ErrNotSupported` and the test skips on it, so it can be run again at any time. Fix whatever the service reports then and record the result. Done for AWS: passed for all three parameter sets on 2026-11-09. | Cloud KMS offering ML-DSA at the HSM protection level, which `genKey` asks for; or a decision to add a protection level setting and create ML-DSA keys as software keys | Low: the code paths are exercised on the fake; a live difference would change only the request shape |

Acceptance for PQ7: for all three parameter sets on GCP, a key is
created, a message, a μ and a message with a context are signed and verified
locally, the key reads back with its parameter set, and a CSR and a
certificate are signed; the keys are scheduled for deletion.

### Validation protocol

Run `TestLiveKMSMLDSA` in `gcpkmscrypto` against the live service; it skips
while the service refuses the algorithm. `make lint`;
`make covtest` stays above `MIN_TESTCOV=90`. Record in the PR which account and
location signed, and update `Documentation/design/pqc.md`, the codemap and the
status in `ROADMAP.md` in the same change.

## Key management interfaces (xpki v2): remaining work

The design is in
[`Documentation/design/keymanager.md`](Documentation/design/keymanager.md).
What remains needs infrastructure or a repository this work had no access
to. None of it has code to write here unless a run finds a difference.

### Remaining items

| Item | Owner                     | Scope                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Depends on                                      | Regression risk                                                                                                     |
| ---- | ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| KM11 | `cryptoprov/awskmscrypto` | Run the tag search part of `TestLiveKMSListKeys` against the real service: `XPKI_LIVE_AWS_KMS_REGION=<region> XPKI_LIVE_AWS_KMS_TAGSEARCH=true go test ./cryptoprov/awskmscrypto/ -run 'TestLiveKMSListKeys$' -count=1 -v`. It needs `tag:GetResources` and `kms:TagResource`, tags two keys of one label, waits for the Resource Groups Tagging API to list them, and finds by label the one that has no alias. The first attempt, on 2026-11-12, failed in the test itself (its tag name used the reserved `xpki-` prefix) before any key was created; the flow now also runs on the fakes (`TestLiveKMSListKeysOnFake`). The rest of the test passed live on 2026-11-12. Record the IAM policy that was enough. It creates billable keys and schedules them for deletion. | An AWS account with the two tagging permissions | Low: the request shapes follow SDK v1.62.6 and `resourcegroupstaggingapi` v1.42.0                                   |
| KM14 | downstream repositories   | Migrate secdi and martini, with the recipe of the v2.0 release notes, moving all xpki imports in the release that takes a porto built on v2: a process that uses PKCS#11 links one major only. porto, kubeca and trustyca are on v2.1 (2026-12-22); the state of secdi and martini was not checked. trusty and promptviser stay on their v1 pins until someone moves them. | None | Medium per repository: the compiler finds each import |
| KM15 | `cryptoprov/gcpkmscrypto` | Run `TestLiveKMSSign` once against the real service (`XPKI_LIVE_GCP_KMS_KEYRING=projects/<p>/locations/<l>/keyRings/<r> go test ./cryptoprov/gcpkmscrypto/ -run 'TestLiveKMSSign$' -count=1 -v`): for RSA 2048, 3072 and 4096 and ECDSA P-256 and P-384 it creates an HSM key, signs and verifies, loads the key by version, bare id and URI, describes it, signs a CSR and a certificate, lists it and schedules it for destruction. The flow passes on the in-process KMS (`TestLiveKMSSignOnFake`). It creates five billable HSM keys; the 4096-bit one can take a while to generate.                                                                                                                                                                                     | GCP access and a key ring                       | Low: the same code signs on the in-process KMS; a live difference would be in generation latency or a request shape |

### Validation protocol

KM11 and KM15 are runs: record the date, the region, and the result in the
"Validation" section of the release notes of the next version
(`Documentation/RELEASE_NOTES_2.1.md`) and remove the item here. A difference a run finds becomes a finding in FINDINGS.md with its
batch above.

## Provider credentials: remaining work

Roadmap item [15](ROADMAP.md#15-provider-credentials). The code and its tests on
fake servers are in place; the design is in
[`Documentation/design/credentials.md`](Documentation/design/credentials.md).

| Batch | Owner packages | Scope | Depends on | Regression risk |
| ----- | -------------- | ----- | ---------- | --------------- |
| CR4 | `awskmscrypto`, `gcpkmscrypto` | Load a provider with `LoadProviderWithCredentials` against the real services and list its keys: on AWS an access key, a role with an external ID assumed from the identity of the process, and a role assumed with an access key; on Google Cloud a service account key, impersonation from Application Default Credentials, and impersonation through a delegate. Check that a wrong external ID and a revoked key fail. Run `awskmscrypto.CheckRoleExternalID` on a role with the condition on `sts:ExternalId`, on one without it (`ErrExternalIDNotRequired`) and on one that does not exist (`ErrRoleDenied`). Record the date, the region and the IAM policies in the release notes. Listing creates no key. | An AWS account with a second role; a Google Cloud project with two service accounts and a key ring | Low: the SDKs build the requests; a live difference would be in permissions or an error text |

## Loader registry: pending work

Asked by trustyca on 2026-12-27 (its
`Documentation/design/kms_isolation.md`, section 8, and its PLAN.md phases 22
to 24), which reviewed how this module loads the providers of several
customers. The review found nothing missing for that: a provider is loaded with
given credentials (`LoadProviderWithCredentials`), a key from a given provider
(`NewSignerFrom`, `LoadPrivateKeyFrom`), and `Crypto.AddWithID` keeps the
providers that a key URI must not select. What is per customer is the provider
and its credentials. A loader is code that the binary has or has not, so no
registry of loaders per customer is planned, and
`Documentation/design/cryptoprov.md` gets that decision with LR1.

| Batch | Owner packages | Scope | Depends on | Regression risk |
| ----- | -------------- | ----- | ---------- | --------------- |
| LR1 | `cryptoprov`, `cryptoprov/loader` | The registry of the loaders as a value: `Registry` with `Register`, `RegisterWithCredentials`, `Unregister`, `Registered`, `LoadProvider`, `LoadProviderFromConfig`, `LoadProviderWithCredentials` and `Load`. The package functions keep their names and work on the registry of the process, which the provider packages fill from `init()`. A new registry starts as a copy of that one, so an application or a test adds PKCS#11 vendor names to its own without changing the process, and `loader.RegisterPKCS11` and `loader.FromConfig` get a form that takes a registry. `Registered` returns sorted names. A cleanup: no client is blocked on it | CR5 (XPKI-134), in the same change or before: a nil loader is refused by a registry too | Low: nothing is removed. Two registries under overlapping `Register` and `LoadProvider` run with `-race` |

CR4 above stays open, and its role with an external ID assumed from the identity
of the process is the form to run first: trustyca offers it to its customers
before an access key. A provider confined to a part of an account is not planned
here: ROADMAP.md item 18.
