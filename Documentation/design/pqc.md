# Post-quantum signatures: ML-DSA (FIPS 204)

Cross-cutting design and code inventory for adding ML-DSA (Module-Lattice
Digital Signature Algorithm, FIPS 204, formerly CRYSTALS-Dilithium) as a
key type for CSRs, certificates, CRLs, proofs, OCSP responses and JWTs, and
for detecting post-quantum keys and algorithms. The roadmap item is in
[ROADMAP.md](../../ROADMAP.md#3-post-quantum-signatures-ml-dsa-fips-204) and
what is left of the execution plan in [PLAN.md](../../PLAN.md#pqc-execution-plan-ml-dsa).
The starting point is [PR 568](https://github.com/effective-security/xpki/pull/568),
which adds the `csr` constants, parameter validation and
`IsPostQuantumAlgo`; its review notes that key generation is not
implemented, which this document plans.

> **v2 note.** This document records the v1.1 work. In v2 the three
> generator methods of `cryptoprov.KeyGenerator`, `GenerateMLDSAKey` among
> them, became one `GenerateKey(ctx, *GenerateKeyRequest)` with
> `Type: certutil.KeyTypeMLDSA` and `Size: 44, 65 or 87`, and `EnumKeys`
> became `ListKeys`; see [keymanager.md](keymanager.md). The names below are
> the v1.1 ones.

## Status (v1.1)

Implemented in v1.1 and summarized in
[`RELEASE_NOTES_1.1.md`](../RELEASE_NOTES_1.1.md): batches PQ0–PQ4 and PQ6
of the plan (foundations, in-memory providers and `testca`, `authority`,
AWS KMS, GCP KMS, CLI and documentation), and these after the first tags
(v1.1.320, v1.1.321):

- **D5, phase 2**: an ML-DSA key signs OCSP responses, so `CreateIssuer` and
  `SignOCSP` no longer refuse one. `certutil.CreateOCSPResponse` lets
  `golang.org/x/crypto/ocsp` encode the response around a placeholder signature
  (the empty result of `unsignedOCSPSigner`, which selects its ECDSA path) and
  signs the `tbsResponseData` itself; nothing of the OCSP structure is
  re-implemented. `certutil.ParseOCSPResponse[ForCert]` verifies what x/crypto
  cannot, and hands it the response without certificates to read the fields.
  The delegated responder key is configurable
  (`aia.delegated_ocsp_key_algo`, `aia.delegated_ocsp_key_size`); it stays P-256
  by default because x/crypto verifies that signature. Under an ML-DSA CA the
  responder's certificate still carries an ML-DSA signature, so a client with no
  ML-DSA at all cannot validate the response whichever key signs it.
  The parsers check signatures only, as in x/crypto; whether a responder is
  authorized is checked by `certutil.VerifyOCSPResponder` (v2.0, roadmap item
  11, [release notes](../RELEASE_NOTES_2.0.md)).
- **Second milestone**: `jwt` and `jwt/dpop` sign and verify `ML-DSA-44/65/87`
  (RFC 9964) and read `AKP` JWKs; `oauth2client.Client.PublicKey` is a
  `crypto.PublicKey`. `dpop.GenerateKey` stays P-256: a proof that size is
  something a caller chooses by passing an ML-DSA signer.
- **Key usage**: `authority` rejects an ML-DSA certificate with a usage RFC 9881
  §5 forbids, rather than dropping the bits, as it does for validity. It checks
  the usage the certificate would carry, so a raw key usage extension counts and
  a profile shared with RSA keys needs a separate profile for ML-DSA.

Still unverified, with code and tests in place (roadmap 3.2): the GCP request
shapes on the live service. On 2026-11-09 `crypto11` passed
`TestMLDSAOnPKCS11v32Token` on a Kryoptic 1.5.4 token, and the AWS request shapes
passed `TestLiveKMSMLDSA` against the live service. Since v2.1 the SoftHSM
fixture of the tests is softhsm2pqc (SoftHSM 2.7.0), where `crypto11` runs the
same ML-DSA flow in CI (`TestMLDSAOnSoftHSM`); that flow passed on the Kryoptic
token again on 2026-12-07. The AWS KMS emulator of the tests is local-kms
4.0.0-rc.2 since v2.1, the first with the ML-DSA key specs: CI runs the flow
of the live test on it (`TestKmsProviderMLDSA`), and `authority`, `jwt`,
`certutil` and `hsm-tool` create a root, sign a token, read key information
and sign a request with an ML-DSA key in it.

Google Cloud KMS cannot be confirmed for now. `gcpkmscrypto` creates HSM keys
only, and on 2026-11-12 the service (`us-central1`) refused all three
`PQ_SIGN_ML_DSA_*_EXTERNAL_MU` algorithms with `INVALID_ARGUMENT`, "not
supported for protection level: HSM" (reason
`ALGORITHM_NOT_SUPPORTED_FOR_PROTECTION_LEVEL`); its
[algorithms page](https://docs.cloud.google.com/kms/docs/algorithms) lists
ML-DSA under the `software` protection level only. `GenerateKey` returns that
refusal as `cryptoprov.ErrNotSupported` (`createKeyError`), and
`TestLiveKMSMLDSA` skips on it. Loading and signing with an ML-DSA key that
exists in a key ring is unchanged and runs against the in-process KMS only.

These deviate from the recommendations below:

- **D1**: `GenerateMLDSAKey` was folded into `cryptoprov.KeyGenerator`
  directly (v1.1 permits breaking changes) instead of an optional
  `MLDSAKeyGenerator` interface; there is no "not implemented" path in
  `csr`, a backend without ML-DSA returns its own error.
- **D2**: `algo: ML-DSA` and `MLDSA` (case-insensitive) are accepted; the
  `DILITHIUM` alias of PR 568 is not, since the keys are FIPS 204 ML-DSA,
  not round-3 Dilithium.
- **D5**: `CreateIssuer` rejected an ML-DSA signer only when `aia.ocsp_url`
  was set without `aia.delegated_ocsp_profile` (an `aia` block for CRL and
  issuer URLs alone was fine), and `SignOCSP` refused to sign with an ML-DSA
  responder key in every configuration, in v1.1.320 and v1.1.321. Phase 2
  removed both.
- **PQ5** (`crypto11`): μ and context strings are rejected by that provider. The
  `crypto11` tables in
  [crypto11.md](crypto11.md#post-quantum-readiness) describe the state.

The code inventory below records the v1.0 baseline the work started from
and the change made for each site.

## Scope

In scope for the first milestone:

- ML-DSA-44, ML-DSA-65 and ML-DSA-87 signing keys, generated and used
  through `cryptoprov` providers: `inmemcrypto`/`testprov` (standard
  library), `awskmscrypto`, `gcpkmscrypto` and `crypto11` (the last needs
  a PKCS#11 v3.2 token, which the SoftHSM fixture is since v2.1).
- CSR creation and parsing, certificate issuance and root bootstrap,
  detached proofs, key info and PEM round trips with ML-DSA keys.
- Detection helpers: by algorithm name (`csr.IsPostQuantumAlgo`) and by
  key or certificate (`certutil`).
- CLI (`hsm-tool hsm key generate --algo ML-DSA --size 65`; `hsm generate`
  before v2) and documentation.

Second milestone: ML-DSA in `jwt`/`jwt/dpop` (RFC 9964 defines the
JOSE algorithms `ML-DSA-44/65/87` and the `AKP` key type; go-jose v4.1.9
implements them on Go 1.27) and OCSP responses signed by an ML-DSA key (D5).

Out of scope, each a separate roadmap item when wanted: hybrid or composite
signatures (draft-ietf-lamps-pq-composite-sigs), SLH-DSA (FIPS 205), and ML-KEM
key encapsulation (FIPS 203, `crypto/mlkem`) for `dataprotection` or TLS.

## Verified baseline (2026-11-08)

Checked on this machine; recheck when a version changes.

| Component                                   | Version          | ML-DSA support                                                                                                                                                                                                                             |
| ------------------------------------------- | ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Go standard library (`go.mod` targets 1.27) | go1.27.3         | `crypto/mldsa`: `GenerateKey`, `NewPrivateKey(seed)`, `NewPublicKey`, `Sign`, `SignDeterministic`, `Verify`, `Options{Context}`; `crypto.MLDSAMu` for a pre-hashed μ (64 bytes). `crypto/x509`: `PublicKeyAlgorithm` `MLDSA`, `SignatureAlgorithm` `MLDSA44/65/87`, PKCS#8 marshal/parse (seed form, 54 bytes DER), PKIX marshal/parse, `CreateCertificateRequest`/`ParseCertificateRequest`/`CheckSignature`, `CreateCertificate`/`ParseCertificate`/`Verify`, `CreateRevocationList`: all verified with a probe program for the three parameter sets. `crypto/tls` has `SignatureScheme` `MLDSA44/65/87`. Unavailable under the FIPS 140-3 Go Cryptographic Module v1.0.0 (functions return errors). |
| `golang.org/x/crypto/ocsp`                  | v0.58.0          | **No.** `signingParamsForPublicKey` accepts RSA and ECDSA only, so `ocsp.CreateResponse` fails with an ML-DSA signer. `ParseResponse` maps an ML-DSA OID to `UnknownSignatureAlgorithm`, so it reads such a response only with no issuer and no embedded certificate, and cannot verify it. |
| `github.com/miekg/pkcs11`                   | v1.1.2           | **No** PKCS#11 v3.2 constants (`CKK_ML_DSA`, `CKM_ML_DSA*`, `CKA_PARAMETER_SET`, `CKP_ML_DSA_*`); declare them locally.                                                                                                                    |
| SoftHSM (test fixture)                      | 2.7.0 (softhsm2pqc 0.1.6) | **Yes** since the fixture is [softhsm2pqc](https://github.com/effective-security/softhsm2pqc), a build of the upstream `main` branch with OpenSSL 3.5 linked in: `TestMLDSAOnSoftHSM` passes for the three parameter sets through `miekg/pkcs11` and the locally declared constants. SoftHSM 2.6.1, which distributions package and the tests used before v2.1, has **no** ML-DSA mechanisms. |
| Kryoptic (`scripts/config-kryoptic.sh`)     | 1.5.4            | v3.2 ML-DSA: `TestMLDSAOnPKCS11v32Token` passed on 2026-11-09 and on 2026-12-07. Read from its source: the same constants, `CKA_PARAMETER_SET` required on the public template and copied to the private key, `CK_SIGN_ADDITIONAL_CONTEXT` optional. The default features have no ML-DSA; build with `pqc` (OpenSSL 3.5 and SQLite headers). |
| NSS softoken                                | 3.120            | **No** `CKM_ML_DSA*` mechanisms (checked with `C_GetMechanismList`; `C_GenerateKeyPair` fails with `CKR_ARGUMENTS_BAD`), although `libnss3` knows the ML-DSA names. |
| AWS KMS SDK (`service/kms`)                 | v1.62.5          | `KeySpec` `ML_DSA_44/65/87`, `SigningAlgorithmSpec` `ML_DSA_SHAKE_256`. The service signs a `RAW` message or an `EXTERNAL_MU` 64-byte μ. Key creation and `EXTERNAL_MU` signing passed against the live service on 2026-11-09. The RAW message size is bounded by the API (4096 bytes), which was not run: this module does not sign `RAW`. |
| `nsmithuk/local-kms` (test fixture)         | 4.0.0-rc.2       | **Yes** since 4.0: `CreateKey` with `KeySpec` `ML_DSA_44/65/87` and `Sign` with `ML_DSA_SHAKE_256` and `EXTERNAL_MU`, whose signatures verify with `crypto/mldsa` (`TestKmsProviderMLDSA`, the three parameter sets). 3.11.7, the fixture before v2.1, returned `ValidationException` listing only RSA, ECC and symmetric specs. |
| GCP KMS SDK (`cloud.google.com/go/kms`)     | v1.36.1          | `CryptoKeyVersion` algorithms `PQ_SIGN_ML_DSA_44/65/87` and `PQ_SIGN_ML_DSA_*_EXTERNAL_MU` (plus SLH-DSA variants). PQ algorithms take the message in `AsymmetricSignRequest.data` (bounded by the API, 64 KiB), not a digest; the `EXTERNAL_MU` variants take μ. `GetPublicKey` of a PQ version requires `public_key_format=NIST_PQC` and returns the raw FIPS 204 key with a CRC32C in `public_key`, no PEM (SDK contract; not run live).           |
| `github.com/go-jose/go-jose/v4`             | v4.1.9           | RFC 9964 ML-DSA algorithms and `AKP` JWKs on Go 1.27 (recognized but unusable on older toolchains).                                                                                                                                         |
| OpenSSL (interop vectors)                   | 3.5.5            | `ML-DSA-44/65/87` signature algorithms available (`openssl list -signature-algorithms`); can generate PKCS#8, SPKI, CSR and certificate test vectors.                                                                                        |

## The central design problem: message-based signing

Every signer in this module today follows hash-then-sign: the caller
hashes, passes the digest, and `opts.HashFunc()` names the hash (the KMS
signers reject nil options, XPKI-025; `inmemcrypto.provImpl.Sign` defaults
nil options to SHA-256). ML-DSA signs the **message**:

- `(*mldsa.PrivateKey).Sign(rand, message, opts)` requires `opts` nil or
  with `HashFunc() == 0` (`*mldsa.Options` carries an optional context
  string), or `crypto.MLDSAMu` with a 64-byte pre-hashed μ. Passing
  `crypto.SHA256` fails with `mldsa: invalid SignerOpts` (verified).
- `x509.CreateCertificate`, `CreateCertificateRequest` and
  `CreateRevocationList` call an opaque signer with the full TBS bytes and
  `crypto.Hash(0)` (verified), so a provider signer that forwards the
  message as is works with the standard library unchanged.
- KMS and PKCS#11 signers therefore need a second mode. For KMS the
  robust choice is to compute μ locally and sign it with the external-μ
  algorithm: μ = SHAKE256(tr ‖ 0x00 ‖ len(ctx) ‖ ctx ‖ M, 64) with
  tr = SHAKE256(pk, 64) (FIPS 204 Algorithm 7; `crypto/sha3.NewSHAKE256`
  is in the standard library). This avoids the RAW message size bound and
  keeps the private key operation remote. The same μ path serves PKCS#11
  modules that implement it; modules that do not get the message.

Rule for the module (decision D4): an ML-DSA signer returned by any
provider accepts a message with nil or `*mldsa.Options`, and a μ with
`crypto.MLDSAMu`; it rejects every other hash. Callers that hash first
(`authority.SignProof`, `jwt`, OCSP) branch on the key type.

## Code inventory

Where the key type is assumed, grouped by package, with the change needed
and the plan phase (PQ0..PQ6, done in v1.1). "Verified" means exercised with
the probe program on 2026-11-08.

### cryptoprov (PQ0, PQ1)

| File / symbol                                   | Today                                                                 | Change                                                                                                                                      |
| ----------------------------------------------- | --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `provider.go` `KeyGenerator`                    | RSA and ECDSA generators                                              | D1: add optional `MLDSAKeyGenerator` interface (`GenerateMLDSAKey(label string, params mldsa.Parameters) (crypto.PrivateKey, error)`) and a helper that reports whether a provider implements it; promote into `KeyGenerator` in the next major version |
| `provider.go` `KeyInfo`                         | `Type` free-form                                                      | D3: `Type = "ML-DSA"`, parameter set in `Meta["parameter_set"]` (`ML-DSA-65`)                                                               |
| `utils.go` `ParsePrivateKeyDER`                 | Returns `*rsa`, `*ecdsa`, `ed25519`                                   | Return `*mldsa.PrivateKey` (PKCS#8 only; PKCS#1/SEC1 do not apply)                                                                          |
| `utils.go` `TLSKeyPair`                         | `Equal`-based match                                                   | None (verified `Equal` exists)                                                                                                              |
| `inmemcrypto/provider.go` `provImpl.Sign`       | nil opts → `crypto.SHA256`                                            | Default only for RSA/ECDSA; forward nil for ML-DSA, else `mldsa: invalid SignerOpts`                                                        |
| `inmemcrypto/provider.go` generators            | RSA, ECDSA                                                            | `GenerateMLDSAKey`; a `mldsaKeyGenerator` seam like the existing two                                                                        |
| `inmemcrypto/provider.go` `ExportKey`           | PKCS#1 / SEC1 PEM, panics on other types                              | `*mldsa.PrivateKey` → PKCS#8 `PRIVATE KEY` PEM (seed form); keep the panic only for truly impossible types                                  |
| `testprov/provider.go`                          | Same shape as inmemcrypto, URI export                                 | `GenerateMLDSAKey`, `Sign` forwarding                                                                                                       |
| `awskmscrypto/awskmsprov.go` `rsaKeySpecs`, generators | RSA/ECDSA key specs                                            | `GenerateMLDSAKey` → `KeySpec` `ML_DSA_44/65/87`; `GetKey` accepts the spec; `EnumKeys` `KeyInfo.Type`                                       |
| `awskmscrypto/signer.go` `signingAlgorithms`, `Sign` | Digest + hash → algorithm; comment says x509 cannot parse ML-DSA keys (outdated since Go 1.27) | ML-DSA branch: compute μ, `MessageType=EXTERNAL_MU`, `SigningAlgorithm=ML_DSA_SHAKE_256`; accept nil/`*mldsa.Options`/`MLDSAMu`; update the comment |
| `awskmscrypto/fake_test.go`                     | Real local RSA/ECDSA keys                                              | ML-DSA keys and the two message types. local-kms 3.11.7 refused the key specs; since v2.1 the fixture is 4.0.0-rc.2 and the gated integration test runs the flow on it |
| `gcpkmscrypto/signer.go` `signSchemes`, `x509SignatureAlgorithms`, `signDigest`, `Sign` | Digest-only request                            | `PQ_SIGN_ML_DSA_*_EXTERNAL_MU` (preferred) or `PQ_SIGN_ML_DSA_*` with `data`; `SignatureAlgorithm()` → `x509.MLDSA*`; CRC32C over the sent field |
| `gcpkmscrypto/gcpkmsprov.go` generators, `GetKey` | RSA/ECDSA algorithms                                                 | `GenerateMLDSAKey`; accept PQ algorithms in `GetKey`                                                                                        |
| `gcpkmscrypto/kmsserver_test.go`                | Fake gRPC KMS with RSA/ECDSA                                           | ML-DSA versions, `data`/μ handling                                                                                                          |

### crypto11 (PQ5)

See the table in [crypto11.md](crypto11.md#post-quantum-readiness):
constants, `KeyTypeNames`, `findKeyPairOnSession`, a `PKCS11PrivateKeyMLDSA`
type with message semantics, `GenerateMLDSAKey`, public key export from
`CKA_VALUE` and `CKA_PARAMETER_SET`, `ConvertToPublic`, `IdentifyKey`,
`getPublicKeyPEM`, and a gated second fixture.

### csr (PQ0)

See the table in [csr.md](csr.md#post-quantum-readiness): constants and
validation from PR 568, `KeyRequest.Generate` ML-DSA case (calling the
optional generator, "not implemented" otherwise), `SigAlgo` and
`DefaultSigAlgo` mappings. `SignRequest` and `Parse` verified unchanged.

### certutil (PQ0)

| File / symbol                                       | Today                                                  | Change                                                                                                                                 |
| --------------------------------------------------- | ------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------- |
| `keyinfo.go` `NewKeyInfo`, `hashAlgo`               | RSA/ECDSA; error for other keys                        | `*mldsa.PrivateKey`/`*mldsa.PublicKey` (also via `crypto.Signer`/JWK): `Type = "ML-DSA"`, `KeySize` per D3, `Hash = 0`                 |
| new `pqc.go`                                        | —                                                      | `IsPostQuantumKey(crypto.PublicKey) bool`, `IsPostQuantumCertificate(*x509.Certificate) bool` (public key or signature algorithm); the leaf package so `authority`, `jwt`, `x/print` and the CLIs share one definition |
| `pem.go` `ParsePrivateKeyDER`                       | RSA/ECDSA/Ed25519                                      | `*mldsa.PrivateKey`                                                                                                                     |
| `pem.go` `EncodePrivateKeyToPEM`                    | PKCS#1 / SEC1                                          | PKCS#8 for ML-DSA (`x509.MarshalPKCS8PrivateKey`)                                                                                       |
| `pem.go` `ParseRSAPublicKeyFromPEM`                 | RSA only by contract                                   | None                                                                                                                                   |
| `bundler.go` leaf key check (`Bundle`, ~line 737)   | `switch cert.PublicKeyAlgorithm { RSA, ECDSA }`, `unsupported key` otherwise | Add `x509.MLDSA` (or compare through the `Equal` interface for every supported algorithm)                                      |
| `testdata/`                                         | RSA/EC/Ed25519 PKCS#8 fixtures                         | ML-DSA PKCS#8, SPKI, CSR and certificate vectors generated with OpenSSL 3.5 (`certutil/testdata/pqc/`), the one case where checked-in fixtures beat `testca` because they prove interoperability |

### authority (PQ2)

See the table in [authority.md](authority.md#post-quantum-readiness):
`CreateIssuer` key info, `SignProof`/`VerifyProof`, the OCSP constraint
(D5), the delegated responder key, an optional profile key policy (D7).

### jwt (second milestone)

| File / symbol                                  | Before                                             | Change                                                                                                   |
| ---------------------------------------------- | -------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `sign.go` `NewSignerInfo`, `sign`, `VerifySignature` | RS*/ES*/HS* from key type; hash-then-sign      | `ML-DSA-44/65/87` algorithms (RFC 9964), message signing, `mldsa.Verify`                                  |
| `jwks.go` `PublicKeys`, `isSigningKeyFor`, `selectKey` | RSA/ECDSA JWKs                             | `AKP` keys via go-jose                                                                                   |
| `dpop/verify.go` algorithm allow-list          | RS*, PS*, ES*, EdDSA                               | Add ML-DSA algorithms                                                                                     |
| `oauth2client/client.go` `PublicKey`           | `*rsa.PublicKey` only                              | Widened to `crypto.PublicKey`                                                                             |

### CLIs, printing, tests (PQ6)

| File / symbol                                   | Today                                   | Change                                                                                         |
| ----------------------------------------------- | --------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `cmd/hsm-tool/cli/hsm.go` `HsmGenKeyCmd.Algo`   | help `RSA\|ECDSA`                       | `RSA\|ECDSA\|ML-DSA`; `--size` doubles as the parameter set; regenerate `cmd/hsm-tool/README.md` and `Documentation/cli/` |
| `cmd/hsm-tool/cli/csr.go` defaults              | `ECDSA`, 256                            | Unchanged default; accept profiles with `algo: ml-dsa`                                          |
| `x/print/certutil.go` `Certificate`             | Prints no key or signature algorithm    | Print `Public Key Algorithm` and `Signature Algorithm` lines so a PQ certificate is visible     |
| `testca/*`                                      | RSA/ECDSA (Ed25519 in `utils.go`)        | ML-DSA entity option; `ToPKCS8` already generic through `x509.MarshalPKCS8PrivateKey`           |
| `authority/testdata/csrprofiles`                | RSA/ECDSA samples                        | One ML-DSA sample                                                                              |

### Unaffected

`dataprotection` (symmetric), `armor`, `oid` (no new OIDs needed by this
module; `crypto/x509` knows the ML-DSA OIDs), `metricskey`,
`internal/version`.

## Decisions (approved 2026-11-08; outcome in "Status (v1.1)")

| ID | Question                                                                                      | Recommendation                                                                                                                                                                                                                                                                                       |
| -- | --------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| D1 | How does `cryptoprov` expose ML-DSA generation?                                               | Optional interface `MLDSAKeyGenerator` type-asserted by `csr.KeyRequest.Generate`; a provider without it fails with "ML-DSA key generation is not implemented by provider X". No break for external `Provider` implementers. Fold into `KeyGenerator` at the next major version.                     |
| D2 | `KeyRequest` encoding and the PR 568 error text                                               | `algo: ML-DSA` (case-insensitive; `MLDSA` accepted, `DILITHIUM` only as a documented legacy alias or dropped), `size: 44\|65\|87`. Until D1 lands, `Generate` returns "ML-DSA key generation is not implemented", as the PR 568 review asks, and the test expectation follows.                      |
| D3 | `certutil.KeyInfo` and `cryptoprov.KeyInfo` for ML-DSA                                        | `Type = "ML-DSA"`; `certutil.KeyInfo.KeySize = 44\|65\|87` (same number as `KeyRequest.Size`); `Hash = crypto.Hash(0)` meaning "sign the message"; `cryptoprov.KeyInfo.Meta["parameter_set"] = "ML-DSA-65"`.                                                                                        |
| D4 | Signer contract for ML-DSA keys from any provider                                             | Message with nil or `*mldsa.Options`, or μ with `crypto.MLDSAMu`; any other hash is an error. KMS and PKCS#11 signers compute μ locally and use the external-μ operation where the backend offers it.                                                                                                |
| D5 | OCSP for an ML-DSA issuer                                                                     | Phase 1: `CreateIssuer` rejects an ML-DSA signer unless `aia.delegated_ocsp_profile` is set (the responder key stays classical), or when no `aia` block exists at all (no OCSP). Phase 2: build the response locally (or upstream x/crypto) so an ML-DSA responder becomes possible.                 |
| D6 | Deterministic or hedged signing                                                               | Hedged (`Sign`), the FIPS 204 default; `SignDeterministic` only where a backend offers nothing else. Context strings are not used by X.509 (empty).                                                                                                                                                  |
| D7 | Profile policy on the CSR public key                                                          | New optional `allowed_key_algorithms` list on `CertProfile` (`rsa`, `ecdsa`, `ed25519`, `ml-dsa`); empty keeps today's behavior (any key x509 accepts). Lets an operator run PQ-only or classical-only profiles and gives `IsPostQuantumKey` a consumer.                                             |

## Risks and constraints

- **Sizes.** ML-DSA-65 public keys are 1952 bytes and signatures 3309
  bytes (ML-DSA-87: 2592 and 4627). Certificates grow to roughly 4–8 KB;
  the bundler's 1 MiB AIA limit is unaffected. A DPoP proof carries the key
  and the signature: 5929, 8252 and 11147 bytes for ML-DSA-44/65/87 (measured),
  which can exceed the header limit of an HTTP server or proxy (commonly 8 KB).
- **FIPS builds.** With `GOFIPS140` and the v1.0.0 module, `crypto/mldsa`
  returns errors; providers must surface that as a clear error, not a
  panic.
- **Fixtures.** When this was designed there was no local emulator for KMS
  ML-DSA and no software token with ML-DSA in CI, so the tests of those
  providers relied on in-process fakes. Since v2.1 both fixtures have it:
  softhsm2pqc for `crypto11` and local-kms 4.0.0-rc.2, a release candidate,
  for `awskmscrypto`. Google Cloud KMS has no emulator: `gcpkmscrypto` runs
  on its in-process fake. The gated integration tests skip when the fixture
  is absent (`internal/testenv`).
- **Hash-based call sites.** Every `h.Sum(nil)` followed by `Sign` is a
  latent bug for ML-DSA keys; the inventory lists them (`SignProof`,
  `jwt`, OCSP). Add a test per site that an ML-DSA key is either handled
  or rejected with an error, never a panic.
- **API drift.** The AWS and GCP request shapes for PQ algorithms (RAW vs
  EXTERNAL_MU, `data` vs `digest`) are taken from the SDK types and
  documentation. AWS passed against the live service on 2026-11-09; GCP is still
  to confirm, and cannot be while Cloud KMS has no ML-DSA for HSM keys
  (roadmap 3.2).
