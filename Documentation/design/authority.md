# authority: design

## Purpose and position

`authority` is an in-process Certification Authority: it loads issuers and
certificate profiles from YAML, JSON or TOML, builds `Issuer` objects whose
private keys come from `cryptoprov` (PEM or `pkcs11:` URI) and whose chains
are verified by `certutil`, issues X.509 certificates from PEM CSRs under a
named profile, signs OCSP responses directly or through a delegated
responder, and bootstraps self-signed roots. It depends on `csr`,
`certutil`, `cryptoprov` (and `inmemcrypto` for the delegated responder
key), `oid` and `metricskey`. Nothing in the library depends on it; it is
the top of the stack for a CA service built on this module.

The detailed signing rules (field ownership, extension precedence,
validity envelope, OCSP renewal) are in
[`authority/README.md`](../../authority/README.md) and the invariants in
the [code map](../codemap.md#package-authority); this document explains
the structure and the reasons.

## Core abstractions

```mermaid
flowchart TD
    cfg["ca-config.yaml / .json / .toml<br/>Config{Authority{Issuers, root bundles}, Profiles}"] -->|LoadConfig + Validate| C[Config]
    C -->|NewAuthority| A["Authority<br/>immutable registry snapshot (atomic.Pointer):<br/>issuers by label, profile, SKID, key hash, name hash"]
    C -->|"NewIssuerWithBundles(cfg, *cryptoprov.Crypto)"| I["Issuer<br/>signer (crypto.Signer), sigAlgo, bundle,<br/>AIA/CRL/OCSP URLs, keyHash/nameHash, keyInfo,<br/>profiles (RWMutex), OCSP responders"]
    K["cryptoprov.Crypto.NewSignerFromFromFile<br/>(PEM or pkcs11: URI)"] --> I
    B["certutil.VerifyBundleFromPEM<br/>(cert, CA bundle, root bundle)"] --> I
    I --> S["Issuer.Sign(ctx, csr.SignRequest) → *x509.Certificate, PEM"]
    I --> O["Issuer.SignOCSP(ctx, …) → DER response<br/>caResponder (CA key) or delegated responder"]
    I --> P["SignProof(ctx, …) / VerifyProof<br/>detached signature over data"]
    R["NewRoot(profile, cfg, provider, req)"] -->|"csr.Provider.GenerateKeyAndRequest → self-sign"| S
```

| Abstraction             | File            | Role                                                                                                                                                      |
| ----------------------- | --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Config`, `IssuerConfig`, `CertProfile`, `AIAConfig` | `config.go` | Declarative CA: issuer label, type, cert/key/bundle files, AIA URL templates (`${ISSUER_ID}`/`:ISSUER_ID` → issuer SKID), expiries, `allowed_profiles`; profiles with usages, CA constraints, name regexes, `allowed_fields`, `allowed_extensions`, policies, raw extensions, expiry, min_expiry and backdate. `Validate` compiles regexes and rejects colliding OIDs. |
| `Authority`             | `authority.go`  | Registry of issuers and profiles with lock-free lookups; copy-on-write under a mutex for `AddIssuer`/`AddProfile`.                                        |
| `Issuer`                | `issuer.go`     | One signing key and chain. `sigAlgo` is fixed at construction by `csr.DefaultSigAlgo(signer)`; `keyInfo` (type, size, hash) by `certutil.NewKeyInfo`; `keyHash`/`nameHash` per hash for OCSP `CertID` matching. |
| `Issuer.Sign`           | `issuer.go`     | The issuance pipeline: parse and verify CSR, copy permitted fields, merge RA subject, regex checks, extension precedence (profile > RA > CSR), `fillTemplate`, `x509.CreateCertificate`. |
| OCSP responders         | `ocsp.go`       | `caResponder` (immutable) and a delegated responder (atomic snapshot, renewed one at a time apart from its callers, in a renewal call they share, in-memory key, P-256 by default, issued by `Sign` with the delegated profile). `SignOCSP` builds the response with `certutil.CreateOCSPResponse`. |
| `NewRoot`, `Issuer.GenCert` | `root.go`, `util.go` | Bootstrap: generate a key through a `cryptoprov.Provider`, build a CSR with `csr`, self-sign (root) or sign with an issuer (GenCert), write files (`.key` 0600, existing files renamed `.bak`). |
| `Issuer.Prepare`, `PreparedCertificate` | `prepare.go` | A certificate that is checked before it is signed. `Prepare` runs the pipeline of `Sign` up to the signature and keeps the template, so `PreparedCertificate.Sign` signs what `Certificate` showed, serial number and validity included, and the request is parsed and verified once. One serial number gives one certificate: `Sign` succeeds once, and a failed signature may be repeated. The validity is the one of the time of `Prepare`, so it is refused after `MaxPreparedAge` (1 minute). |
| `Issuer.Preview`, `PreviewRoot` | `preview.go` | What `Sign` and `NewRoot` would sign, for a review before the CA key is used. They run the same code up to `x509.CreateCertificate`, whose signer is a `tbsRecorder`: it keeps the TBSCertificate and refuses to sign. The result is parsed with an empty signature. A root has a placeholder public key of its algorithm and size, because its key is not made yet. |

## Main flow: issuing a certificate

```mermaid
sequenceDiagram
    participant RA as RA (trusted)
    participant I as Issuer.Sign
    participant CSR as csr.ParsePEM
    participant X as x509.CreateCertificate
    RA->>I: SignRequest{Request, Profile, Subject?, SAN?, Extensions?, NotBefore?, NotAfter?}
    I->>I: profile lookup (default), snapshot
    I->>CSR: parse + CheckSignature
    CSR-->>I: template (public key, subject, SANs, raw extensions)
    I->>I: copy fields per allowed_fields; validate SANs; merge RA subject; regexes
    I->>I: extensions: profile (dup OID fails) → RA (only the allow-list) → CSR (only the allow-list; profile-owned OIDs always dropped)
    I->>I: fillTemplate: validity window, KU/EKU, CA constraints, SKI, AIA/CRL/OCSP URLs, policies, OCSP no-check
    I->>X: CreateCertificate(template, issuerCert, csrPublicKey, issuerSigner)
    X-->>I: DER
    I-->>RA: *x509.Certificate, PEM
```

## Design decisions

- **Trusted RA, untrusted CSR.** The `SignRequest` may set subject, SANs
  and extensions because it comes from the service that authenticated the
  requester; the CSR only contributes what the profile's `allowed_fields`
  and `allowed_extensions` permit, and never the policy-bearing
  extensions (XPKI-049). This is the security boundary of the package.
- **One rule for the extensions of a request.** A profile lists them in
  `allowed_extensions`, for the RA and for the CSR, and an extension that is not
  listed fails the request. An empty list allows none: a profile that says
  nothing grants nothing. Nothing is dropped for not being listed, so a
  certificate has what was asked for or there is none. Only the policy-bearing
  extensions of a CSR are ignored, because common tools write them in every
  request and the profile decides them.
- **Profiles own policy, issuers own identity.** A profile says what a
  certificate may contain; an issuer says who signs and where AIA points.
  Profiles attach to issuers by label or wildcard, filtered by
  `allowed_profiles` (XPKI-057), so one config can drive several CAs.
- **Immutable snapshots for hot paths.** `Authority` lookups and profile
  reads are lock-free; mutation is rare (`AddIssuer`, `AddProfile`) and
  copies. Registered profiles are shared and must not be modified
  (XPKI-055).
- **Signature algorithm fixed per issuer.** `sigAlgo` is derived once
  from the signer (`csr.DefaultSigAlgo`), so a KMS key that only signs
  SHA-256 is never asked for SHA-384 (XPKI-114), and every certificate of
  an issuer carries the same algorithm.
- **OCSP never falls back to the CA key when delegated.** A delegated
  responder that cannot be renewed yields an error, not a CA-signed
  response (XPKI-051/052/053). Renewal is single-flight and callers with
  a still-valid responder never wait. It runs apart from the request that
  starts it, under a one-minute bound of its own: a request deadline shorter
  than a KMS signature or a key generation neither aborts it nor starts
  another one.
- **Validity is rejected, not adjusted** (XPKI-054), except for clipping
  to the issuer's `NotAfter`, which is the only safe adjustment.
- **An error says whose it is, with one sentinel.** `csr.ErrInvalidRequest`
  matches every error the request causes, in `csr` and in `authority`, and
  never one of the key, its provider or the configuration
  ([table](../../authority/README.md#errors-of-a-request)). The text is not
  the contract: the same check, with the same words, applies to an extension of
  the request and to one of the profile, so an error is marked where the
  origin of the value is known (`refused`, `extensionError`), not where it is
  detected. `x509.CreateCertificate` has one error for a value it cannot encode
  and for a key that does not sign; `createError` then makes the certificate
  again with a `tbsRecorder` in the place of the key, with and without the values
  of the request. It is the request's error when only the first fails, so an
  issuer or a profile that is at fault too is never hidden by a bad request.
  An error of the certificate the issuer requests for its own OCSP responder
  loses the mark (`notRequested`).
- **The name of a profile in an error is a property of the profile.**
  `CertProfile.DisplayName` replaces the registered name in the messages. The
  alternative, a typed error with the profile and the reason, was not built: each
  caller would take the error apart and write the message again, and lose the
  context that the code in between added.
- **Hash choices.** `supportedKeyHash` (SHA-1, SHA-256, SHA-384, SHA-512)
  precomputes `CertID` hashes for OCSP lookups, SHA-1 included because
  RFC 6960 clients send it. `SignProof` uses `keyInfo.Hash`, the hash
  `certutil.NewKeyInfo` pairs with the key size.

## Extension points

- **Issuer types** (`IssuerConfig.Type`) are labels for the operator; the
  package applies no type-specific logic.
- **New profile fields** go in `CertProfile` with `Validate` rules and a
  row in the README extension table; new template fields are set in
  `fillTemplate`.
- **Extensions without a profile field** go in the `extensions` of a
  profile, as DER (`value`) or, for an extension the `oid` package has a Go
  type for, as typed `content`; `Validate` encodes each one. A new
  extension type is registered in `oid` and needs no change here
  ([extensions](extensions.md)).
- **Revocation.** The package signs OCSP responses and carries CRL
  expiry/renewal settings and URLs; CRL generation itself is the
  consumer's (`x509.CreateRevocationList` with `Issuer.Signer()`).

## Testing

`authority_test.go` (suite) generates a chain with `testca` into
`/tmp/xpki/certs` for `testdata/ca-config.dev.yaml`; only `TestNewRoot`
needs local-kms and is gated. Policy tests (`issuer_policy_test.go`) use
hostile signed CSRs; OCSP tests cover renewal, failure and concurrency with
a gated `countingSigner`.

## Post-quantum readiness

Implemented in v1.1:

- `CreateIssuer` accepts an ML-DSA signer (`certutil.NewKeyInfo` reports
  type `ML-DSA`, the parameter set as `KeySize` and no hash) and signs
  certificates and CRLs with `x509.MLDSA44/65/87` through
  `csr.DefaultSigAlgo`. An ML-DSA issuer certifies classical and ML-DSA
  keys alike, and a classical issuer certifies ML-DSA keys.
- `SignProof` signs the data itself with an ML-DSA key (nil options) and
  `VerifyProof` switches on the public key type (`mldsa.Verify`), so an
  unknown key type is an error instead of a type-assertion panic.
- OCSP (decision D5): `SignOCSP` signs with an ML-DSA CA key or
  responder through `certutil.CreateOCSPResponse`. The delegated responder key
  is P-256 by default, certified by whatever the CA key is, because
  `golang.org/x/crypto/ocsp` cannot verify an ML-DSA response signature. It
  still needs ML-DSA for the responder's certificate under an ML-DSA CA, which
  Go 1.27's `crypto/x509` provides, so a client with no ML-DSA at all cannot
  validate either form. `aia.delegated_ocsp_key_algo` and
  `aia.delegated_ocsp_key_size` select another key. `CreateIssuer` validates them,
  and rejects a delegated profile whose `allowed_key_algorithms` excludes the
  responder key. Relying parties read ML-DSA responses with
  `certutil.ParseOCSPResponse` or OpenSSL 3.5.
- `CertProfile.AllowedKeyAlgorithms` (`allowed_key_algorithms`: `rsa`,
  `ecdsa`, `ed25519`, `ml-dsa`; decision D7) restricts the public key
  algorithm of a CSR; empty keeps every key x509 can certify. `Validate`
  rejects unknown names and `Sign` fails with `public key algorithm X is
  not allowed by profile P`.
- `signWithProfile` rejects an ML-DSA certificate that would carry a key usage
  RFC 9881 §5 forbids (`key encipherment`, `data encipherment`, `key agreement`,
  `encipher only`, `decipher only`). It checks the final template, where a raw
  key usage extension from the profile or the `SignRequest` overrides `usages`.
  `validateDelegatedOCSPProfile` applies the rule to an ML-DSA responder.
- `testdata/csrprofiles/mldsa_server.yaml` is the ML-DSA request sample.

