# authority package

In-process Certification Authority: configuration and profiles, issuers,
certificate signing (`Issuer.Sign`), OCSP signing and root bootstrap. See
[`Documentation/api/authority.md`](../Documentation/api/authority.md) for the
API and [`Documentation/codemap.md`](../Documentation/codemap.md) for
invariants.

## Configuration flow

```mermaid
flowchart LR
    cfg["ca-config.yaml / .json / .toml"] -->|LoadConfig| C[Config]
    C -->|"issuerHasProfile: profile → issuer"| IC["IssuerConfig.Profiles"]
    C -->|Validate| P["CertProfile.Validate: expiry, usages, regexes, extension OIDs"]
    IC -->|"NewAuthority → NewIssuerWithBundles"| I[Issuer]
    I -->|"signer from cryptoprov, chain from certutil"| I
    I -->|"AddIssuer"| A["Authority: by label, profile, SKID, key/name hash"]
    I -->|"CreateDelegatedOCSPSigner"| R[OCSP responder]
```

A profile attaches to an issuer as follows (`issuerHasProfile`):

| Profile `issuer_label` | Issuer `allowed_profiles` empty | Issuer `allowed_profiles` populated |
| ---------------------- | ------------------------------- | ----------------------------------- |
| the issuer's label     | attached                        | attached only if listed             |
| `"*"` (wildcard)       | not attached                    | attached only if listed             |
| another label          | not attached                    | not attached                        |

With a single issuer, profiles without `issuer_label` take that issuer's label.
A populated `allowed_profiles` must include the issuer's
`aia.delegated_ocsp_profile`, otherwise `LoadConfig` fails.

## OCSP responder

Without `aia.delegated_ocsp_profile`, `SignOCSP` signs with the CA key.
With it, the issuer signs responses with a delegated responder: an in-memory
P-256 key and a certificate issued by `Sign` with that profile. The profile
needs the `ocsp signing` usage; `ocsp_no_check` keeps AIA and CRL URLs out of
the certificate.

- The profile must exist, must not be a CA profile, its extended key usage
  must include OCSP signing, and its `expiry` must exceed `aia.ocsp_expiry`
  plus the profile `backdate` (default 5m) plus 1m, because NotBefore is
  backdated from the current minute; otherwise `NewIssuer`/`CreateIssuer`
  fails. A raw EKU in the profile's `extensions`
  overrides `usages`, so it is decoded and must list `id-kp-OCSPSigning`.
  The profile is checked again before each issuance, so replacing it with
  `AddProfile` cannot produce an invalid responder: that renewal fails.
- `NewIssuer` issues the first responder and fails if it cannot.
- A responder is renewed when it expires within `aia.ocsp_expiry`. One
  caller renews; callers that hold a still-valid responder keep using it
  instead of waiting.
- If renewal fails, `SignOCSP` logs the error and keeps using the cached
  responder while it is still valid when the attempt ends, retrying at most
  once a minute after that. With no valid
  responder it returns an error; it never falls back to the CA key. Callers
  that were waiting for a failed attempt share its error instead of retrying
  one after another. `CreateDelegatedOCSPSigner` waits for a renewal in
  progress and returns the last renewal error while renewal is overdue.
- When the CA expires within `aia.ocsp_expiry`, each responder is capped at
  the CA's `NotAfter` and re-issued at most once a minute.
- A delegated response's `NextUpdate` is capped at the responder's
  `NotAfter`, and a `ThisUpdate` at or after it is rejected.
- The delegated responder has an in-memory ECDSA P-256 key unless
  `aia.delegated_ocsp_key_algo` (`RSA`, `ECDSA`, `ML-DSA`) and
  `aia.delegated_ocsp_key_size` (bits, curve size or parameter set) select
  another; the delegated profile's `allowed_key_algorithms` must admit it, and
  for an ML-DSA key its key usages must suit one (see "Key algorithm policy").
- An ML-DSA (FIPS 204) key signs OCSP responses, as the CA key or as the
  responder key. `golang.org/x/crypto/ocsp` cannot verify such a response:
  relying parties read it with `certutil.ParseOCSPResponse` or OpenSSL 3.5. An
  ML-DSA CA keeps a classical signature on its responses with the default P-256
  delegated responder, which `golang.org/x/crypto/ocsp` verifies. The responder's
  certificate is still signed by the CA, so a client that cannot verify ML-DSA at
  all cannot validate either form.

## Signing pipeline

`Issuer.Sign(ctx, csr.SignRequest)` treats the **SignRequest** as coming from a
trusted registration authority (RA) and the **CSR** as untrusted.

```mermaid
flowchart TD
    S["SignRequest (trusted RA)"] --> P{"profile lookup (default)"}
    P --> CSR["csr.ParsePEM: verify CSR signature"]
    CSR --> F["copy CSR fields permitted by allowed_fields (nil = subject + all SANs)"]
    F --> N["merge RA Subject; check allowed_names / dns / email / uri regexes"]
    N --> E1["add profile extensions (a repeated OID fails)"]
    E1 --> E2["add RA extensions: an OID that is not in the allow-list fails; skip OIDs already set"]
    E2 --> E3["filter CSR extensions: drop profile-owned OIDs; any other that is not in the allow-list fails"]
    E3 --> SAN["RA SAN, if set, replaces SANs"]
    SAN --> T["fillTemplate: validity window, KU/EKU, CA constraints, SKI, AIA/CRL/OCSP URLs, policies, OCSP no-check"]
    T --> E4["append accepted CSR extensions not already produced"]
    E4 --> X["clip NotAfter to the issuer NotAfter, then x509.CreateCertificate"]
```

`x509.CreateCertificate` lets `ExtraExtensions` override the extensions it
would build from template fields (KU, EKU, basic constraints, SKI/AKI, SAN,
AIA, CRL DP). A kept raw extension for one of those OIDs, whether from the
profile `extensions` or an allow-listed SignRequest, therefore replaces the
value derived from the profile. The CSR rules below exist for that reason.

### Where each extension comes from

| Extension                                             | Profile                                    | SignRequest (trusted)             | CSR (untrusted)                                                   |
| ----------------------------------------------------- | ------------------------------------------ | --------------------------------- | ----------------------------------------------------------------- |
| Key usage `2.5.29.15`, EKU `2.5.29.37`                | `usages` (or raw `extensions`)             | if allow-listed; overrides        | never                                                             |
| Basic constraints `2.5.29.19`                         | `ca_constraint`                            | if allow-listed; overrides        | never (also stripped by `csr.Parse`)                              |
| SKI `2.5.29.14`, AKI `2.5.29.35`                      | computed from the keys                     | if allow-listed; overrides        | never                                                             |
| SAN `2.5.29.17`                                       | built from permitted names                 | `SAN` field or allow-listed raw   | never as raw; names via `allowed_fields` and regexes              |
| OCSP no-check `1.3.6.1.5.5.7.48.1.5`                  | `ocsp_no_check` (wins)                     | if allow-listed                   | never                                                             |
| Certificate policies `2.5.29.32`                      | `policies` (wins)                          | if allow-listed                   | if allow-listed and neither the profile nor the SignRequest sets it |
| AIA `1.3.6.1.5.5.7.1.1`, CRL DP `2.5.29.31`           | issuer `aia` URLs                          | if allow-listed; overrides        | if allow-listed and the issuer generates none                     |
| any other OID                                         | raw `extensions` (wins)                    | if allow-listed                   | if allow-listed                                                   |

- **Allow-list.** `allowed_extensions` is the only rule for the extensions of a
  request, in the SignRequest and in the CSR. One that is not listed fails the
  request, and an empty list allows none. Nothing drops it silently.
- **Profile-owned OIDs.** "never" rows are dropped silently from the CSR even
  when allow-listed.
- **Precedence per OID.** The issued certificate has exactly one extension per
  OID. Raw extensions are kept in the order profile `extensions`, SignRequest,
  CSR; the first one for an OID wins. Profile `policies` and `ocsp_no_check`
  then replace any raw copy. For the other template-built OIDs a kept raw
  extension overrides the profile-derived value, as the table shows.

### Writing a profile extension

An entry of `extensions` (in a profile, a `SignRequest` or a CSR profile) is
"raw" in the tables above whatever way its value is written:

```yaml
extensions:
  - id: tn auth list # a name registered in oid, or 1.3.6.1.5.5.7.1.26
    critical: false
    content: # the decoded value, for an extension oid has a Go type for
      - spc: "1234"
  - id: 1.2.3.4.5
    critical: true
    value: hex:0500 # the DER of the value: hex:, base64: or bare
allowed_extensions:
  - subject alt name
  - 1.2.3.4.5
```

- `content` and `value` are exclusive, and one of them is required; an
  extension whose value is NULL is `content: {}`. `content` needs an extension with a
  registered type (`oid.Extensions()` lists them); `value` works for every
  identifier and is issued as written.
- `Validate`, and so `LoadConfig`, encodes every profile extension: a value
  that is not hex or base64, or content the extension does not allow (an
  unknown key usage name, an empty list, a telephone number that is not
  digits), fails the configuration.
- Quote strings YAML reads as another type: `spc: "0123"`.
- `xpki-tool cert info --extensions` prints the extensions of a certificate
  in this syntax, so a printed extension can be copied into a profile.

The types and their YAML form:
[`Documentation/design/extensions.md`](../Documentation/design/extensions.md);
samples: `testdata/ca-config.extensions.yaml` and
`testdata/csrprofiles/shaken_sp.yaml`.

### Validity

| Request                  | Result                                                                  |
| ------------------------ | ----------------------------------------------------------------------- |
| no times                 | NotBefore = now (rounded to a minute) − `backdate` (default 5m); NotAfter = NotBefore + `expiry` |
| explicit NotBefore       | must be ≥ now − `backdate`; a future NotBefore is allowed              |
| explicit NotAfter        | must be after NotBefore and after now, and `min_expiry` ≤ NotAfter − NotBefore ≤ `expiry` |
| beyond the issuer        | NotAfter is clipped to the issuer NotAfter; fails if the issuer has expired, or if less than `min_expiry` remains |

Invalid windows are rejected, never adjusted. The times are cut to whole seconds,
as a certificate has them, before they are checked. `expiry` is the default validity
and the longest one. `min_expiry` is the shortest one, from NotBefore to
NotAfter, so it includes the `backdate`; without it there is none, and a
certificate of an issuer that ends soon may be valid for minutes.
`delegated_ocsp_profile` must not set it: a responder certificate ends with its
issuer. `Validate` refuses a negative `expiry` or `min_expiry`, and a
`min_expiry` over `expiry`. A profile without `expiry`
(only possible when added without `Validate`) needs an explicit NotAfter and
has no upper bound.

### Key algorithm policy

`allowed_key_algorithms` lists the public key algorithms a CSR may carry:
`rsa`, `ecdsa`, `ed25519` or `ml-dsa` (case-insensitive). An empty list
keeps the default, every key type `crypto/x509` can certify. A CSR whose key
is not listed fails with `public key algorithm X is not allowed by profile
P`, so a profile can be post-quantum only or classical only:

```yaml
profiles:
  server-pq:
    expiry: 168h
    usages: [digital signature, server auth]
    allowed_key_algorithms: [ml-dsa]
```

The issuer's own key is not subject to the list; an ML-DSA issuer certifies
RSA, ECDSA and ML-DSA keys, and a classical issuer certifies ML-DSA keys.

A certificate for an ML-DSA key must not carry `key encipherment`, `data
encipherment`, `key agreement`, `encipher only` or `decipher only` (RFC 9881 §5).
Such a request fails with `profile P: key usage not allowed for an ML-DSA key:
...`, whether the usage comes from `usages` or a raw key usage extension; the bits
are not dropped. A profile with `usages: [signing, key encipherment, server auth]`
keeps working for RSA and ECDSA keys, and ML-DSA keys need their own profile.

### Errors of a request

`errors.Is(err, csr.ErrInvalidRequest)` tells an error that the request causes
from a failure of the issuer, for `Sign`, `Prepare`, `Preview`, `PreviewRoot` and
`NewRoot`. The message is that of the cause. `ErrPreparedExpired` and
`ErrPreparedSigned` of `PreparedCertificate.Sign` are not errors of the request.

| The request causes it (`ErrInvalidRequest`)                                                   | The issuer does                                                                          |
| --------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| a CSR that does not parse or whose signature is wrong                                         | the CA key does not sign, or the context ends                                            |
| a profile that the issuer does not have, or one of a leaf for a root                          | the key provider makes no key for a root                                                 |
| a name, a key algorithm or an extension that is invalid or not allowed                        | a profile without expiry or usages, or with an invalid expiry, policies or extensions    |
| a `NotBefore` or `NotAfter` outside the profile, or a `NotBefore` after the end of a valid CA | the CA certificate has expired, or ends before the `min_expiry` of the profile           |
| a subject or an extension that X.509 cannot encode or parse                                   | the same in an extension of the profile, which replaces the one of the request           |
| an ML-DSA key with a profile whose key usages do not suit one                                 | a refused certificate of the delegated OCSP responder: `SignOCSP` has no such request    |

The errors name the profile as it is registered. An application that registers
profiles under internal names sets `CertProfile.DisplayName`, which the errors
have instead; `unsupported profile: X` has the name of the request, since there
is no profile. A configuration file cannot set it. The logs and the errors of a
configuration (`Config.Validate`, `delegated_ocsp_profile`) keep the registered
name. When the issuer or the profile is at fault as well as the request, the
error is not `ErrInvalidRequest`.
