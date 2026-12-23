# xpki v2.0 release notes

v2.0 replaces the key management contract of `cryptoprov`. `KeyManager` lists
keys by page and filter, fills only the fields a caller asks for and never
fetches a public key in a listing; `KeyGenerator` creates every key through
one `GenerateKey`; and every method takes a `context.Context`. The contract
was shaped for cloud KMS and still fits a PKCS#11 token. It is roadmap item
12; the design, what each provider does for a listing and the decisions K1 to
K12 are in [`Documentation/design/keymanager.md`](design/keymanager.md).
The signing path takes a context too (roadmap item 1): every key of the
providers is a `cryptoprov.ContextSigner`, and the functions that sign with
a CA or CSR key take `ctx`. `certutil.VerifyOCSPResponder` checks that an
OCSP response comes from a responder the CA authorized (roadmap item 11).
`jwt.RemoteKeySet` gives fetched JWKS keys a lifetime and refreshes them
before it ends, so keys an issuer removes stop being accepted (roadmap item
5). `cryptoprov`, `crypto11` and `hsm-tool` decode YAML with the maintained
`go.yaml.in/yaml/v3`, and `dataprotection` derives its key with the standard
library `crypto/hkdf` (roadmap item 8). `jwt/dpop` detects replayed proofs
across the instances of a server through a store they share, and issues and
checks server nonces (roadmap item 4). `oid` gives the common X.509
extensions Go types and names: a certificate profile writes an extension as
its decoded content, and `print.Certificate` shows what the extensions say
([design](design/extensions.md)). The build of a binary can leave out the
key providers it does not run on, with the tags `xpki_without_aws`,
`xpki_without_gcp` and `xpki_without_pkcs11`, and a program that imports
`crypto11` builds without cgo (roadmap items 14.1 to 14.3).

It is a **breaking** release for every client: the module path is
`github.com/effective-security/xpki/v2`. A `release-v1`
branch is cut from the last v1 commit when a v1 fix is requested.

The listings ran against the real AWS KMS and Google Cloud KMS on
2026-11-12, see "Validation". Three runs are still open there: the AWS
Resource Groups Tagging API (`TagSearch`), the RSA and ECDSA key flow on
Google Cloud KMS, and the PKCS#11 v3.2 token. ML-DSA on Google Cloud KMS is
not available: the service does not offer it for HSM keys, see "Constraints".

## Breaking changes

### Module

- The module is `github.com/effective-security/xpki/v2`. Every import path
  gains `/v2`; the `-X` linker flag of the CLIs is
  `github.com/effective-security/xpki/v2/internal/version.build`. The `xlog`
  logger namespace stays `github.com/effective-security/xpki`, so log level
  configuration does not change.

### cryptoprov

- `KeyGenerator` is `GenerateKey(ctx, *GenerateKeyRequest)`,
  `GetKey(ctx, keyID)`, `IdentifyKey(ctx, key)` and `ExportKey(ctx, keyID)`.
  `GenerateRSAKey`, `GenerateECDSAKey` and `GenerateMLDSAKey` are removed. A
  request names the key `Type` (`certutil.KeyTypeRSA`, `KeyTypeECDSA`,
  `KeyTypeMLDSA`), its `Size` (RSA bits, curve size 256, 384 or 521, ML-DSA
  parameter set 44, 65 or 87), its `Usage` (zero means `KeyUsageSign`) and
  its `Tags`. `KeyUsageSign` and `KeyUsageEncrypt` are 1 and 2, the values the
  `purpose int` of v1 had.
- `KeyManager` is `ListKeys(ctx, *ListKeysRequest)`,
  `KeyInfo(ctx, keyID, fields)` and `DestroyKey(ctx, keyID)`. `CurrentSlotID`,
  `EnumTokens`, `EnumKeys`, `DestroyKeyPairOnSlot` and `FindKeyPairOnSlot` are
  removed. Slots are in the optional `TokenManager` (`ListTokens`, `Token`),
  which only `crypto11` implements.
- `KeyInfo(…, includePublic bool)` became a field mask: `KeyFieldMetadata`,
  `KeyFieldState`, `KeyFieldTags` and, for `KeyInfo` only, `KeyFieldPublicKey`.
- `KeyInfo` has new typed fields: `Name`, `Size`, `Usage`, `State` and `Tags`.
  `Label` is the label on every provider (see Google Cloud KMS below), and
  `Type` is empty for a key family the module does not use (symmetric, HMAC,
  secp256k1, Ed25519), whose native spec is in `Meta`.
- `TokenInfo` has `Current`, the token the provider is logged in to.
- `Crypto.LoadPrivateKey`, `NewSignerFromFromFile`, `NewSignerFromPEM`,
  `LoadTLSKeyPair` and `TLSKeyPair` take `ctx` as their first argument.
- A missing key is reported with `ErrKeyNotFound`, a request the backend
  cannot serve with `ErrNotSupported` and a foreign page token with
  `ErrInvalidPageToken`; match them with `errors.Is`. Error texts changed
  where a v1 method was replaced.
- There is no default state filter: a listing returns keys in every state,
  including an AWS key pending deletion and a Google Cloud key whose versions
  are destroyed, unless `KeyFilter.States` says otherwise. v1 hid AWS keys
  pending deletion and Google Cloud keys with a primary version that was not
  enabled.

### crypto11

- `GenerateRSAKey`, `GenerateECDSAKey` and `GenerateMLDSAKey` are replaced by
  `GenerateKey`; `EnumTokens` by `ListTokens`; `EnumKeys`, `KeyInfo` and
  `DestroyKeyPairOnSlot` by `ListKeys`, `KeyInfo` and `DestroyKey`, which work
  on the token the library is logged in to, and by `Token(slotID)` for
  another slot.
- The helpers that borrow a pooled session take `ctx` first:
  `GenerateRSAKeyPair`, `GenerateRSAKeyPairWithLabel`,
  `GenerateRSAKeyPairOnSlot`, the ECDSA and ML-DSA equivalents, `FindKeyPair`,
  `FindKeyPairOnSlot` and `Identify`. The `…OnSession` variants do not.
- `KeyPurpose` and its constants `Undefined`, `Signing` and `Encryption` are
  removed; the RSA helpers take a `cryptoprov.KeyUsage`.
- **Behavior**: an RSA key is created with both permissions set explicitly,
  the one that was not asked for to false. v1 set only the requested one to
  true and left the other to the token, which is true on SoftHSM, so a
  "signing" key could decrypt and reported both usages. A key generated with
  usage zero through the helpers still gets the token's defaults. Keys that
  exist are not changed.
- The session-level `ListKeys(session, class, type)` and
  `FindKeys(session, label, class, type)` are removed.
- `BytesToUlong`, deprecated since v1.0, is removed.
- `PKCS11Object.Handle` is a method. It returns the current handle, which
  follows the refresh after a logout; the field is unexported.
- The error of destroying a missing key is prefixed with
  `unable to destroy key "<id>"`.

### awskmscrypto

- `KmsClient` gained `ListAliases` and `ListResourceTags`; a test double of
  it must add them. `TaggingClient` and `TaggingClientFactory` are new.
- **Behavior**: a label filter finds a key through the alias `GenerateKey`
  gave it, not by reading the description of every key (decision K4). A key
  that has only a matching description, such as one created outside xpki or
  one whose alias could not be created, is not found unless the token config
  sets `LabelSearch=scan`, which restores the v1 scan, or `TagSearch=true`,
  which also finds keys by their `xpki-label` tag.
- `ListKeys` lists keys of every usage and state. The v1 `EnumKeys` listed
  `SIGN_VERIFY` keys that were not pending deletion; ask for that with
  `Filter.Usage: KeyUsageSign` and `Filter.States`.
- `KeyInfo.ID` is the key id whatever name the key was asked by (alias, ARN),
  and `Name` is the ARN. `Meta` gained `manager` and `spec`.
- An invalid value of a listing attribute fails `Init`.
- A secp256k1 key has an empty `Type` (v1: `ECDSA`).

### gcpkmscrypto

- **Behavior**: `KeyInfo.Label` is the value of the `label` label. v1
  returned `protection=…,label=…,k=v`; the labels are now in `Tags` and the
  protection level in `Meta["protection"]`.
- `KeyInfo.ID` keeps the version when the key was asked for by version
  (`K/cryptoKeyVersions/N`); v1 returned `K`.
- `KeyInfo` reads a version only when the ID names one or the mask has
  `KeyFieldState` or `KeyFieldPublicKey`. Without them `State` and
  `CurrentVersionID` are empty for an asymmetric key.
- Keys with the algorithm `EC_SIGN_SECP256K1_SHA256` or `EC_SIGN_ED25519`
  have an empty `Type` (v1: `ECDSA`).
- `GenerateKey` returns an error that is `cryptoprov.ErrNotSupported` when
  KMS refuses the algorithm at the HSM protection level (`INVALID_ARGUMENT`
  with the reason `ALGORITHM_NOT_SUPPORTED_FOR_PROTECTION_LEVEL`). The KMS
  error and its gRPC status are kept in the chain. Any other
  `INVALID_ARGUMENT` is returned as before.

### inmemcrypto, testprov

- Both are `cryptoprov.KeyManager`s. The handle of `inmemcrypto` implements
  `crypto.Decrypter`, as the one of `testprov` did.

### csr

- `KeyRequestGen.Generate` and `KeyRequest.Generate` take `ctx`, as do
  `Provider.GenerateKeyAndRequest` and `Provider.CreateRequestAndExportKey`.
- `SetSAN`, deprecated since v1.0, is removed; use `ApplySAN`, which reports
  the invalid names.
- `Provider.SignRequest` takes `ctx` as its first argument; it bounds the
  signature of the CSR, as it does in `GenerateKeyAndRequest` and
  `CreateRequestAndExportKey`.
- **Behavior**: `KeyRequest.Validate` (and so `Generate`) rejects a purpose
  other than `Undefined`, `SigningKey` and `EncryptionKey` (`invalid key
  purpose: 3`), and an `EncryptionKey` purpose for ECDSA (`unsupported key
  purpose: 2, ECDSA keys are signing keys`), as it already did for ML-DSA.
  v1 created a signing key for an ECDSA encryption request; a configuration
  or `hsm key generate --purpose ENCRYPT --algo ECDSA` that relied on that
  must ask for `SIGN` (or no purpose) instead.

- **Behavior**: `X509Extension` has a `Content` field and its own
  `UnmarshalJSON` and `UnmarshalYAML`; code that builds one with unkeyed
  fields no longer compiles. Its `value` is left out of JSON and YAML when
  empty (it was `"value": ""`).
- **Behavior**: `X509Extension.GetValue` rejects an extension without a
  value (`extension <oid>: value or content is required`); it returned an
  empty value, which is not DER, and a certificate or a request carried it.
- **Behavior**: `OID` is written to YAML as a dotted string, as it is to
  JSON (`yaml.Marshal` wrote a list of numbers, which `OID` did not read
  back), and is read from JSON and YAML as dotted decimals or as a name
  registered in `oid`. `ParseObjectIdentifier` is unchanged.

### authority

- **Behavior**: `CertProfile.Validate`, and so `LoadConfig`, encodes every
  extension of a profile. A `value` that is neither hex nor base64, which
  was reported at the first `Sign` with the profile, now fails the
  configuration (`invalid <name> profile: invalid
  extension <oid>: ...`).
- `NewRoot`, `NewIssuer`, `NewIssuerWithBundles`, `NewAuthority` and
  `Issuer.GenCert` take `ctx` as their first argument.
- `Issuer.Sign`, `SignProof`, `SignOCSP` and `CreateDelegatedOCSPSigner` take
  `ctx` as their first argument; it bounds the signature of the CA key (a KMS
  request, the wait for a PKCS#11 session) and the wait for a delegated OCSP
  responder renewal.
- **Behavior**: a delegated OCSP responder renewal runs apart from the
  request that starts it, bounded by one minute of its own, and every
  request that needs it shares its outcome. `SignOCSP` with a still-valid
  cached responder no longer waits for the renewal it starts: it signs with
  the cached responder while the new one is issued. A request without a
  usable responder, and `CreateDelegatedOCSPSigner`, wait no longer than
  their context; one that leaves does not fail the renewal for the others.

### jwt

- `NewProvider`, `LoadProvider` and `MustNewProvider` take `ctx` as their
  first argument.
- `RemoteKeySet`, which `NewParser` uses for a `jwks_uri`, no longer keeps
  fetched keys for the life of the process: it fetches the document again
  when its cache lifetime ends (1 hour at most by default) and stops
  accepting the keys the issuer removed. When the endpoint cannot be reached,
  it keeps the expired keys for 24 hours and then rejects every token until a
  fetch succeeds; v1 verified with the last keys it had.

### certutil

- `CreateOCSPResponse` takes `ctx` as its first argument; it bounds the
  signature of the response for classical and ML-DSA keys alike.
- The `HTTPClient` variable, deprecated and unread since v1.0, is removed;
  use `WithHTTPClient`.
- `Bundler.RootPool`, `IntermediatePool` and `KnownIssuers` are no longer
  fields. `RootPool()` and `IntermediatePool()` return copies of the current
  pools and `IsKnownIssuer(cert)` replaces the map.

### hsm-tool

- The key commands moved under `hsm key`: `hsm key list`, `hsm key info`,
  `hsm key generate` and `hsm key remove`. The v1 paths (`hsm list`, …) are
  a usage error, exit status 80.
- `hsm key list` lists the RSA, ECDSA and ML-DSA keys that are enabled or
  disabled. On AWS that adds RSA encryption keys to what v1 listed; on Google
  Cloud KMS it hides keys whose versions are destroyed and symmetric keys.
  `--all` lists every key type and `--state all` every state.
- `hsm key list` and `hsm key info` print new lines (`Name`, `Size`, `Usage`, `State`,
  `Tag`), and the provider details in name order.

### x/print, xpki-tool

- **Behavior**: the `Extensions:` section of `print.Certificate` (with
  `verboseExtensions`; `xpki-tool cert info --extensions`) and of
  `print.CertificateRequest` (`xpki-tool csr-info`) is a YAML list in the
  syntax of profile extensions, with decoded values. It was `critical:`,
  `oid: <oid> (<name>)` and `value: <hex>` lines for a certificate, with the
  usages and policy identifiers repeated, and a list of identifiers for a
  request:

  ```yaml
  Extensions:
    - id: 2.5.29.15 # Key Usage
      critical: true
      content:
        - signing
    - id: 1.3.6.1.5.5.7.1.26 # TN Auth List
      critical: false
      content:
        - spc: 969H
    - id: 1.3.999.1
      critical: false
      value: hex:0500
  ```

  The lines above `Extensions:` did not change. A script that reads the old
  lines must read the YAML instead.

### oid

- `DisplayName` is deprecated; `Name` knows every registered identifier.
  Four names it printed changed: `Subject KeyID` is `Subject Key Identifier`,
  `Authority KeyID` is `Authority Key Identifier`, `Extended KeyUsage` is
  `Extended Key Usage` and `CRL Distribution Point` is `CRL Distribution
  Points`; the old spellings are still read as names.

## New

- **Providers of a build** (roadmap items 14.1 to 14.3,
  [design](design/cryptoprov.md#provider-selection-at-build-time)). A binary
  links every provider package its source imports, and an application
  usually imports all three and runs on one. The build of a binary can now
  leave a provider out, with no change of source or configuration:

  | Build                                           | Leaves out                                    |
  | ----------------------------------------------- | --------------------------------------------- |
  | `-tags xpki_without_aws`                        | `awskmscrypto` and the AWS SDK                |
  | `-tags xpki_without_gcp`                        | `gcpkmscrypto`, the Cloud KMS client and gRPC |
  | `-tags xpki_without_pkcs11`, or `CGO_ENABLED=0` | `crypto11`, `miekg/pkcs11` and cgo            |

  The package of a provider that is left out is a stub. It keeps the loader
  (`crypto11.LoadProvider`; `ProviderName` and `KmsLoader` of the KMS
  packages) and registers it for the same manufacturer name, so a token
  config that names the provider fails when it is loaded, with an error
  that is the new `cryptoprov.ErrProviderExcluded` and says why:
  `AWSKMS: build tag xpki_without_aws: provider is excluded from this build`.
  `hsm-tool`, which imports the three, is 38.5 MiB with no tag, 26.6 MiB
  without Cloud KMS, and 18.9 MiB with neither KMS provider nor PKCS#11
  (linux/amd64). A build with no tag has the providers it had.
- **Builds without cgo.** `crypto11` is its stub when cgo is off, so a
  program that imports it builds with `CGO_ENABLED=0` and in a
  cross-compilation, as a static binary without the PKCS#11 provider. A
  PKCS#11 token config then fails when it is loaded, with
  `SoftHSM: built without cgo: provider is excluded from this build`. Such
  a build used to fail to compile (`undefined: pkcs11.Ctx`).
- **Certificate extensions as Go types**
  ([design](design/extensions.md)). `oid` has a registry of identifier,
  name and Go type, and types for the extensions of RFC 5280 (key usage,
  extended key usage, basic and name constraints, subject and issuer
  alternative names, CRL distribution points, freshest CRL, certificate
  policies, policy mappings and constraints, inhibit any policy, authority
  and subject key identifiers, authority and subject information access),
  STIR/SHAKEN (TN authorization list of RFC 8226, JWT claim constraints,
  enhanced JWT claim constraints of RFC 9118), Certificate Transparency
  (SCT list, poison), TLS feature, ACME identifier, QC statements, S/MIME
  capabilities, OCSP no check, no revocation available, and the common
  Microsoft and Netscape extensions. A type implements
  `oid.ExtensionValue` (`MarshalDER`, `UnmarshalDER`) and has JSON and YAML
  tags.
  - `oid.DecodeExtension(id, der)` returns the typed value of an extension
    of a certificate; `oid.ErrNotRegistered` matches for an extension
    without a type. `oid.Name`, `oid.Lookup` and `oid.Parse` map identifiers
    and names; names are compared by letters and digits, so
    `subjectAltName`, `Subject Alt Name` and `subject_alt_name` are one.
    `oid.RegisterExtension` and `oid.Register` add the extensions and names
    of an application, at start-up.
  - A decoder accepts what its encoder writes and nothing else: a value the
    extension does not allow (an empty list, a negative path length, a TLS
    feature above 65535, a telephone range of one number) is a decoding
    error, so content printed from a certificate is content a profile
    takes.
  - A profile or request extension (`csr.X509Extension`) takes `content`,
    the decoded value, where it took only `value`, the DER; `id` and
    `allowed_extensions` take a registered name as well as dotted decimals.
    `csr.NewExtension` builds one in code. Existing profiles are read as
    before.

    ```yaml
    extensions:
      - id: tn auth list
        content:
          - spc: "1234"
          - range:
              start: "12025550100"
              count: 100
      - id: crl distribution points
        content:
          - full_name:
              - uri: https://crl.example.com/ca.crl
            crl_issuer:
              - dirname: CN=CRL Issuer,O=Example,C=US
    ```

  - `print.Extensions` prints extensions in that syntax, and
    `print.Certificate` and `print.CertificateRequest` use it, so a printed
    extension can be copied into a profile. Content that would encode to
    other bytes than the certificate has is marked with a comment.
  - Samples: `authority/testdata/ca-config.extensions.yaml` (and `.json`),
    `authority/testdata/csrprofiles/shaken_sp.yaml`.
- **A context on the signing path** (roadmap item 1). `cryptoprov.ContextSigner`
  (`SignContext(ctx, rand, digest, opts)`) and `ContextDecrypter`
  (`DecryptContext`) are implemented by every key of `crypto11`,
  `awskmscrypto`, `gcpkmscrypto`, `inmemcrypto` and `testprov`; `Sign` and
  `Decrypt` are those with `context.Background()`, so a key still works
  wherever a `crypto.Signer` does. A KMS signer checks `ctx` before its
  request, passes it to the request, and reports a request whose context
  ended with an error that `errors.Is` matches to `context.Canceled` or
  `context.DeadlineExceeded`; a PKCS#11 key waits at the session limit no
  longer than `ctx` (roadmap item 6). `cryptoprov.SignContext` and
  `DecryptContext` sign and decrypt with any key under a context, and
  `cryptoprov.BindContext(ctx, signer)` hands one to an API that only calls
  `Sign` (`x509.CreateCertificate`, `ocsp.CreateResponse`); the bound
  signer of a `ContextSigner` has no `SignMessage`, so `crypto.SignMessage`
  signs through the bound `Sign` with the context. `authority`,
  `csr`, `certutil` and `jwt` sign this way; `jwt.Signer.Sign` and the `dpop`
  signer already had a `ctx`, which now reaches the key.
- **OCSP responder authorization** (roadmap item 11).
  `certutil.VerifyOCSPResponder(res, issuer)` checks a response read by
  `ParseOCSPResponse[ForCert]` or `golang.org/x/crypto/ocsp` against RFC 6960
  §4.2.2.2, for classical and ML-DSA responses alike. The response must be
  signed by the issuer, or by a responder certificate that the issuer issued
  with the OCSP signing extended key usage (`anyExtendedKeyUsage` does not
  count) and that is valid at the time of the check. The CertID of the
  reported status must carry the hashes of the issuer's name and key. The
  parsers, which are unchanged, check signatures only: any certificate of
  the CA, a client certificate for example, could sign a `good` status they
  accept, for any serial number of the CA. The responder is checked at the
  current time, not at `ThisUpdate` as the roadmap first proposed, so the key
  of an expired responder cannot sign a response dated within its validity.
  `xpki-tool cert validate --revocation` and `ocsp fetch` apply the check: a
  response from a responder the CA did not authorize, or for another issuer,
  is an error (`invalid OCSP response: …`) with the status unknown. `ocsp
  info` still checks the signature only.
- **JWKS key lifetime** (roadmap item 5). `jwt.RemoteKeySet` caches a
  fetched JWKS document for the lifetime its response states
  (`Cache-Control: max-age`, else `Expires`), less the age of the response
  (the greater of `Age` and the time since its `Date`), bounded by 5 minutes and 1 hour
  (`WithMinCacheTTL`, `WithMaxCacheTTL`; 1 hour when the response states
  none). A lookup in the last quarter of that lifetime fetches the document
  in the background and is answered from the cache, so a key that the issuer
  adds is known before a token needs it and a key it removes stops being
  accepted, without a request waiting for the endpoint. A lookup after the
  expiry waits for the fetch. Once a fetch in the last quarter or after the
  expiry has failed, the expired keys stay in use for 24 hours
  (`WithStaleIfError`; 0 fails at the expiry), each lookup retrying in the
  background at most once per refresh cooldown, and each failed fetch logs a
  WARNING; after that, lookups fail with `JWKS keys expired at <time>: <fetch
  error>`. A fetch for an unknown kid that fails earlier grants no such
  grace. Nothing runs while the set is unused.
  `NewParser` takes the `RemoteKeySet` options from
  `ParserConfig.JWKSClient`; the values below are the defaults:

  ```yaml
  issuer: https://accounts.google.com
  jwks_uri: https://www.googleapis.com/oauth2/v3/certs
  jwks_client:
    refresh_cooldown: 10s # "0s" disables throttling
    fetch_timeout: 10s
    max_response_size: 1048576
    min_cache_ttl: 5m
    max_cache_ttl: 1h
    stale_if_error: 24h # "0s" rejects tokens once the keys expire and a fetch fails
  ```

- **DPoP replay cache shared by several instances** (roadmap item 4.1).
  `dpop.NewSharedReplayCache(store, cfg)` is a `ReplayCache` over a
  `ReplayStore`, whose one method `SetIfAbsent(ctx, key, ttl)` is Redis
  `SET key value NX PX ttl`: a proof that one instance accepted is a replay
  (`ErrReplay`) for all of them. The time to live runs to the last instant
  the verifier accepts the proof, plus `ClockSkew` (default 1 minute, the
  clock difference allowed between the instances), that instant included,
  rounded up to the millisecond; keys start with `KeyPrefix` (default `dpop:jti:`). A store
  error rejects the proof. The store must keep each key for its whole time
  to live: a Redis that evicts keys under memory pressure lets replays
  through, so use `maxmemory-policy noeviction` or a dedicated instance. The
  module has no Redis dependency; a go-redis client is one
  `ReplayStoreFunc`:

  ```go
  store := dpop.ReplayStoreFunc(func(ctx context.Context, key string, ttl time.Duration) (bool, error) {
  	return rdb.SetNX(ctx, key, 1, ttl).Result()
  })
  cache, err := dpop.NewSharedReplayCache(store, dpop.SharedReplayCacheConfig{})
  ```

- **DPoP server nonces** (roadmap item 4.2, RFC 9449 §8 and §9). With
  `VerifyConfig.NonceSource` set, every proof must carry a nonce that the
  source issued recently. A missing, unknown or stale nonce is an error that
  `errors.Is` matches to `dpop.ErrUseDPoPNonce`, and the replay cache does
  not record that proof. The server answers it with `NonceSource.Nonce` in
  the `DPoP-Nonce` header (`dpop.NonceHTTPHeader`): an authorization server
  with an HTTP 400 error whose code is `use_dpop_nonce`
  (`dpop.ErrorUseDPoPNonce`), a resource server with an HTTP 401 and
  `WWW-Authenticate: <dpop.UseDPoPNonceChallenge>`. The client signs a new
  proof with `map[string]any{dpop.ClaimNonce: nonce}` and keeps that nonce
  until the server sends another, which it may do in any response.
  `dpop.NewHMACNonceSource` needs no store: a nonce is the number of a time
  window (`Rotation`, default 5 minutes, 1 second to 1 hour) authenticated
  with HMAC-SHA256 under secrets that every instance shares, with the same
  `Label` and `Rotation`. It is accepted in its window and
  the next, and a nonce of the window after the current one is accepted
  early, for instances whose clocks run ahead. The first secret issues and
  every secret verifies, so secrets rotate without rejecting the nonces in
  use, and `Label` keeps apart the nonces of an authorization server and a
  resource server that share secrets. The nonce bounds the age of a proof by
  the server's clock; `iat` and `exp` are still checked. An `ExpectedNonce`
  mismatch now matches `ErrUseDPoPNonce` as well, with its message
  unchanged (`dpop: invalid nonce`); `ExpectedNonce` and `NonceSource`
  together are a configuration error.

- **Paged, filtered listings.** `ListKeysRequest` has `PageSize`, `PageToken`,
  `Filter` (`Usage`, `Types`, `Label`, `LabelPrefix`, `Tags`, `States`) and
  `Fields`. `AllKeys(ctx, km, req)` iterates over every page. A page can be
  short or empty and still have a `NextPageToken`. A page token is opaque and
  bound to the filter and the field mask it was issued for.

  ```go
  req := &cryptoprov.ListKeysRequest{
      PageSize: 50,
      Filter: cryptoprov.KeyFilter{
          Usage:  cryptoprov.KeyUsageSign,
          States: []cryptoprov.KeyState{cryptoprov.KeyStateEnabled},
      },
      Fields: cryptoprov.KeyFieldMetadata,
  }
  for key, err := range cryptoprov.AllKeys(ctx, km, req) {
      if err != nil {
          return err
      }
      fmt.Println(key.ID, key.Label, key.Type, key.Size)
  }
  ```

- **AWS KMS listing planner.** A listing of ids makes no `DescribeKey`. An
  exact label is one `DescribeKey` on its alias, and a label prefix is a
  `ListAliases` sweep. Key spec, usage, creation date, origin and manager
  never change, so the provider remembers them: a filter on usage or type
  costs one `DescribeKey` the first time a key is seen and none afterwards.
  The first such listing still describes every key of the account once.
- **AWS token config attributes**, all optional:

  | Attribute                 | Effect                                                                                                                                                              | IAM permissions                                      |
  | ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------- |
  | (none)                    | Listing by ids, alias index and metadata cache.                                                                                                                     | `kms:ListKeys`, `kms:DescribeKey`, `kms:ListAliases` |
  | `TagSearch=true`          | A tag filter is answered by the Resource Groups Tagging API; `GenerateKey` writes the tags `xpki-label`, `xpki-type`, `xpki-size` and `xpki-usage`. Off by default. | `tag:GetResources`, `kms:TagResource`                |
  | `TaggingEndpoint=<url>`   | Endpoint of the tagging API, for a VPC endpoint.                                                                                                                    |                                                      |
  | `LabelSearch=scan`        | A label filter describes every key and matches its description, as v1 did.                                                                                          |                                                      |
  | `DescribeConcurrency=<n>` | Per-key requests in flight at once, 1 to 64 (default 8).                                                                                                            |                                                      |
  | `MetadataCacheSize=<n>`   | Keys whose immutable metadata is remembered (default 50000; 0 disables).                                                                                            |                                                      |

  A tag filter without `TagSearch`, and `KeyFieldTags`, read
  `kms:ListResourceTags` per key. `GenerateKey` with `Tags` needs
  `kms:TagResource`. The `xpki-` tags can be written by anyone with
  `kms:TagResource`: they feed listings only, never `GetKey`, `KeyInfo` or
  `Sign`.
- **Key tags.** `GenerateKeyRequest.Tags` become AWS tags or Google Cloud
  labels; `KeyFilter.Tags` and `KeyFieldTags` read them. A PKCS#11 object has
  no tags: both are `ErrNotSupported` on `crypto11`.
- **Google Cloud KMS**: a listing is one `ListCryptoKeys` request for a full
  page, with the label and tag conditions sent to KMS in the documented
  filter forms and every condition checked again on the returned keys.
- **crypto11**: the filter becomes the `C_FindObjectsInit` template (class,
  key type, exact label, usage); attributes are read for the keys of the page
  only; a borrower at the session limit waits no longer than its context
  (roadmap item 6). `PKCS11Lib` is a `cryptoprov.TokenManager`.
- **Typed key description**: `Size`, `Usage` and `State` on every provider,
  so callers no longer parse `Meta`.
- **hsm-tool**: `hsm key list` has `--label`, `--usage`, `--type`, `--tag`,
  `--state`, `--limit` and `--all`; `hsm key info` has `--tags`.
- **Helpers**: `cryptoprov.ECDSACurve`, `MLDSASize`, `ParseKeyUsage`,
  `ParseKeyState`, `PageKeys` (a listing over an in-memory key list),
  `NewPageToken`, `ParsePageToken` and `MarkError` for provider authors.
- `internal/provtest` is the conformance suite of the contract; every
  provider of the module runs it.

## Fixed

- **XPKI-129** (`gcpkmscrypto`, correctness): `EnumKeys` logged `prefix` and
  never applied it, so every key of the key ring was listed. `ListKeys`
  applies `Filter.LabelPrefix` to the `label` label, with the filter value
  sanitized as `GenerateKey` sanitizes a label. It is fixed in v2 only; a v1
  fix on `release-v1` is made on request.
- **XPKI-130** (`certutil`, test): `Test_VerifyBundle` checked the SHA1-RSA
  rejection with a real GoDaddy intermediate CA certificate that expired on
  2026-11-16, after which the expiry error came first and the test failed on
  every branch. The case is replaced by `Test_VerifyBundle_SignatureAlgorithm`,
  which generates a root and a leaf signed with SHA-256 (verifies) and with
  SHA-1 (rejected as an insecure algorithm) at test time, so it cannot expire.
  No library change; clients change nothing.
- **XPKI-131** (`certutil`, correctness): `CreateOCSPRequest` hashed the
  issuer key but sent an empty `issuerNameHash` in the CertID. A responder
  that matches the whole CertID could not find the certificate, and one that
  copies the CertID of the request into the response returned one that
  `VerifyOCSPResponder` rejects. The request now carries the hash of the
  issuer's subject and is byte for byte the one `ocsp.CreateRequest` builds.
  Clients change nothing.

## Dependencies

Roadmap item 8. Clients change nothing.

- **YAML** (8.1): `cryptoprov` and `crypto11` (token configuration) and
  `hsm-tool csr` (the request file) decode YAML with `go.yaml.in/yaml/v3`
  v3.0.6, the maintained continuation of the archived `gopkg.in/yaml.v3`
  v3.0.1, and so do the tests. Its exported API is a superset of the old one,
  and the `csr` types `OID` and `Duration` keep their `UnmarshalYAML`, which
  both libraries call. The newer parser fixes bugs; one of them turns a panic
  on an unhashable merge key into an error. `gopkg.in/yaml.v3` stays in
  `go.mod` as an indirect dependency: `authority`, `jwt` and
  `jwt/oauth2client` load their configuration through
  `github.com/effective-security/x/configloader`, which still imports it.
  Removing it needs a release of that module.
- **HKDF** (8.2): `dataprotection.NewSymmetric` derives its key with
  `crypto/hkdf` (`hkdf.Key`) instead of `golang.org/x/crypto/hkdf`. The key
  is the same: `TestNewSymmetricKnownAnswer` pins it to RFC 5869 test case 3
  and passes on the previous commit too, so blobs protected by earlier
  releases stay readable. In a process run with `GODEBUG=fips140=only`, a
  secret shorter than 112 bits made `NewSymmetric` panic inside
  `x/crypto/hkdf`; it now returns `unable to derive key: crypto/hkdf: use of
  keys shorter than 112 bits is not allowed in FIPS 140-only mode`. The
  provider still cannot be used in that mode, because `cipher.NewGCM`
  refuses caller-chosen nonces there (XPKI-132). `golang.org/x/crypto` stays
  a dependency for `cryptobyte` and `ocsp`.

## Performance

`BenchmarkListKeys` in `awskmscrypto`, the successor of the v1
`BenchmarkEnumKeys`, on a fake KMS whose `DescribeKey` takes 200 µs, for an
account of 5000 signing keys of which 500 have the label prefix. Mean of
three runs with `-cpu=1`, Go 1.27.4, on 2026-11-12; v1 is `BenchmarkEnumKeys`
at commit `b5001f2` on the same machine, whose `EnumKeys` cost the same for
every prefix (the exact-label row uses its prefix that matched no key). The
numbers show request counts and the shape of the cost, not the latency of
the service.

| Listing                                    | v1: time, `DescribeKey` | v2: time, requests                           |
| ------------------------------------------ | ----------------------- | -------------------------------------------- |
| Ids, no filter                             | not possible            | 4.2 ms; 5 `ListKeys`                         |
| Signing keys, ids only (mean over the run) | not possible            | 17 ms; 5 `ListKeys`; 5000 `DescribeKey` once |
| Signing keys with labels (all 5000 match)  | 682 ms; 5000            | 691 ms; 5 `ListKeys`, 5000 `DescribeKey`     |
| Label prefix (500 match)                   | 682 ms; 5000            | 114 ms; 50 `ListAliases`, 500 `DescribeKey`  |
| One exact label                            | 680 ms; 5000            | 1.1 ms; 1 `DescribeKey`                      |
| Label prefix with `LabelSearch=scan`       | 682 ms; 5000            | 689 ms; 5 `ListKeys`, 5000 `DescribeKey`     |

The usage filter describes the 5000 keys on the first listing of a provider
and none afterwards; the 17 ms is the mean over a run that includes that
first listing. A listing that returns the label of every key still costs one
`DescribeKey` per returned key, because the label can change. The request counts asserted
as acceptance are in `TestListKeysRequestCounts` (AWS) and `TestListKeysPages`
(Google Cloud KMS). No benchmark was run for `gcpkmscrypto` and `crypto11`:
their acceptance is the request and attribute-read counts their tests assert.

## Constraints

- **A build tag removes the API of its provider.** With
  `xpki_without_pkcs11` or without cgo, `crypto11` has `LoadProvider` only;
  with `xpki_without_aws` or `xpki_without_gcp` the KMS package has
  `ProviderName` and `KmsLoader` only. Code that names anything else of the
  package (`crypto11.PKCS11Lib`, `awskmscrypto.Init`, `KmsClientFactory`)
  does not compile in that build.
- **A build tag does not change `go.mod`.** `go mod tidy` reads the files a
  tag excludes, so the module graph of a client, its `go.sum` and the
  minimum versions the SDKs set are the same with and without the tags.
  Provider modules that would change this are roadmap items 14.4 and 14.5,
  which are not approved.
- **`hsm-tool` without cgo has no PKCS#11.** Go turns cgo off when it finds
  no C compiler and in a cross-compilation. `go install` of the tool then
  succeeds, where it failed before, and the tool answers a PKCS#11 token
  config with the excluded-provider error.
- **One major version per process for PKCS#11.** v1 and v2 have separate
  `crypto11` module registries: the second to open a module treats it as
  owned by someone else, and the first finalizes it on its last `Close`.
  A binary can link both (verified with v1.1.322 and v2 on 2026-11-12: the
  in-memory providers of both work side by side). The loader registries are
  separate, loggers of one namespace are shared, the `jwt` types are
  different types, and `metricskey.Metrics` of both describe the same metric
  names, so an application registers one of the two lists.
- **AWS label search.** See "Behavior" under `awskmscrypto`. A label and its
  alias are created by two requests; when `CreateAlias` fails the key is
  usable and a warning is logged, and the key is then found by label only
  with `TagSearch` or `LabelSearch=scan`.
- **The tagging API can lag** a tag change, and it lists only keys that are
  or were tagged.
- **A PKCS#11 page token is an offset** in the search order of the token: a
  key created or destroyed between two pages can be repeated or missed. A
  listing with an exact label, one type and one usage is evaluated by the
  token and is not affected by other keys.
- **PKCS#11 usage is what the token says**: a key created by v1 on SoftHSM
  reports signing and, for RSA, encryption.
- **A plain `Sign` has no deadline.** `Sign` and `Decrypt` of a key are
  `SignContext` and `DecryptContext` with `context.Background()`: a caller
  that cannot pass a context, such as a TLS handshake, is bounded only by the
  KMS SDK retry limits, and a PKCS#11 key waits for a session as long as it
  takes. Use `SignContext` or `BindContext` where a deadline matters.
- **KMS encryption keys** are still not supported: `KeyUsageEncrypt` is
  `ErrNotSupported` on the KMS providers (roadmap item 2).
- **No ML-DSA keys on Google Cloud KMS.** `gcpkmscrypto` creates HSM keys
  only, and Cloud KMS offers the ML-DSA algorithms for software keys only:
  on 2026-11-12 the service refused `PQ_SIGN_ML_DSA_44/65/87_EXTERNAL_MU`
  with "not supported for protection level: HSM", and its
  [algorithms page](https://docs.cloud.google.com/kms/docs/algorithms) lists
  them under the `software` protection level. `GenerateKey` returns
  `cryptoprov.ErrNotSupported` for them. `GetKey` does not look at the
  protection level, so an ML-DSA key created outside this library is loaded
  like any other key; its request shapes are tested against the in-process
  KMS only (roadmap 3.2).

## Client changes

Rewrite the imports, then fix what the compiler reports:

```sh
grep -rl --include='*.go' '"github.com/effective-security/xpki/' . \
  | xargs sed -i 's#"github.com/effective-security/xpki/#"github.com/effective-security/xpki/v2/#'
go get github.com/effective-security/xpki/v2@latest
go mod tidy
```

A string that names the logger namespace
(`github.com/effective-security/xpki/jwt` for `dpop` and `oauth2client`,
`github.com/effective-security/xpki/cryptoprov` for `gcpkms`) must keep the
v1 path; check the diff for one outside an import block.

| v1                                                              | v2                                                                             |
| --------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| `GenerateRSAKey(label, bits, purpose)`                          | `GenerateKey(ctx, &GenerateKeyRequest{Label, Type: "RSA", Size: bits, Usage})` |
| `GenerateECDSAKey(label, elliptic.P256())`                      | `GenerateKey` with `Type: "ECDSA"`, `Size: 256`                                |
| `GenerateMLDSAKey(label, mldsa.MLDSA65())`                      | `GenerateKey` with `Type: "ML-DSA"`, `Size: 65` (`MLDSASize(params)`)          |
| `GetKey(id)`, `IdentifyKey(key)`, `ExportKey(id)`               | the same with `ctx` first                                                      |
| `EnumKeys(slotID, prefix)`                                      | `ListKeys(ctx, req)` with `Filter.LabelPrefix`, or `AllKeys`                   |
| `KeyInfo(slotID, id, true)`                                     | `KeyInfo(ctx, id, KeyFieldMetadata\|KeyFieldState\|KeyFieldPublicKey)`         |
| `DestroyKeyPairOnSlot(slotID, id)`                              | `DestroyKey(ctx, id)`                                                          |
| `EnumTokens(…)`, `CurrentSlotID()`                              | `TokenManager.ListTokens(ctx)`, `Token(slotID)` on `crypto11`                  |
| `FindKeyPairOnSlot(slotID, id, label)`                          | `GetKey(ctx, id)`, or `ListKeys` with `Filter.Label`                           |
| `LoadPrivateKey(pem)`, `NewSignerFromPEM(pem)`, `TLSKeyPair(…)` | the same with `ctx` first                                                      |
| `kr.Generate()`, `GenerateKeyAndRequest(req)`                   | the same with `ctx` first                                                      |
| `authority.NewAuthority(cfg, crypto)`, `NewIssuer`, `NewRoot`   | the same with `ctx` first                                                      |
| `issuer.Sign(req)`, `SignProof`, `SignOCSP`                     | the same with `ctx` first                                                      |
| `issuer.CreateDelegatedOCSPSigner()`                            | `issuer.CreateDelegatedOCSPSigner(ctx)`                                        |
| `csrProv.SignRequest(priv, req)`                                | `csrProv.SignRequest(ctx, priv, req)`                                          |
| `certutil.CreateOCSPResponse(issuer, responder, tmpl, signer)`  | the same with `ctx` first                                                      |
| `signer.Sign(rand, digest, opts)` where a deadline matters      | `cryptoprov.SignContext(ctx, signer, rand, digest, opts)`                      |
| `jwt.NewProvider(cfg, crypto)`, `LoadProvider`                  | the same with `ctx` first                                                      |
| `csr.SetSAN(template, names)`                                   | `csr.ApplySAN(template, names)` and handle the error                           |
| `bundler.RootPool`, `bundler.KnownIssuers[sig]`                 | `bundler.RootPool()`, `bundler.IsKnownIssuer(cert)`                            |
| `obj.Handle`                                                    | `obj.Handle()`                                                                 |

- An implementer of `cryptoprov.Provider` implements the four
  `KeyGenerator` methods, calls `GenerateKeyRequest.Validate` first and
  returns `ErrNotSupported` for what its backend cannot do. A `KeyManager`
  over an in-memory list can answer `ListKeys` with `cryptoprov.PageKeys`.
  Run `internal/provtest` if the implementation lives in this module.
- A caller that listed AWS keys by a label prefix and has keys without the
  alias of their label sets `LabelSearch=scan` in the token config.
- A caller that read the Google Cloud `Label` string reads `Label`, `Tags`
  and `Meta["protection"]`.
- A caller that needs the state of Google Cloud keys asks for
  `KeyFieldState`.
- A deployment that turns `TagSearch` on grants `tag:GetResources` and
  `kms:TagResource` first: without the second, `GenerateKey` fails.
- A script that calls `hsm-tool hsm list`, `info`, `generate` or `remove`
  inserts `key` (`hsm-tool hsm key list`). One that parses the listing
  allows the new lines and passes `--state all --all` for the unfiltered
  listing.
- porto moves first: its exported API uses `jwt` and `dpop` types, so an
  application moves all of its xpki imports in the release in which it takes
  the porto built on v2. The signing half of roadmap item 1 is in this
  release, so the migration rewrites each signing call once (decision K9).
- An implementer of a key for `cryptoprov` adds `SignContext` (and
  `DecryptContext` for a decrypter) and makes `Sign` call it with
  `context.Background()`; `internal/provtest` (`TestSignContext`) checks it.
- A service that relies on an OCSP status calls
  `certutil.VerifyOCSPResponder(res, issuer)` after parsing the response, and
  still checks `ThisUpdate`, `NextUpdate` and the chain of the issuer. A
  responder that the service trusts by local configuration rather than by an
  OCSP signing certificate from the CA needs the service's own check, since
  `VerifyOCSPResponder` rejects it.
- A script that reads `xpki-tool cert validate --revocation` or `ocsp fetch`
  output sees `ERROR: invalid OCSP response: …` where it saw a status for a
  responder its CA did not authorize.
- A DPoP server with several instances that relies on replay detection
  replaces `NewMemoryReplayCache` with `NewSharedReplayCache` over the store
  its instances share. A server that turns `NonceSource` on rejects every
  proof without a nonce, so its clients must answer `use_dpop_nonce` by
  signing again with the nonce of the `DPoP-Nonce` header; the DPoP clients
  of porto (`retriable`) and the trustyca CLI call `dpop.ForRequest` without
  a nonce today.
- A service that verifies tokens against a `jwks_uri` (`jwt.NewParser` or
  `NewRemoteKeySet`) must reach it at least once per cache lifetime, and
  within 24 hours of an expiry while it fails. One that cannot sets
  `jwks_client.max_cache_ttl` and `stale_if_error`, or configures a static
  `jwks`. A service that builds a parser per request should build it once:
  each parser has its own key cache.

- Providers of a build: nothing to change; a build with no tag has the
  providers it had. To take a provider out of a binary, add its tag to the
  build of that binary, for example
  `CGO_ENABLED=0 go build -tags xpki_without_gcp` for a deployment to AWS.
  Code that uses a provider package beyond its loader must stay out of a
  build that excludes the provider, behind the same constraint
  (`//go:build !xpki_without_aws`). A pipeline that builds with
  `CGO_ENABLED=0`, or on an image without a C compiler, and needs PKCS#11
  no longer gets a compile error: it gets a binary without the provider.
  `go version -m <binary>` shows `CGO_ENABLED` and the tags.

- Certificate extensions: nothing to change for a profile that uses
  `value`. A configuration with a profile extension whose `value` is not
  hex or base64, or that has no `value`, no longer loads: fix the value. A consumer of the
  `Extensions:` lines of `xpki-tool cert info --extensions` or `csr-info`
  reads the YAML list. Code that used `oid.DisplayName[id.String()]` calls
  `oid.Name(id)`. To replace a hex `value` by `content`, print a certificate
  that has the extension with `xpki-tool cert info --extensions` and copy
  the entry.

## Validation

Run on 2026-11-12 with Go 1.27.4, SoftHSM 2.6.1 and `local-kms` 3.11.7:

- The module path change alone (KM0) kept the test list (576 tests) and the
  coverage (92.2%, 6988 of 7577 statements) of the last v1 commit.
- `make covtest`: every package passes with the SoftHSM token and both
  `local-kms` containers; 92.9% total (7888 of 8491 statements; the gate is
  above 90%), 613 tests.
- `make lint` (0 issues) and `make test RACE=true`, which includes the
  metadata cache shared by concurrent listings (`TestMetadataCache`) and the
  context-aware session borrow under cancellation
  (`TestWithSessionCtx_CancelDoesNotLoseWakeups`).
- The conformance suite on `inmemcrypto` (both paging modes), `testprov`,
  `crypto11` on SoftHSM, `awskmscrypto` on the fake KMS (alias index,
  `TagSearch`, `LabelSearch=scan`) and `gcpkmscrypto` on the in-process KMS.
- `Test_KmsProvider` against `local-kms`: generation, signatures, `KeyInfo`,
  the label prefix listing through `ListAliases` and the exact label through
  its alias.
- The Go declarations and the sample of the design document, and the sample
  above, were compiled.

Run by the maintainer against the real services on 2026-11-12:

- **AWS KMS, `us-west-1`**: `TestLiveKMSListKeys` without tag search passed.
  It generates keys through `GenerateKey` (`CreateKey` with tags,
  `CreateAlias`), lists ids, finds a key by its exact label through
  `alias/<label>` and by a label prefix through `ListAliases`, filters by
  usage, reads `KeyInfo` with tags (`ListResourceTags`), and checks that a
  key scheduled for deletion is listed as pending deletion only when asked
  for.
- **Google Cloud KMS, `us-central1`**: `TestLiveKMSListKeys` passed: pages
  with page tokens, the exact label (`labels.label=v`), the label prefix
  (`labels.label:v`), a tag (`labels.k=v`), a tag with a prefix (joined
  with ` AND `), the enabled state, and `KeyInfo`. The service accepts the
  filter forms that the provider pushes down.
- **Google Cloud KMS, ML-DSA**: `TestLiveKMSMLDSA` could not create a key
  for any of the three parameter sets; see "Constraints". The test now
  skips on that answer.

Two of these runs failed in the test, not in the library, and are corrected:

- The tag search part of the AWS test tagged its keys `xpki-live`, which
  `GenerateKey` rejects because the `xpki-` prefix is reserved. It stopped
  before a key was created. The tag is now `live-test`, and the whole flow
  also runs on the fakes (`TestLiveKMSListKeysOnFake`).
- `TestMLDSAOnPKCS11v32Token` on the Kryoptic token failed in its last
  assertion, after the three parameter sets: it expected `GenerateKey` to
  return the key pair helper's error for an unknown parameter set, but
  `GenerateKeyRequest.Validate` now rejects that request first. The
  assertion is corrected and the same check runs on SoftHSM
  (`TestGenerateMLDSAKeyOnSoftHSM`).

Not validated:

- **AWS tag search, live.** The Resource Groups Tagging API (`GetResources`
  for `kms:key`, which has no emulator), its lag after `TagResource`, and
  the IAM permissions `tag:GetResources` and `kms:TagResource` ran on a
  fake written from the SDK types (`resourcegroupstaggingapi` v1.42.0) and
  the AWS documentation (PLAN.md KM11).
- **Google Cloud KMS, RSA and ECDSA key flow, live.** `TestLiveKMSSign`
  (generation of RSA 2048, 3072 and 4096 and of P-256 and P-384 HSM keys,
  signatures, loading by version, id and URI, `KeyInfo`, a CSR and a
  certificate, the listing, destruction) was written after the runs above
  and passes on the in-process KMS (`TestLiveKMSSignOnFake`) only
  (PLAN.md KM15). The listing test above did create keys, list them and
  read them on the service.
- **Google Cloud KMS, ML-DSA.** The request shapes (`PQ_SIGN_ML_DSA_*`,
  `data`/`data_crc32c`) follow the SDK types and the documentation and ran
  against the in-process KMS only (PLAN.md PQ7).
- **PKCS#11 v3.2.** `TestMLDSAOnPKCS11v32Token` has not passed on the
  Kryoptic token since the change: the reported output of the failed run
  shows only the corrected assertion, so the generation through
  `GenerateKey` and the parameter set that `KeyInfo` reads together with
  the usage are still to be confirmed by a rerun (PLAN.md KM13).
- **Downstream.** porto, kubeca, trustyca, secdi and martini were not
  migrated or compiled against v2; the removed symbols were searched for in
  the local checkouts and none is used there.

Signing path (roadmap items 1 and 6), run on 2026-11-17 with Go 1.27.4,
SoftHSM 2.6.1 and both `local-kms` 3.11.7 containers: `make covtest` passes every
package, 93.1% total (7975 of 8570 statements); `make lint` (0 issues) and
`make test RACE=true` pass. The conformance suite (`TestSignContext`) signs
and cancels on `inmemcrypto`, `testprov`, `crypto11` (SoftHSM), the AWS fake
KMS and the in-process Google Cloud KMS; the real AWS and Google Cloud KMS
were not run for this change.

JWKS key lifetime (roadmap item 5), run on 2026-11-18 with Go 1.27.4,
SoftHSM 2.6.1 and both `local-kms` 3.11.7 containers: `make covtest` passes
every package, 93.1% total (8105 of 8705 statements), 617 tests; `make lint`
(0 issues) and `make test RACE=true` pass. On the previous commit, a key
removed from a document served with `Cache-Control: max-age=60` was still
accepted 30 days later without another fetch;
`TestRemoteKeySetExpiredKeysWaitForRefresh` covers that case now. A review
found that an early fetch failure for an unknown kid granted the grace
period; only a failure at or after the refresh point does now
(`TestRemoteKeySetEarlyFailureGrantsNoGrace`). Removing that condition, or
the check that a background refresh waits for the last quarter, fails the
tests. The `RemoteKeySet` tests passed 120 times under the race detector at
`-cpu 1,2,4,8` (30 each), and a concurrent run checks that fetches never
overlap. The fetch timeout of the existing stalled-endpoint test was raised
from 100 ms to 1 s: at `-cpu 1` the fetch from the recovered endpoint missed
the 100 ms deadline in 2 to 3 of 120 runs once the new tests shared the CPU.
The pull request review found that the time since the response `Date` was
not counted in its age: a response dated 11:00 with `Expires: 11:30`,
received at 12:00, was cached for 30 more minutes. The age is now the
greater of `Age` and that apparent age (RFC 9111 §4.2.3), and such a
response gets the 5-minute minimum. The tests run against a local
`httptest` server with a manual clock; no real identity provider was
used.

Dependency hygiene (roadmap item 8), run on 2026-11-22 with Go 1.27.4,
SoftHSM 2.6.1 and both `local-kms` 3.11.7 containers: `make covtest` passes
every package, 93.1% total (8103 of 8703 statements); `make lint` (0 issues,
no vulnerabilities) and `make test RACE=true` pass. `TestNewSymmetricKnownAnswer`
passed on the previous commit as well, and fails when the HKDF salt or info
is changed. On the previous commit `TestNewSymmetricFIPS140Only` failed with
the `x/crypto/hkdf` panic.

DPoP replay cache and server nonces (roadmap item 4), run on 2026-11-22 with
Go 1.27.4, SoftHSM 2.6.1 and both `local-kms` 3.11.7 containers: `make
covtest` passes every package, 93.2% total (8180 of 8780 statements; the new
code is fully covered); `make lint` (0 issues) and `make test RACE=true`
pass, and the new `jwt/dpop` tests passed three more times under the race
detector at `-cpu 1,4`. `SharedReplayCache` ran against a real Redis 8.2 in a
throwaway container through the go-redis v9.23.0 sample above: the second
instance saw the replay, the key had a TTL of 11 minutes for a proof accepted
for 10, a 150 ms TTL went out as `PX` and expired on time, and an unreachable
Redis rejected the proof. The nonce format is pinned by a known answer
computed independently of the implementation. An independent review found a
time to live that wrapped around to 1 ms for a huge `ClockSkew` (now
saturated), panics on zero-value sources and caches (now errors), rotations
missing from the nonce MAC (now included), and test gaps; each fix has a test
that fails when the fix is reverted. The pull request review found that a
time to live of whole milliseconds let a store drop the key at the instant
an instance exactly `ClockSkew` behind still accepted the proof; the time to
live is now one nanosecond longer before it is rounded up, and
`TestSharedReplayCache_ClockSkewBoundary`, which accepted the replay before
the fix, checks that instant with two clocks. No real client or server
(porto, trustyca) was run against the change.

Certificate extensions as Go types, run on 2026-12-04 with Go 1.27.4, the
SoftHSM token and both `local-kms` containers: `make covtest` passes every
package, 94.1% total (`oid` 99.5%); `make lint` (0 issues, no
vulnerabilities) and `make test RACE=true` pass, and the `oid` tests passed
20 more times under the race detector at `-cpu 1,4 -shuffle=on`. Every typed
extension OpenSSL can write was issued into one certificate by OpenSSL 3.5.5
(`oid/testdata/openssl_extensions.cnf`) and decodes and encodes back byte
for byte, directly and through YAML and JSON; the STIR/SHAKEN vectors were
read with `openssl asn1parse` against the modules of RFC 8226 and RFC 9118,
the TN authorization list is the one of a production SHAKEN certificate, and
the SCT list is the one of a public TLS certificate. The typed CRL
distribution point of `ca-config.extensions.yaml` gives the bytes that
`csrprofiles/delegated_l1_ca.yaml` has in hex. Every YAML sample of the
changed documents was loaded (`authority.LoadConfig`, or a strict decode
into `csr.X509Extension` and `GetValue`). An independent review, which also
fuzzed the decoders (no panic), found parts given as DER that were written
unchecked, an address range accepted outside name constraints, a
multi-valued RDN written unsorted, an extension without a value issued
empty, padding bits of a BIT STRING ignored, a nil content pointer that
panicked, and a print comment that blamed decoding for text YAML cannot
hold; each fix has a test. Not run: a decode under `gopkg.in/yaml.v2`
(`go.yaml.in/yaml/v3`, strict and not, and `gopkg.in/yaml.v3` through
`LoadConfig` were), and `trustyca` against the change.

The review of pull request 590 found five more: a constructor of an
extension value that returns nil made `DecodeExtension` panic, a
PrintableString was read with characters it does not have, and the decoders
of TLS feature, basic constraints and the TN authorization list accepted
values their encoders reject. Every decoder now ends by encoding what it
read, and the Microsoft certificate template bounds its versions. Run on
2026-12-04 after these: `make lint` (0 issues, no vulnerabilities),
`make covtest` (every package passes, 94.1% total, `oid` 99.5%) and
`make test RACE=true` pass, and the `oid` tests passed 20 more times under
the race detector. A throwaway test changed every byte of every test vector
and of every extension of the OpenSSL certificate to each of its 256
values: of the 354,324 values that decode, each encodes, decodes again and
encodes to the same bytes.

Providers of a build (roadmap items 14.1 to 14.3), run on 2026-12-06 with Go
1.27.4 on linux/amd64, SoftHSM 2.6.1 and both `local-kms` 3.11.7 containers:
`make lint` (0 issues with and without the provider tags, no
vulnerabilities, the provider dependency check) and `make covtest` (every
package passes, 94.1% total, 9741 of 10348 statements) pass with no tag, and
so does `make test RACE=true`. The build with no tag lists the tests of the
previous commit and one more, `TestLoad_ExcludedProvider` (704 against 703
in `go test -list`). `make test-tags` passes: `go vet` with each tag, the
tests with the three tags, and vet and the tests with `CGO_ENABLED=0`; it
passed again with the emulator stopped and without a SoftHSM configuration,
as CI runs it. `TestExcluded` asserts the registered name and the exact
error of each stub, for `crypto11` in the build with the tag and in the
build without cgo. `scripts/check-provider-deps.sh` fails, as it should, on
a provider import planted in `csr` and on a provider file planted without
its constraint, and when a `go list` it runs fails or lists nothing (a file
planted with an import that no module provides, and a `go` that fails or
prints nothing for one listing). `hsm-tool` was built with no tag, without
Cloud KMS, without cgo, and with neither KMS provider nor cgo:
`go version -m` shows the tags and `CGO_ENABLED`, the tool without Cloud
KMS lists the keys of `local-kms` and refuses a Cloud KMS configuration
with the error above, and the tool without cgo is statically linked and
refuses the SoftHSM configuration.
`go build ./...` and `go vet ./...` pass with no tag for linux/arm64,
darwin/arm64 and windows/amd64, where cgo is off by default; on the previous
commit the first fails in `crypto11`. Every command of the changed samples
was run. Not run: the tests of a reduced build on a platform other than
linux/amd64, the cross-compiled binaries, a client application (kubeca,
trustyca, trusty, promptviser) built with a tag, and the new CI step on
GitHub.
