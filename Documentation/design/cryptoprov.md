# cryptoprov: design

## Purpose and position

`cryptoprov` is the hub of the module's dependency graph. It defines the
provider contract that every key backend implements and that every consumer
(`csr`, `authority`, `jwt`, the CLIs) programs against, so that a caller can
move a CA or a JWT signer between an in-process key, a PKCS#11 token, AWS KMS
and Google Cloud KMS by changing a small configuration file. It owns no
cryptography of its own beyond parsing keys and AES-GCM helpers; the
backends live in sibling packages (`crypto11`, `cryptoprov/awskmscrypto`,
`cryptoprov/gcpkmscrypto`, `cryptoprov/inmemcrypto`, `cryptoprov/testprov`).

The dependency direction is one way and enforced by review: `cryptoprov`
never imports a backend. Backends import `cryptoprov` and register
themselves from `init()`; consumers blank-import the backends they want
available (see [`codemap.md`](../codemap.md#package-cryptoprov)). What that
import costs an application that runs on one backend, and how the build of
a binary chooses its backends, is in
[Provider selection at build time](#provider-selection-at-build-time).

```mermaid
flowchart LR
    subgraph consumers
        csr --> P
        authority --> P
        jwt --> P
        cmd["cmd/hsm-tool"] --> P
    end
    P["cryptoprov<br/>Provider, KeyManager, Crypto, loaders, URIs, PEM"]
    subgraph backends ["backends (register in init)"]
        crypto11 --> P
        aws["awskmscrypto"] --> P
        gcp["gcpkmscrypto"] --> P
        inmem["inmemcrypto"] --> P
        testprov --> P
    end
```

## Core abstractions

| Abstraction          | File                    | Role                                                                                                                                                                                                                                                                         |
| -------------------- | ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Provider`           | `provider.go`           | `KeyGenerator` plus `Manufacturer()`/`Model()`, the identity pair that a key URI names and `Crypto` indexes by, and `Type()`/`Region()`, which describe the backend: the kind (`pkcs11`, `aws`, `gcp`, `inmem`) and where a cloud provider keeps its keys. |
| `KeyGenerator`       | `provider.go`           | The key surface: `GenerateKey(ctx, *GenerateKeyRequest)` for every algorithm (type, size, usage, tags), `GetKey`, `IdentifyKey`, `ExportKey`. Keys are opaque `crypto.PrivateKey` values that also implement `crypto.Signer` (and `crypto.Decrypter` where the backend can). |
| `KeyManager`         | `provider.go`           | Optional management surface: `ListKeys` by page and filter, `KeyInfo` by field mask, `DestroyKey`. Not embedded in `Provider`; callers type-assert. Every provider of the module implements it. The contract and its listing rules are in [keymanager.md](keymanager.md).    |
| `TokenManager`       | `provider.go`           | Optional: the tokens of a provider with several stores (`ListTokens`, `Token`). Only `crypto11` implements it.                                                                                                                                                               |
| Key management types | `keys.go`, `errors.go`  | `KeyInfo`, `KeyUsage`, `KeyState`, `KeyFields`, `KeyFilter`, the requests, `AllKeys`, and the helpers for provider authors (`PageKeys`, page tokens, `MarkError`).                                                                                                           |
| `Crypto`             | `provider.go`           | Registry of loaded providers: one default plus lookup by manufacturer and model, and `Providers()`, the list of them. Resolves `pkcs11:` key URIs to a provider and a key. |
| Loader registry      | `registry.go`, `loader.go` | `Registry`: manufacturer → `ProviderLoader`. The one of the process is filled by backend `init()`, and the package functions work on it; `NewRegistry` copies it. `LoadProvider`/`Load` turn config files into providers.                                                                                                                                      |
| Application loader   | `loader/loader.go`      | `cryptoprov/loader`: one configuration file (`default`, `providers`, `pkcs11_manufacturers`) to a `*Crypto`. Imports every provider and registers `crypto11.LoadProvider` under the PKCS#11 vendor names the file lists. |
| `TokenConfig`        | `config.go`             | The small JSON/YAML/TOML token file: manufacturer, model, module path, token serial/label, PIN (literal or `file:`), free-form `Attributes` for KMS options.                                                                                                                      |
| Key URI              | `uri.go`                | RFC 7512 `pkcs11:` URI parser. A private key is addressed by manufacturer, model, serial, token, `id` and `type=private`; the URI is what `ExportKey` returns for non-exportable keys and what issuer and JWT configs store in place of a PEM key.                           |
| PEM / TLS helpers    | `utils.go`, `signer.go` | `LoadPrivateKey` accepts a PEM key or a key URI; `ParsePrivateKeyDER` accepts PKCS#8, PKCS#1 and SEC1; `TLSKeyPair` pairs a chain with either kind of key.                                                                                                                   |
| AES-GCM helpers      | `gcm.go`                | `GcmEncrypt`/`GcmDecrypt` with a prefixed nonce, used by callers for small secrets.                                                                                                                                                                                          |

## Main flows

Loading providers from configuration:

```mermaid
sequenceDiagram
    participant App
    participant L as cryptoprov.Load
    participant R as loader registry
    participant B as backend loader
    App->>L: Load(defaultCfg, [otherCfgs])
    L->>L: LoadTokenConfig(file) (JSON by .json, TOML by .toml, else YAML — "" or "inmem" = in-memory)
    L->>R: loaders[cfg.Manufacturer()]
    R-->>L: ProviderLoader
    L->>B: loader(cfg)
    B-->>L: Provider (opens module / KMS client)
    L->>L: New(default) then Add(each) — duplicate manufacturer+model is ErrDuplicateProvider
    Note over L: on any error, providers already loaded that implement Close() are closed
    L-->>App: *Crypto
```

Resolving a key reference (`Crypto.LoadPrivateKey`, used by
`NewSignerFromFromFile`, `TLSKeyPair`, `authority.NewIssuerWithBundles` and
`jwt.LoadProvider`):

1. Input starting with `pkcs11` is parsed as a private-key URI
   (`ParsePrivateKeyURI`: `type=private`, `serial` and `id` required,
   `pin-value` redacted in errors).
2. `ByManufacturer(manufacturer, model)` finds the provider (the default
   first, then the registered map).
3. `provider.GetKey(id)` returns the opaque key; the caller asserts
   `crypto.Signer`.
4. Anything else is parsed as PEM (`ParsePrivateKeyPEM`), with the legacy
   RFC 1423 encrypted-PEM path kept for compatibility.

`LoadPrivateKeyFrom` and `NewSignerFrom` skip the lookup: the caller gives the
provider, and a URI with other names is `ErrProviderMismatch`. They take no PEM.

## Design decisions

- **Opaque keys, standard interfaces.** Backends return `crypto.PrivateKey`
  values that implement `crypto.Signer`. Consumers never see provider
  types, so a CA signer, a JWT signer and a TLS key are interchangeable
  across backends. The price is that algorithm-specific behavior has to
  be discovered through `Public()` type switches (RSA, ECDSA) in each
  consumer; see the post-quantum section below.
- **Digest-in, signature-out.** The `crypto.Signer` contract as used by
  this module is hash-then-sign: callers hash the message, pass the digest
  and `opts.HashFunc()` names the hash (the KMS signers reject nil
  options, XPKI-025). Only `x509.CreateCertificate`,
  `x509.CreateCertificateRequest` and `x509.CreateRevocationList` hash for
  the caller.
- **Provider identity = manufacturer + model.** `Crypto` indexes providers
  by that pair, a key URI carries it, and `Load` rejects two configs with
  the same pair (`ErrDuplicateProvider`, XPKI-016). The padding of a name is not
  a part of it, in `Crypto` as in a key URI (XPKI-140). This lets several
  tokens or KMS accounts coexist in one process.
- **An ID for providers that a key URI must not select (v2.1).** An application
  with the KMS accounts of its customers adds and removes providers at run time,
  often with the same names. `AddWithID`, `ByID` and `Remove` keep them apart
  from the providers above: no lookup by names returns one. The reasons are in
  [credentials.md](credentials.md#design-decisions).
- **A key URI is escaped by the provider that writes it.** `ExportKey` passes each
  value it does not choose through `EscapeURIValue` (RFC 7512). A "/" stays as it
  is, although the RFC does not allow it in the path, because applications store
  the URIs of AWS and Google Cloud keys, which have one.
- **Process-global loader registry, instance-level provider registry.**
  Loaders are registered once per process from `init()` (`Register` fails
  on a duplicate name with a wrapped `ErrDuplicateProvider`, and on a nil
  loader); providers are
  instances held by a `Crypto`.
- **A registry of loaders is a value too (v2.1).** `NewRegistry` returns a copy
  of the registry of the process, with the same methods as the package functions.
  An application or a test adds PKCS#11 vendor names to its own, and two of them
  may give one name different loaders.
  - It is a copy and not a layer over the process, so what it loads does not
    change when a package registers later. A copy made in `main` or later has every
    imported provider. One made while the packages initialize may not, unless its
    package imports the providers.
  - The package functions stay, and nothing has to move: `init()` has no registry
    to be given, and most processes need one only.
  - **There is no registry per customer.** A loader is code that the binary has or
    has not. What differs between customers is the provider and its credentials:
    `LoadProviderWithCredentials` loads one, `Crypto.AddWithID` keeps it where no
    key URI finds it, and `LoadPrivateKeyFrom` loads its keys. A registry
    authorizes nobody.
- **One loader for applications, in its own package (v2.1).** Every
  application repeated the same start-up code: blank imports of the
  providers, `Register(vendor, crypto11.LoadProvider)` for each PKCS#11
  vendor, and `Load`. `cryptoprov/loader` reads that from one file. It is a
  subpackage, not part of `cryptoprov`, because it imports the providers,
  and `cryptoprov` must not: an application that only parses keys or
  issues with one provider links no SDK it does not import. An application
  that imports the loader links every provider, which is what it asks
  for; the build tags still leave providers out.
  - The PKCS#11 vendor names are configuration, not code, because the
    token config already names its vendor: adding an HSM vendor is a file
    change. A name that has a loader keeps it, so `SoftHSM` and repeated
    loads are harmless, and a name of a provider that is not PKCS#11
    (`AWSKMS`, `GCPKMS`, `inmem`) is refused rather than ignored.
  - Locations in the file are relative to the file, so a configuration
    directory moves as a whole; the in-memory locations stay as they are.
    The decoding is strict, so a misspelled key fails at start-up instead
    of loading fewer providers.
- **Credentials of a customer are an argument of the load (v2.1).**
  `LoadProviderWithCredentials` loads a KMS provider that does not use the
  identity of the process, through a loader that the provider registers for it;
  a provider without one is refused. The design is in
  [credentials.md](credentials.md).
- **Lock-free lookups.** `Crypto.Add`, `AddWithID` and `Remove` copy the
  provider set (the maps and the providers in the order they were added) and
  publish it through an `atomic.Pointer`; `ByManufacturer`, `ByID` and
  `Providers` read without a lock,
  so a hot signing path never contends with provider loading.
- **A provider describes itself (v2.1).** An application or an
  administration page that shows what a process signs with had only
  `Default` and a lookup by a name it already knew. `Crypto.Providers`
  lists the providers, the default first and then in the order of the
  configurations, and each one answers `Type` and `Region`.
  - `Type` is a `ProviderType`, not the manufacturer: a manufacturer is a
    name of the token configuration, and for PKCS#11 the name of the
    vendor, under which an application registers `crypto11.LoadProvider`.
    The type is fixed by the package. It is an open string type, so a
    provider outside this module returns its own value and no table here
    has to change.
  - `Region` is one string, because that is what the cloud backends have in
    common: the AWS Region of the client, and the location of the Google
    Cloud key ring. A provider that is not a regional service returns
    `RegionLocal` and not an empty string, which is left for a cloud
    provider whose configuration names no region; the two cases then read
    differently in a listing. A PKCS#11 token is `local` even when the HSM
    is on the network: the module runs in the process, and the library
    does not know where the device is.
  - Both are methods of `Provider` and not an optional interface as
    `KeyManager` is. A caller that lists providers wants an answer from
    each, and an optional interface would give "unknown" for exactly the
    providers written elsewhere. The price is that a `Provider`
    implemented outside this module needs the two methods to compile with
    v2.1.
  - A free-form metadata map (endpoint, project, key ring, module path,
    slot) was considered and left out: every key of it would be a string
    contract per provider, and `TokenManager.ListTokens` already describes
    the tokens of a PKCS#11 module. It can be added as its own method when
    a caller needs more than the region.
  - Both answer from the configuration the provider was loaded with and
    make no request, so a listing cannot fail or block. AWS returns the
    Region the SDK resolved, which is the one its requests go to; the
    account is not known without a request and is not reported.
- **`context.Context` on every interface method (v2).** The KMS backends
  pass it to their SDK requests, and `crypto11`, whose PKCS#11 calls cannot
  be cancelled, bounds the wait for a session with it. The functions that
  load or generate a key take it too. The loaders (`Load`, `LoadProvider`)
  have none.
- **A context for `crypto.Signer` through an optional interface (v2).**
  `crypto.Signer` has no context, and `x509`, `ocsp` and TLS call only
  `Sign`. Every key of the providers is a `ContextSigner` with
  `SignContext(ctx, …)`, and `Sign` is `SignContext` with
  `context.Background()`, so a key still works wherever a `crypto.Signer`
  does. `SignContext` signs with any signer, and `BindContext` hands a
  context to an API that only calls `Sign`; the callers bind at the call and
  keep the key for type checks. A context carried in `SignerOpts` was
  rejected: `x509` builds the options itself. A plain `Sign` keeps no
  deadline of its own (the KMS SDKs have their retry limits).
- **One generator, one listing.** v1 had a generator method per algorithm and
  an `EnumKeys` that returned every key with every field; v2 has
  `GenerateKey` with a request and `ListKeys` with pages, a filter and a
  field mask, so a new algorithm, usage or filter condition does not change
  an interface. The reasons and the per-provider cost are in
  [keymanager.md](keymanager.md).
- **Errors.** `cockroachdb/errors` everywhere; sentinels (`ErrInvalidURI`,
  `ErrInvalidPrivateKeyURI`, `ErrNilProvider`, `ErrDuplicateProvider`,
  `ErrProviderNotFound`, `ErrProviderMismatch`,
  `ErrKeyNotFound`, `ErrNotSupported`, `ErrInvalidPageToken`) are
  always wrapped so `errors.Is` works and stacks are preserved. Where a
  backend error must stay reachable with `errors.As` (the KMS "not found"),
  a provider marks it with `MarkError` instead of replacing it.

## Extension points

- **A new backend** implements `Provider` (and `KeyManager` when it can
  enumerate), picks a manufacturer name, calls `cryptoprov.Register` from
  `init()`, and documents its `Attributes` keys. One that can authenticate with
  given credentials also calls `cryptoprov.RegisterWithCredentials`. Its `Type` is a
  `ProviderType` of its own when none of the module's fits, and its
  `Region` the region of its service or `RegionLocal`. It must return keys that
  implement `crypto.Signer`, implement `IdentifyKey` for the keys it
  returns, and have `ExportKey` return either PEM bytes (exportable keys)
  or a `pkcs11:` URI (non-exportable keys).
- **A new key algorithm** is a new `Type` of `GenerateKeyRequest` (v2):
  `GenerateKeyRequest.Validate` learns the type and its sizes, and each
  provider implements it or answers a wrapped `ErrNotSupported`. No
  interface changes; v1 needed a generator method per algorithm (see
  [pqc.md](pqc.md), decision D1).

## Testing

Unit tests are fixture-free with `inmemcrypto` and `testprov`; four tests
of `cryptoprov` and one of `cryptoprov/loader` need the SoftHSM token and are gated with `internal/testenv.RequireSoftHSM`
(XPKI-100). `crypto_concurrency_test.go` races `Add` against lookups and
listings, and the conformance suite (`internal/provtest`) asserts the type
and the region of every provider. The
tests that need a provider are in files with that provider's build
constraint, and `make test-tags` runs the rest in the builds without a
provider and without cgo.

## Post-quantum readiness

Implemented in v1.1 (see [pqc.md](pqc.md) for the cross-cutting design):

- ML-DSA is a key `Type` of `GenerateKeyRequest` (`certutil.KeyTypeMLDSA`
  with `Size` 44, 65 or 87); v1.1 had a `GenerateMLDSAKey` method, which v2
  folded into `GenerateKey`. Every provider in this module implements it.
- `mldsa.go` holds the shared pieces of the contract: `MLDSAParameters`
  (44/65/87 → `mldsa.Parameters`), `MLDSASignerOptions` (the message with
  nil, zero-hash or `*mldsa.Options`; μ with `crypto.MLDSAMu`; every
  digest hash rejected) and `MLDSAMu` (FIPS 204 Algorithm 7, used by the
  KMS signers so the message never leaves the process).
- `KeyInfo.Type` is `ML-DSA` and `Meta[MetaParameterSet]` the parameter set
  name for ML-DSA keys; the KMS providers now also fill `Type` for RSA and
  ECDSA keys.
- `ParsePrivateKeyDER`/`ParsePrivateKeyPEM` return `*mldsa.PrivateKey` for
  a PKCS#8 seed-form key; the seed-and-expanded form OpenSSL writes by
  default is rejected by the standard library.

Every `Provider` method takes a `context.Context` (v2.0), and so does the
signing path through `ContextSigner`.

## Provider selection at build time

### Status

[ROADMAP](../../ROADMAP.md#14-provider-selection-at-build-time) item 14,
proposed on 2026-12-06.

- **Stage 1, build tags: implemented in v2.0.** The decisions S1 to S4 were
  approved on 2026-12-06 and items 14.1 to 14.3 are done. [Stage 1](#stage-1-build-tags)
  describes the module as it is; the day-to-day rules are in the
  [code map](../codemap.md#providers-of-a-build).
- **Stage 2, provider modules: proposed, not approved, nothing
  implemented.** The decisions S5 and S6 are open. The question raised at
  the approval of stage 1, whether `hsm-tool` needs a module of its own, is
  answered in
  [Why `hsm-tool` cannot stay in the root module](#why-hsm-tool-cannot-stay-in-the-root-module).

"Problem" and "Verified baseline" describe the module before stage 1.

### Problem

An application normally runs on one backend: AWS KMS when it is deployed to
AWS, Cloud KMS on Google Cloud, a PKCS#11 HSM on premises. The module
supports all three, and an application built on it carries all three, in
three ways:

- **In the binary.** The library itself is clean: `cryptoprov`, `csr`,
  `authority`, `certutil`, `jwt` and `dataprotection` import no backend but
  `inmemcrypto` (in `authority`), so a provider is linked only when
  something imports its package. But that import is written once per source
  tree, not once per deployment. The four client applications checked
  (`kubeca`, `trustyca`, `trusty`, `promptviser`) blank-import both KMS
  providers in one file, three of them next to `crypto11`, and build the
  same source for every environment. `cmd/hsm-tool` does the same. Every
  such binary links both cloud SDKs.
- **Through cgo.** `crypto11` needs cgo. A build with `CGO_ENABLED=0`, which
  is also the default of a cross-compilation, did not compile a program
  that imports it (`undefined: pkcs11.Ctx`). An application that is deployed
  to a cloud only still needed a C toolchain and could not be a static
  binary. Stage 1 removed this one.
- **In the module graph.** One `go.mod` requires every SDK: 77 modules, 16
  of them AWS modules and 16 Google modules. A client lists in its own
  `go.mod` only what it imports, but the requirements of this module are in
  the client's module graph whatever it imports. They are the minimum
  version of every module the client shares with them, they are in its
  `go.sum`, and tools that read the module graph report them.

### Verified baseline (2026-12-06, Go 1.27.4, linux/amd64)

One program that calls `cryptoprov.Load`, `authority.NewAuthority` and
`jwt.LoadProvider`, built from this checkout with `-trimpath`, once for each
set of imported providers:

| Imported providers                  | Binary   | With `-s -w` | Modules linked | Packages |
| ----------------------------------- | -------- | ------------ | -------------- | -------- |
| none (`inmemcrypto` only)           | 18.5 MiB | 12.7 MiB     | 25             | 323      |
| `crypto11`                          | 18.6 MiB | 13.1 MiB     | 26             | 325      |
| `awskmscrypto`                      | 26.2 MiB | 18.1 MiB     | 41             | 434      |
| `gcpkmscrypto`                      | 31.1 MiB | 21.3 MiB     | 54             | 596      |
| all three (the clients, `hsm-tool`) | 38.1 MiB | 26.8 MiB     | 71             | 709      |

- The two cloud SDKs double the binary: AWS adds 7.7 MiB and 16 modules,
  Google Cloud 12.5 MiB and 29 modules. PKCS#11 adds almost nothing, but it
  is the one that needs cgo: the first row also builds with `CGO_ENABLED=0`,
  as a static binary, and the second does not compile that way.
- A scratch client module (a `replace` to this checkout) that imports
  `cryptoprov`, `authority` and `jwt` only has 25 requirements in its
  `go.mod`, none of AWS or Google. Its module graph (`go list -m all`) has
  128 modules, 17 of AWS and 19 of Google, and 68 of the 201 lines of its
  `go.sum` are theirs. The same client with an import of
  `google.golang.org/grpc/codes` is given `google.golang.org/grpc v1.85.0`
  by `go mod tidy`: the version this module requires for `gcpkmscrypto` is
  the floor of every client.
- Without the two KMS providers and `hsm-tool`, the packages of the module
  need 30 modules instead of 74 (non-test code).

### Goals

1. A binary holds the code of the providers its build selects, and nothing
   of the others.
2. An existing application works as it is: the same source, the same build
   command and the same configuration give the same providers.
3. The build of the final binary chooses, not the package that has the
   import, so that one source tree builds for AWS, for Google Cloud and for
   an HSM.
4. A build without cgo works when PKCS#11 is not selected.
5. A configuration that names a provider the binary does not have fails
   when it is loaded, with an error that says so.
6. The module graph of a client holds the SDKs of the providers it imports,
   and no other.

Not goals: loading a provider that was not compiled into the binary, and
any change of the `Provider` contract, of the token configuration or of the
key URIs.

### Options considered

| Option                                                                                                                   | Result                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| ------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Go `plugin`: a shared object for each provider, opened at run time                                                       | Rejected (S1). The standard library states the limits: Linux, FreeBSD and macOS only; cgo is required, so no static binary (against goal 4); the application and every plugin must be built with the same toolchain, build tags and flags, and from the same source of every package they share, here `cryptoprov` and all it imports, which in practice means building them together; a plugin is never unloaded. A process with access to keys would load code from a file path. The `plugin` documentation recommends blank imports and a static executable for this case. |
| A provider in its own process: an executable for each provider, RPC over a local socket                                  | Rejected for this goal (S1). It takes the SDKs and cgo out of the application, for the price of a process boundary on every `Sign`, a wire protocol for the whole contract (`Provider`, `KeyManager`, `TokenManager`, `ContextSigner`, `ContextDecrypter`, the ML-DSA options, page tokens, the sentinels), a socket that gives access to every key and needs its own authentication, and one more binary to deploy and supervise (against goal 2). Should isolation of a vendor PKCS#11 library be wanted, such a provider is one more package that registers a loader.      |
| Compile-time registration, as it is today                                                                                | Kept (S1). It is the plugin architecture of a Go library, the one of the `database/sql` drivers: the loader registry is the plug point and an import is the selection. It gives goal 1 to an application that imports one provider, and nothing for goals 3 to 6.                                                                                                                                                                                                                                                                                                             |
| An aggregate package (`cryptoprov/all`) whose files are selected by tags                                                 | Rejected. The clients import the provider packages themselves, so they would gain nothing without a source change, and after a module split the package could not stay in the root module.                                                                                                                                                                                                                                                                                                                                                                                    |
| Opt-in tags (`xpki_with_aws`)                                                                                            | Rejected: an existing build has no tag and would lose its providers (goal 2).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Opt-out tags in the provider packages (`xpki_without_aws`, `xpki_without_gcp`, `xpki_without_pkcs11`)                    | Stage 1 (S2 to S4), implemented. Goals 1 to 5.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| A Go module for each provider with a large SDK, at its present import path                                               | Proposed as stage 2 (S5, S6). Goal 6, which tags cannot give: `go mod tidy` reads every file whatever its build constraints.                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Provider modules at new import paths (`…/xpki/cryptoprov/awskmscrypto/v2`, the usual nested module), or new repositories | Rejected for v2: existing source stops compiling, and forwarding packages at the old paths would keep every SDK in the root `go.mod`. It is the fallback of S5 at the next major version.                                                                                                                                                                                                                                                                                                                                                                                     |

### Stage 1: build tags

Implemented in v2.0. Three opt-out tags, each of which replaces one provider
package by a stub that imports no SDK. A build with no tag has the providers
it had before.

| Tag                                           | Package                   | Constraint on its files       | Left in the stub            | Not linked any more                                 |
| --------------------------------------------- | ------------------------- | ----------------------------- | --------------------------- | --------------------------------------------------- |
| `xpki_without_aws`                            | `cryptoprov/awskmscrypto` | `!xpki_without_aws`           | `ProviderName`, `ExcludedReason`, `KmsLoader` | the AWS SDK                                         |
| `xpki_without_gcp`                            | `cryptoprov/gcpkmscrypto` | `!xpki_without_gcp`           | `ProviderName`, `ExcludedReason`, `KmsLoader` | the Cloud KMS client, gRPC, protobuf, OpenTelemetry |
| `xpki_without_pkcs11`, or a build without cgo | `crypto11`                | `cgo && !xpki_without_pkcs11` | `ProviderName`, `ExcludedReason`, `LoadProvider`, `ListModuleTokens` | `miekg/pkcs11`, cgo                                 |

`inmemcrypto` and `testprov` have no tag: they have no dependency to save.

- **Files.** Every file of a provider package, tests included, has the
  `//go:build` line of the table: 66 files, with `unix` and `!unix` added in
  `module_dl_unix.go` and `module_dl_other.go`. `doc.go` and `name.go`, which
  holds the manufacturer name, are compiled in every build. `excluded.go`
  has the opposite constraint and holds the stub; in `crypto11` two more
  files, `excluded_tag.go` and `excluded_nocgo.go`, hold the reason.
- **The stub keeps the loader.** The stub registers the same manufacturer
  name from `init()`, with a loader that returns a wrapped
  `cryptoprov.ErrProviderExcluded`, a sentinel in `loader.go`. The message
  names the provider and the reason:
  `AWSKMS: build tag xpki_without_aws: provider is excluded from this build`,
  or `SoftHSM: built without cgo: provider is excluded from this build`.
  This is goal 5: without the stub the error would be
  `provider not registered: AWSKMS`, the same as for a forgotten import.
  `cryptoprov.Registered` lists the name of a stub, since it is registered.
  The stub of `crypto11` names the manufacturer of the token configuration,
  not its own, because of the next point.
- **Why these names stay.** Three clients pass `crypto11.LoadProvider` to
  `cryptoprov.Register`, to load a PKCS#11 module under more manufacturer
  names; blank imports are their only other use of the three provider
  packages (checked on 2026-12-06). With the loader functions in the stub,
  their source compiles under every combination of the tags.
- **What goes.** Everything else a provider package exports
  (`crypto11.PKCS11Lib`, `awskmscrypto.Init`, `KmsClientFactory`, …) does
  not exist under its tag. Code that uses it does not compile with the tag,
  which is the right answer to a build that excludes a provider the code
  needs. In this module only tests used it, and they are now in files with
  the constraint of their provider.
- **Without cgo.** `crypto11` is its stub when cgo is off. This is the one
  change of behavior of stage 1 (S3): a build that failed to compile now
  succeeds, and a PKCS#11 configuration fails when it is loaded. It makes a
  cross-compilation and a static binary possible with no tag at all. The
  other side of it: Go also turns cgo off when it finds no C compiler, so
  `go install …/cmd/hsm-tool@latest` on such a machine now installs a tool
  without PKCS#11 where it used to fail; the error of the tool says so, and
  its README tells how to check a binary.
- **`hsm-tool`** needed no change: it blank-imports the three packages, so
  a default build has every provider, and
  `make build BUILD_FLAGS="-tags xpki_without_gcp"` gives a tool without
  Cloud KMS.
- **What a build has** (v2.1). `ExcludedReason` in `name.go` of each
  package returns the reason of its stub, or `""` from `included.go` in a
  build with the provider, and `cryptoprov/loader.Providers` lists the four
  providers with it, so an application can show which providers it lacks
  before a configuration names one. `crypto11.ListModuleTokens` is in the
  stub too, failing with `ErrProviderExcluded`, for a caller that lists the
  tokens of a module before it has a configuration.
- **A new backend** with a large SDK or with cgo follows the same
  convention: a tag `xpki_without_<name>`, a stub with its loader and
  `ExcludedReason`, and a row in `loader.Providers`.
- **Checked, not only reviewed.** `make test-tags` vets every package with
  each tag and runs the tests with the three tags and without cgo, with no
  fixture. `scripts/check-provider-deps.sh`, in `make lint`, fails when a
  package other than the three providers and `hsm-tool` depends on a
  provider package or an SDK, when a reduced build still depends on the
  SDK it leaves out, and when `go list` fails or lists nothing, so a graph
  that could not be read is never taken for a graph without the SDK. CI
  runs both.

What a build looks like (run on `cmd/hsm-tool` in place of `cmd/app`):

```sh
# AWS: no Cloud KMS, and without cgo no PKCS#11 either; a static binary
CGO_ENABLED=0 go build -tags xpki_without_gcp -o app ./cmd/app
# on premises with an HSM
go build -tags xpki_without_aws,xpki_without_gcp -o app ./cmd/app
# what a binary was built with
go version -m app | grep -e '-tags' -e CGO_ENABLED
```

`hsm-tool`, which imports the three providers, measured after stage 1 (Go
1.27.4, linux/amd64, not stripped):

| Build of `hsm-tool`                                      | Binary   |
| -------------------------------------------------------- | -------- |
| no tag                                                   | 38.5 MiB |
| `-tags xpki_without_gcp`                                 | 26.6 MiB |
| `CGO_ENABLED=0` (static, no PKCS#11)                     | 38.7 MiB |
| `CGO_ENABLED=0 -tags xpki_without_gcp,xpki_without_aws`  | 18.9 MiB |

The tags do not change a `go.mod`, neither this module's nor a client's:
`go mod tidy` reads the constrained files too. The module graph is stage 2.

### Stage 2: provider modules

Proposed; not approved, and nothing of it is implemented. The two KMS
providers and `hsm-tool` become Go modules of their own in this repository,
at the import paths they have now.

```
go.mod                             module github.com/effective-security/xpki/v2
cryptoprov/ crypto11/ csr/ ...     the root module, where it is; tags v2.x.y
v2/cryptoprov/awskmscrypto/go.mod  module github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto
v2/cryptoprov/gcpkmscrypto/go.mod  module github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto
v2/cmd/hsm-tool/go.mod             module github.com/effective-security/xpki/v2/cmd/hsm-tool
go.work                            use the four modules, for work in the repository
```

- **Why a `v2/` directory.** The directory of a module in its repository is
  its path after the repository root, `github.com/effective-security/xpki`,
  and only a `/vN` at the _end_ of a module path is a major version suffix.
  The root module, `…/xpki/v2`, ends with one and stays at the repository
  root. `…/xpki/v2/cryptoprov/awskmscrypto` does not end with one: it is a
  module of major version 1 whose directory is `v2/cryptoprov/awskmscrypto`
  and whose tags are `v2/cryptoprov/awskmscrypto/v1.x.y`. The `v2/`
  directory holds nested modules only, and a directory with a `go.mod` is
  not part of the module around it. The usual nested module of a v2
  repository has the suffix at the end (`…/xpki/cryptoprov/awskmscrypto/v2`)
  and so a new import path, which is the option rejected above.
- **`crypto11` stays in the root module.** Its only dependency is
  `miekg/pkcs11`, one module with no requirements; its cost is cgo, which
  stage 1 removes.
- **`hsm-tool` has to move.** It imports every provider; left in the root
  module it puts both provider modules and their SDKs back into the root
  `go.mod`, which is all that stage 2 removes. The next section has the
  reasoning and what was observed. `xpki-tool` imports none and stays. For
  the same reason the tests of root packages that use a KMS provider move
  into the provider modules: `TestNewRoot` of `authority`,
  `Test_SignPrivateKMS` of `jwt`, `TestKeyInfoKMS` of `certutil` and
  `TestLoad_KMSProviders` of `cryptoprov`, which stage 1 already put in
  files of their own (`*_kms_test.go`). They may import any root package,
  `internal/provtest` and `internal/testenv` included: the `internal` rule
  goes by import path, not by module.
- **The root `go.mod`** loses every AWS and Google requirement: 77
  requirements become about 30.
- **Versions.** A provider module requires the root module at the version
  of the split or later, which is what keeps an older root, one that still
  has the package, out of the same build. It is tagged with the root, with
  the root's minor and patch numbers under major version 1 (S6), and its
  `go.mod` names a _released_ root version: a provider change that needs a
  new root API waits for the root tag. CI builds each provider module
  twice, in the workspace against the root at `HEAD`, and with `GOWORK=off`
  against the root version it requires, which is what a client compiles.
  The split release needs a tag that is chosen in advance (`.VERSION` moves
  to `v2.1`, the release is `v2.1.0`) instead of one counted from the
  commits: the provider modules name it in the commit that creates it. A
  provider module tagged while it still requires an older root would be
  ambiguous with that root in every client.
- **The tags of stage 1** move with the packages and work as before.

#### Why `hsm-tool` cannot stay in the root module

The question, asked when stage 1 was approved: `hsm-tool` is a binary, it is
installed with `go install`, it needs no tag and it is built with every
provider. Does it need a module of its own, or a move under `v2/`?

How the tool is built is not the reason, and stage 2 changes nothing of it:
`go install github.com/effective-security/xpki/v2/cmd/hsm-tool@latest` stays
the command, with no tag, and gives a tool with every provider. The reason
is `go.mod`. A `go.mod` lists what every package of its module needs,
commands included. `hsm-tool` imports both KMS providers, so the module that
holds it requires both provider modules and, as indirect requirements,
their SDKs. If that module is the root module, every client of `cryptoprov`
has them in its module graph again, which is the only thing stage 2 is for.

Observed on the scratch repository (2026-12-06, `GOPROXY=direct`; the
provider module was given a dependency on a second scratch module that
stands for an SDK):

| Root module                                                  | Root `go.mod` requires                                       | `go list -m all` of a client that imports the core package only |
| ------------------------------------------------------------ | ------------------------------------------------------------ | --------------------------------------------------------------- |
| after the split, no command that imports the provider        | nothing                                                      | the root module                                                 |
| with a command in it that imports the provider module        | the provider module, and the SDK module as `// indirect`     | the root module, the provider module and the SDK module         |

`go build ./...` in the root module fails until its `go.mod` has the
requirement (`no required module provides package …`), and `go mod tidy`
adds both lines. The binary of the client and the `require` lines of its own
`go.mod` are the same in both rows: only the module graph differs, with the
minimum versions it sets and what tools report from it. The root module and
the provider module also require each other in the second row.

So the choices are three, and keeping the tool where it is while splitting
the providers is not one of them:

1. **A module of its own at `v2/cmd/hsm-tool`** (the proposal, S5). The
   install command, the import path and the providers of the tool do not
   change; the cost is a third nested module to tag and to build in CI.
2. **Keep `hsm-tool` in the root module and do not split** (stage 1 only).
   Nothing more to release or maintain; goal 6 is dropped, and the binaries
   are already as small as stage 2 would make them.
3. **Split the providers and keep the tool in the root.** Has the release
   cost of the split and gives no client anything: the root `go.mod`
   requires every SDK as it does today.

The `v2/` directory is not a choice either. The directory of a module is
its path after the repository root, so the module
`github.com/effective-security/xpki/v2/cmd/hsm-tool` is the directory
`v2/cmd/hsm-tool`. Observed: with the `go.mod` of such a module in
`cmd/tool2/` and tags of both spellings, `go install …/v2/cmd/tool2@latest`
fails (`module …/v2@latest found, but does not contain package
…/v2/cmd/tool2`), a version query fails (`missing …/v2/cmd/tool2/go.mod at
revision v2/cmd/tool2/v1.0.0`), and the path the directory gives,
`…/cmd/tool2` without `v2`, is rejected because the module declares the
other path. A `go.mod` in `cmd/hsm-tool/` would therefore need the module
path `github.com/effective-security/xpki/cmd/hsm-tool`, a new install
command, in the path space of the v1 module.

Whether stage 2 is worth it is the decision that is open, more than where
the tool lives. Stage 1 already gives a deployment its small binary and its
build without cgo. Stage 2 adds only the module graph of clients: the 17
AWS and 19 Google modules of the baseline leave `go list -m all` with their
lines in `go.sum`, and an SDK the client does not use no longer sets its
minimum versions, for the price of three more modules to release with every
version.

### What an existing application sees

| Step                | Source    | Build command                 | `go.mod`                                                        | Result                             |
| ------------------- | --------- | ----------------------------- | --------------------------------------------------------------- | ---------------------------------- |
| Stage 1, no tag     | unchanged | unchanged                     | the new version                                                 | the same providers, the same files |
| Stage 1, with a tag | unchanged | `-tags …`, or `CGO_ENABLED=0` | the new version                                                 | the providers the build selects    |
| Stage 2             | unchanged | unchanged                     | `go mod tidy` adds the provider modules the application imports | the same providers                 |

Stage 2 on a scratch repository (see [Testing](#testing-of-the-proposal)):

- A client that moves the root module to the split version and does nothing
  else does not build: `no required module provides package
  …/cryptoprov/awskmscrypto; to add it: go get …`. `go mod tidy`, `go get
  ./...` and `go get -u ./...` each add the provider module, with no source
  change.
- `go get` of a provider module in a client with an older root lifts the
  root to the split version.
- A `go.mod` edited by hand to an older root next to a provider module
  fails: `go mod tidy` reports `ambiguous import: found package … in
  multiple modules`. `go get` of the root module at the split version or
  later, then `go mod tidy`, repairs it.
- A client that imports no KMS provider has nothing of them in `go.mod` and
  `go.sum`.
- `go install …/xpki/v2/cmd/hsm-tool@latest` finds the command in its new
  module.

### Decisions

S1 to S4 were approved on 2026-12-06 and are implemented (stage 1). S5 and
S6 are proposed and not approved.

| #   | Question                                        | Proposal                                                                                                                                                                                            | Alternative                                                                                                                      |
| --- | ----------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| S1  | Is a provider a run-time plugin?                | No. Providers stay compiled in and registered from `init()`.                                                                                                                                        | Go `plugin` or a provider process; both rejected above.                                                                          |
| S2  | How does a build leave a provider out?          | Opt-out tags `xpki_without_aws`, `xpki_without_gcp`, `xpki_without_pkcs11` in the provider packages. No tag means every provider.                                                                   | Opt-in tags, or an aggregate package; both rejected above.                                                                       |
| S3  | What is `crypto11` in a build without cgo?      | Its stub: the build succeeds, and a PKCS#11 configuration fails at load with `ErrProviderExcluded`.                                                                                                 | Keep the compile error; then a build without cgo needs `xpki_without_pkcs11` as well.                                            |
| S4  | What does an excluded provider leave behind?    | Its loader function and manufacturer name, registered, returning a wrapped `ErrProviderExcluded`.                                                                                                   | Nothing: the error is `provider not registered`, and a client that names `crypto11.LoadProvider` does not compile under the tag. |
| S5  | Do the KMS providers become modules, and where? | Yes, with `hsm-tool`, under a `v2/` directory at their present import paths; `crypto11` stays in the root module.                                                                                   | Not at all (stage 1 only, goal 6 dropped); or new import paths at the next major version.                                        |
| S6  | How is a provider module versioned?             | `v1.<minor>.<patch>` of the root version it is tagged with, by the tag workflow. A breaking change of a provider waits for the next major version of the root, so that no path gets a second `/vN`. | Versions of its own, released when the SDK changes.                                                                              |

### Risks and constraints

- **The `v2/` layout is unusual.** It follows from the documented path
  rules and worked on a scratch repository, but only with a direct fetch
  from git. `proxy.golang.org`, pkg.go.dev and Dependabot have not seen such
  a repository. Item 14.4 repeats the experiment through the proxy before
  anything moves here; if it fails, stage 2 stops and S5 falls back to new
  import paths at the next major version.
- **Stage 2 changes the release.** Four modules mean four tags for each
  release, a root tag before a provider can require it, Makefile targets and
  coverage over all modules, a Dependabot entry for each `go.mod`, and
  `make docs` for each module. This is the cost of goal 6; stage 1 has none
  of it.
- **A stub can drift.** A new file in a provider package without the
  constraint breaks the tagged build and nothing else. `make test-tags` and
  the dependency check of `make lint` run in CI for that reason.
- **A test in the wrong file is lost in a reduced build.** A test that
  needs no provider but sits in a `*_kms_test.go` or `*_pkcs11_test.go`
  file is not compiled there. The default build, and so the coverage gate,
  still runs it.
- **A tag removes API.** Under its tag a provider package has its loader
  only. This is documented in the `doc.go` of each package and in the
  README.
- **A tag is not a `go.mod` change.** After stage 2 a client that imports a
  provider and excludes it with a tag still requires the provider module:
  the SDK is out of the binary, not out of the module graph. Removing the
  import removes both.
- **`internal` across modules.** The provider modules use the root's
  `internal/provtest` and `internal/testenv` in tests only, so a client
  never compiles them, but those tests follow the root at `HEAD`. The
  `GOWORK=off` build of a provider module therefore covers its non-test
  code only.

### Testing of the proposal

What was run on 2026-12-06 with Go 1.27.4 on linux/amd64, before stage 1:

- The binary sizes and module counts of the baseline, with five programs
  built from this checkout through `go build -overlay`, the checkout itself
  unchanged.
- `CGO_ENABLED=0 go build ./crypto11`: failed with `undefined: pkcs11.Ctx`
  and further errors of the kind.
- The module graph of a client, with scratch modules that `replace` this
  module by the checkout.
- Stage 2, on a scratch git repository that stood for a GitHub one
  (`GOPROXY=direct`, a private module cache): a root module `…/v2` at the
  repository root, tagged `v2.0.0` with a provider package inside and
  `v2.1.0` without it; the package as a nested module under `v2/`, tagged
  `v2/…/v1.0.0`, importing a package and an `internal` package of the root;
  a command as a third module. Every statement of
  [What an existing application sees](#what-an-existing-application-sees)
  about stage 2 is an observed result, and so is a workspace build of the
  three modules.

With stage 1, the same day, SoftHSM 2.6.1 and both `local-kms` 3.11.7
containers:

- `make test-tags`: `go vet` with each tag, the tests with the three tags,
  and vet and the tests with `CGO_ENABLED=0`. It passed with the fixtures
  present, and again with the emulator stopped and no SoftHSM configuration
  in the home directory, which is how CI runs it.
- The stub tests (`TestExcluded` in the three packages) under each tag
  alone, under the three together, and for `crypto11` without cgo with and
  without the tag: the registered name, the exact error text, `errors.Is`
  with `ErrProviderExcluded` through `LoadProvider` and `Load`.
- `scripts/check-provider-deps.sh` passes, and fails as it should on two
  planted mistakes (through `go build -overlay`, the checkout unchanged): a
  blank import of `awskmscrypto` in `csr`, and a file without a constraint
  in `awskmscrypto` and in `crypto11`. It also fails when a `go list` it
  runs fails or lists nothing: a file planted with an import that no module
  provides, under `xpki_without_aws`, and a `go` on the `PATH` that fails
  the listing of the default build after part of its output, the listing
  with `xpki_without_gcp` and the one without cgo, and prints nothing for
  `xpki_without_pkcs11`. The first version of the script printed `ok` in
  each of these five cases (review of pull request 591).
- `hsm-tool` in four builds (the sizes above): `go version -m` shows the
  tags and `CGO_ENABLED`; the build without cgo is statically linked; the
  build without Cloud KMS lists the keys of `local-kms` and answers a Cloud
  KMS configuration with `GCPKMS: build tag xpki_without_gcp: provider is
  excluded from this build`; the build without cgo answers the SoftHSM
  configuration with `SoftHSM: built without cgo: provider is excluded from
  this build`.
- A cross-compilation with no tag, where cgo is off by default:
  `go build ./...` and `go vet ./...` pass for linux/arm64, darwin/arm64
  and windows/amd64, and `hsm-tool` links for each. On the commit before
  stage 1 the first of them fails in `crypto11` (`undefined: pkcs11.Ctx`).
  The binaries were not run.
- `make lint` and `make covtest` with no tag: see the validation in the
  [release notes](../RELEASE_NOTES_2.0.md#validation).
- The two `hsm-tool` experiments of
  [Why `hsm-tool` cannot stay in the root module](#why-hsm-tool-cannot-stay-in-the-root-module),
  on the scratch repository.

Not run: anything through `proxy.golang.org`, pkg.go.dev or Dependabot
(item 14.4); no client application was built in a reduced form; and the
tests of the reduced builds ran on linux/amd64 only.
