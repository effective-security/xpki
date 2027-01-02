# xpki

[![Go Reference](https://pkg.go.dev/badge/github.com/effective-security/xpki/v2.svg)](https://pkg.go.dev/github.com/effective-security/xpki/v2)

Go library and CLI tools for building PKI: hardware or cloud backed keys
(PKCS#11, AWS KMS, GCP KMS), RSA, ECDSA and post-quantum ML-DSA (FIPS 204)
keys, certificate signing requests, a certificate
authority with policy profiles, OCSP and CRL signing, certificate bundling
and verification, and JWT/DPoP token issuance and validation.

The module is `github.com/effective-security/xpki/v2` and targets Go 1.27.

## Packages

| Package                   | Purpose                                                                                                                                                                       |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cryptoprov`              | Provider abstraction (`Provider`, `KeyGenerator`, `KeyManager` with paged and filtered key listings, `Crypto`), config loading, key URIs, PEM helpers, ML-DSA signer contract |
| `crypto11`                | PKCS#11 provider (HSM, SoftHSM): `crypto.Signer`/`crypto.Decrypter` backed by device keys                                                                                     |
| `cryptoprov/awskmscrypto` | AWS KMS provider                                                                                                                                                              |
| `cryptoprov/gcpkmscrypto` | Google Cloud KMS provider                                                                                                                                                     |
| `cryptoprov/inmemcrypto`  | In-memory provider for tests and development                                                                                                                                  |
| `cryptoprov/loader`       | Loads an application's providers from one config file: every provider imported, PKCS#11 vendor names registered from the file                                                 |
| `csr`                     | CSR generation and parsing, key requests (RSA, ECDSA, ML-DSA), SAN and CRL distribution point encoding                                                                        |
| `authority`               | Certificate Authority: issuers, certificate profiles, `Sign`, OCSP and CRL signing                                                                                            |
| `certutil`                | Certificate, PEM, chain and bundle helpers, hashes, OCSP requests, ML-DSA OCSP responses, OCSP responder authorization                                                        |
| `jwt`                     | JWT signing and verification (HMAC, RSA, ECDSA, ML-DSA), claims, static and remote JWKS key sets                                                                              |
| `jwt/dpop`                | DPoP proof creation and verification (RFC 9449)                                                                                                                               |
| `jwt/accesstoken`         | Opaque access-token helpers on top of `jwt`                                                                                                                                   |
| `jwt/oauth2client`        | OAuth2 client for token endpoints                                                                                                                                             |
| `dataprotection`          | Symmetric AEAD protection of small payloads and JSON objects                                                                                                                  |
| `armor`                   | Armored (PEM-like) block decoding                                                                                                                                             |
| `oid`                     | Names of object identifiers; registry and Go types for X.509 extensions (RFC 5280, STIR/SHAKEN, CT and others) |
| `x/print`                 | Pretty printers for certificates (with decoded extensions), CSRs, CRLs and OCSP responses |
| `testca`                  | Test-only CA and certificate generator                                                                                                                                        |

See [`Documentation/codemap.md`](Documentation/codemap.md) for entry points
and invariants per package, [`Documentation/design`](Documentation/design/README.md)
for the high-level design of the main packages, [`FINDINGS.md`](FINDINGS.md)
for known defects, and [`ROADMAP.md`](ROADMAP.md) for planned work.

## Install

```sh
go get github.com/effective-security/xpki/v2
go install github.com/effective-security/xpki/v2/cmd/hsm-tool@latest
go install github.com/effective-security/xpki/v2/cmd/xpki-tool@latest
```

## Configuration

### Crypto provider

A provider is described by a small token config: JSON (`.json`), TOML
(`.toml`), or YAML (any other extension), as every configuration file and
CSR profile of the module. TOML has the keys of YAML. The
`Manufacturer` selects the registered loader; the remaining fields are
provider specific. Import the provider package for its side-effect
registration.

SoftHSM / PKCS#11 (`crypto11`, manufacturer `SoftHSM`):

```json
{
  "Manufacturer": "SoftHSM",
  "Path": "/usr/lib/softhsm/libsofthsm2.so",
  "TokenLabel": "xpki_unittest",
  "Pin": "file:/home/me/softhsm2/xpki_pin.txt"
}
```

AWS KMS (`awskmscrypto`, manufacturer `AWSKMS`):

```json
{
  "Manufacturer": "AWSKMS",
  "Model": "14555",
  "Attributes": "Endpoint=http://localhost:14555,Region=us-west-2"
}
```

`Attributes` are optional. Besides `Endpoint` and `Region`, they set how keys
are listed: `TagSearch=true` answers a tag filter with the Resource Groups
Tagging API (it needs `tag:GetResources` and `kms:TagResource`),
`LabelSearch=scan` finds a label by describing every key instead of through
its alias, and `DescribeConcurrency` and `MetadataCacheSize` bound the
requests and the memory of a listing; see the package documentation of
`awskmscrypto`.

`AliasPrefix=acme/` and `RequiredTags=org=acme;env=prod` confine the provider to
the keys with an alias below the prefix and with these tags: `GenerateKey` sets
them, and every other operation and every signature refuses another key of the
account with `awskmscrypto.ErrKeyOutOfScope`. See
[`Documentation/design/credentials.md`](Documentation/design/credentials.md#a-provider-confined-to-a-part-of-an-account).

Google Cloud KMS (`gcpkmscrypto`, manufacturer `GCPKMS`); `Keyring` is required:

```json
{
  "Manufacturer": "GCPKMS",
  "Model": "my-keyring",
  "Attributes": "Keyring=projects/my-project/locations/us-central1/keyRings/my-keyring"
}
```

In-memory (`inmemcrypto`, manufacturer `inmem`):

```json
{
  "Manufacturer": "inmem",
  "TokenLabel": "inmem_unittest",
  "Pin": "file:inmem_pin.txt"
}
```

`Pin` accepts a literal value, `file:<path>`, or an environment reference,
see `cryptoprov.TokenConfig` in the code map.

Private keys that live in a provider are referenced by a PKCS#11 style URI
and can be used anywhere a PEM key is accepted (issuer config, JWT config):

```text
pkcs11:manufacturer=AWSKMS;id=c98c624e-3609-4d8f-a615-9031b3a811d4;serial=arn:aws:kms:eu-west-2:111122223333:key/c98c624e-3609-4d8f-a615-9031b3a811d4;type=private
```

### Choosing the providers of a build

A binary links every provider package that its source imports, and each
cloud SDK is large: `hsm-tool`, which imports all three, is about 38 MiB,
27 MiB without Cloud KMS, and 19 MiB with neither KMS provider nor PKCS#11
(linux/amd64). An application that runs on one backend can leave the others
out when it is built, with no change of its source or configuration:

| Build                                           | Leaves out                                    |
| ----------------------------------------------- | --------------------------------------------- |
| `-tags xpki_without_aws`                        | `awskmscrypto` and the AWS SDK                |
| `-tags xpki_without_gcp`                        | `gcpkmscrypto`, the Cloud KMS client and gRPC |
| `-tags xpki_without_pkcs11`, or `CGO_ENABLED=0` | `crypto11`, `miekg/pkcs11` and cgo            |

```sh
# for AWS: no Cloud KMS, and without cgo no PKCS#11 either; a static binary
CGO_ENABLED=0 go build -tags xpki_without_gcp -o app ./cmd/app
# on premises with an HSM
go build -tags xpki_without_aws,xpki_without_gcp -o app ./cmd/app
# what a binary was built with
go version -m app | grep -e '-tags' -e CGO_ENABLED
```

- A build with no tag has every provider the source imports, as before.
- A provider that is left out keeps its registered name. Loading a token
  config that names it fails with an error that is
  `cryptoprov.ErrProviderExcluded` and says why, for example
  `GCPKMS: build tag xpki_without_gcp: provider is excluded from this build`.
- Under its tag a provider package has its loader only:
  `crypto11.LoadProvider`, and `ProviderName`, `KmsLoader` and
  `KmsCredentialsLoader` of the KMS packages. Code that uses anything else of the package does not compile
  with that tag.
- `crypto11` needs cgo. A build without cgo, which is also what a
  cross-compilation is by default, used to fail to compile; it now builds
  without the PKCS#11 provider, and a PKCS#11 token config fails when it is
  loaded (`SoftHSM: built without cgo: provider is excluded from this build`).
- The tags decide what is linked, not what `go.mod` requires: the module
  graph of an application is the same with and without them.

### Certificate Authority

```yaml
authority:
  issuers:
    - label: TrustyCA
      type: trusty
      cert: /tmp/xpki/certs/l2_ca.pem
      key: /tmp/xpki/certs/l2_ca.key # PEM file or pkcs11: URI
      ca_bundle: /tmp/xpki/certs/l1_ca.pem
      root_bundle: /tmp/xpki/certs/root_ca.pem
      aia:
        issuer_url: http://localhost:7880/v1/cert/${ISSUER_ID}
        crl_url: http://localhost:7880/v1/crl/${ISSUER_ID}
        ocsp_url: http://localhost:7880/v1/ocsp

profiles:
  server:
    expiry: 168h
    backdate: 30m
    usages: [signing, key encipherment, server auth]
    allowed_extensions:
      - 1.3.6.1.5.5.7.1.1 # AIA
      - subject alt name # a registered name, or 2.5.29.17

  shaken:
    expiry: 8760h
    usages: [signing]
    extensions:
      - id: tn auth list # 1.3.6.1.5.5.7.1.26
        content:
          - spc: "1234"
      - id: 1.2.3.4.5 # an extension without a Go type: its DER
        critical: true
        value: hex:0500
```

A profile controls validity, key usages, allowed extensions, name and SAN
policies, and path length. Requester CSR fields not permitted by the profile
are dropped or rejected at `Issuer.Sign`.

`allowed_extensions` lists the extensions a request may supply, in
`SignRequest.Extensions` or in the CSR. An extension that is not listed fails
the request, and an empty list allows none. Key usage, EKU, SAN, basic
constraints, key identifiers and OCSP no-check are never taken from a CSR,
listed or not: they are ignored there, and the SAN is rebuilt from the
`allowed_fields` names. An allow-listed CSR AIA or CRL DP is kept
only when the issuer does not generate one. Explicit `NotBefore`/`NotAfter`
must fit the profile: lifetime no longer than `expiry` and no shorter than
`min_expiry`, when it is set, `NotAfter` after now, and `NotBefore` no earlier
than now minus `backdate`. A populated `allowed_profiles` on an issuer limits it
to the listed profiles, issuer-specific and `issuer_label: "*"` alike.

A profile adds `extensions` to every certificate. An extension is named by
dotted decimals or by a name registered in `oid`, and has either `content`,
the decoded value of an extension `oid` has a Go type for, or `value`, its
DER in hex or base64. `LoadConfig` rejects a profile whose extension does
not encode. `xpki-tool cert info --extensions` prints the extensions of a
certificate in the same syntax. The types and their YAML form are in
[`Documentation/design/extensions.md`](Documentation/design/extensions.md).

### JWT provider

```yaml
issuer: trusty-dev.com
token_expiry: 12h
kid: 0
keys:
  - id: 0
    seed: <symmetric seed>
```

or, for an asymmetric signer:

```yaml
issuer: trusty-dev.com
private_key: pkcs11:manufacturer=AWSKMS;id=...;type=private
```

Token verification against an OpenID Connect issuer:

```yaml
issuer: https://accounts.google.com
jwks_uri: https://www.googleapis.com/oauth2/v3/certs
```

## Usage

### Load providers and sign with an HSM key

```go
import (
    "github.com/effective-security/xpki/v2/cryptoprov"
    _ "github.com/effective-security/xpki/v2/crypto11"                 // registers "SoftHSM"
    _ "github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"  // registers "AWSKMS"
)

crypto, err := cryptoprov.Load("/etc/xpki/softhsm.json", []string{"/etc/xpki/awskms.json"})
if err != nil {
    return err
}
// Load a key by PEM file or by pkcs11: URI, whichever the file holds.
signer, err := crypto.NewSignerFromFromFile(ctx, "/etc/xpki/ca.key")
```

### Load the providers of an application from one file

`cryptoprov/loader` does the above from a configuration file, and imports
every provider, so an application needs no blank import. A PKCS#11 token of
a vendor other than SoftHSM is configured under the vendor's name, which
`pkcs11_manufacturers` registers for the PKCS#11 provider. Relative
locations are relative to the configuration file.

```yaml
# /etc/xpki/crypto.yaml
default: utimaco.json # its Manufacturer is "Utimaco"
providers:
  - awskms.json
pkcs11_manufacturers:
  - Utimaco
```

```go
import "github.com/effective-security/xpki/v2/cryptoprov/loader"

crypto, err := loader.Load("/etc/xpki/crypto.yaml")
```

An application that keeps the three keys in its own configuration embeds
`loader.CryptoConfig` and calls `loader.FromConfig`.

### Register and use PKCS#11 HSM providers

`cryptoprov` routes each token config to a backend loader using its
`Manufacturer` field (looking it up in a process-global registry). Each
built-in provider package self-registers its fixed name from `init()`:

| Package | Registered `Manufacturer` |
| --- | --- |
| `crypto11` | `SoftHSM` |
| `cryptoprov/awskmscrypto` | `AWSKMS` |
| `cryptoprov/gcpkmscrypto` | `GCPKMS` |
| `cryptoprov/inmemcrypto` | `inmem` |

For a PKCS#11 HSM from any other vendor (for example `Utimaco` or `Thales`),
the token config should use that vendor's name in `Manufacturer` (which is
also used for provider identity and `pkcs11:` key URIs). Because `crypto11`
only registers `SoftHSM` by default, you must map the vendor name to
`crypto11.LoadProvider` in one of two ways:

1. **Via configuration (`cryptoprov/loader`):** list the vendor name(s) in
   `pkcs11_manufacturers`. `loader.FromConfig` (called by `loader.Load`)
   registers them before loading `default` and `providers`.
2. **In code:** call `loader.RegisterPKCS11("Utimaco", "Thales")` or
   `cryptoprov.Register("Utimaco", crypto11.LoadProvider)` before calling
   `cryptoprov.Load` / `cryptoprov.LoadProvider`.

```json
// /etc/xpki/utimaco.json
{
  "Manufacturer": "Utimaco",
  "Path": "/opt/utimaco/lib/libcs_pkcs11_R3.so",
  "TokenLabel": "my-hsm-token",
  "Pin": "file:/etc/xpki/hsm_pin.txt"
}
```

How `pkcs11_manufacturers` behaves:

- **Omitted or empty:** only `SoftHSM` maps to `crypto11.LoadProvider`.
  SoftHSM, AWS KMS, GCP KMS, and in-memory configs still load normally. Any
  token config with another `Manufacturer` (for example `Utimaco`) fails
  with `provider not registered: Utimaco` unless it was registered in code.
- **Listed, but unused by `default` or `providers`:** no error occurs and
  no PKCS#11 module (`.so`/`.dylib`) is opened or validated at load time.
  The name is simply registered in the process-global registry and remains
  available for later `cryptoprov.LoadProvider` / `cryptoprov.Load` calls.
  (Listing `SoftHSM` is redundant but harmless.)
- **Already registered name:** keeps its existing loader (`ErrDuplicateProvider`
  is ignored and logged at debug level), so repeated or concurrent calls are
  safe.
- **Invalid name:** an empty string or any non-PKCS#11 built-in name
  (`AWSKMS`, `GCPKMS`, `inmem`) fails before any name in the list is
  registered and before any provider is loaded.
- **Process-global scope:** registrations made during `FromConfig`/`Load`
  stay in the registry even if loading a token config subsequently fails.
  To keep them out of the process, pass a registry of your own, a copy of the
  global one: `loader.FromConfigWith(cryptoprov.NewRegistry(), cfg)`.
- **Builds without PKCS#11 (`xpki_without_pkcs11` or `!cgo`):** registering
  a vendor name still succeeds, and loading a token config with that name
  fails with `cryptoprov.ErrProviderExcluded`.

### Load a KMS provider with credentials of its own

A KMS provider authenticates as the process (the AWS SDK default chain, Google
Application Default Credentials). `LoadProviderWithCredentials` loads one with
other credentials, such as the cloud account of a customer. It never falls back
to the identity of the process, and nothing is written to disk.

```go
// both come from a record that the application keeps encrypted
cfg, err := cryptoprov.ParseTokenConfig("org.json", configJSON)
if err != nil {
    return err
}
var creds cryptoprov.Credentials
if err = json.Unmarshal(credentialsJSON, &creds); err != nil {
    return err // also for an unknown, repeated or empty field
}
provider, err := cryptoprov.LoadProviderWithCredentials(cfg, &creds)
```

One of these is `credentialsJSON`:

```json
{"aws": {"access_key_id": "...", "secret_access_key": "..."}}
{"aws": {"role_arn": "arn:aws:iam::123456789012:role/kms", "external_id": "..."}}
{"gcp": {"service_account_key": "{\"type\": \"service_account\", ...}"}}
{"gcp": {"impersonate_service_account": "kms@project.iam.gserviceaccount.com"}}
```

The JSON and YAML decoders are strict: without a misspelled key, the last form
would be valid and use the identity of the process. A record that leaves the key
out is such a request, so check it when the customer has to give a key
(`creds.GCP.ServiceAccountKey == ""`, `!creds.AWS.HasAccessKey()`).

Commented samples of each form are in
[`awskmscrypto/testdata`](cryptoprov/awskmscrypto/testdata) and
[`gcpkmscrypto/testdata`](cryptoprov/gcpkmscrypto/testdata). The application
chooses the external ID, accepts a role only when its trust policy requires that
ID (`awskmscrypto.CheckRoleExternalID` returns nil), and does not take the
`Endpoint` attributes from the customer.

A key of the customer is loaded from its provider, and not from the one that the
key URI names. `providers` is a `*cryptoprov.Crypto`:

```go
if err = providers.AddWithID(providerID, provider); err != nil {
    return err
}

// later, after the check that providerID belongs to the caller
provider, err = providers.ByID(providerID)
if err != nil {
    return err
}
signer, err := cryptoprov.NewSignerFrom(ctx, provider, keyURI)
```

The rules are in
[`Documentation/design/credentials.md`](Documentation/design/credentials.md).

### List the providers

`Providers` returns the default provider, then the others in the order of
their configurations. `Type` is the kind of the backend (`pkcs11`, `aws`,
`gcp`, `inmem`) and `Region` the AWS Region or the location of the Google
Cloud key ring; a PKCS#11 token and the in-memory provider return
`cryptoprov.RegionLocal` (`local`).

```go
for _, p := range crypto.Providers() {
    fmt.Println(p.Manufacturer(), p.Model(), p.Type(), p.Region())
}
// SoftHSM SoftHSM v2 pkcs11 local
// AWSKMS KMS aws us-west-2
```

### List and describe keys

A provider that is a `cryptoprov.KeyManager` lists its keys by page and
filter and fills only the fields the request asks for. `AllKeys` reads every
page; a listing never returns a public key, `KeyInfo` does on request.

```go
km, ok := crypto.Default().(cryptoprov.KeyManager)
if !ok {
    return errors.New("the provider does not manage keys")
}
req := &cryptoprov.ListKeysRequest{
    Filter: cryptoprov.KeyFilter{
        LabelPrefix: "issuer-",
        Usage:       cryptoprov.KeyUsageSign,
        States:      []cryptoprov.KeyState{cryptoprov.KeyStateEnabled},
    },
    Fields: cryptoprov.KeyFieldMetadata,
}
for key, err := range cryptoprov.AllKeys(ctx, km, req) {
    if err != nil {
        return err
    }
    fmt.Println(key.ID, key.Label, key.Type, key.Size)
}
info, err := km.KeyInfo(ctx, keyID, cryptoprov.KeyFieldMetadata|cryptoprov.KeyFieldPublicKey)
```

What a listing costs on each backend, and the AWS KMS settings that keep it
proportional to the answer (`TagSearch`, `LabelSearch`), are in
[`Documentation/design/keymanager.md`](Documentation/design/keymanager.md).

### Create a key and CSR

```go
prov := csr.NewProvider(crypto.Default())
req := &csr.CertificateRequest{
    CommonName: "localhost",
    SAN:        []string{"localhost", "127.0.0.1", "spiffe://trusty/all"},
    KeyRequest: prov.NewKeyRequest("server", "ECDSA", 256, csr.SigningKey),
    Names:      []csr.X509Name{{Country: "US", Organization: "trusty.com"}},
}
csrPEM, priv, keyID, err := prov.GenerateKeyAndRequest(ctx, req)
```

### Post-quantum keys (ML-DSA)

Every provider generates ML-DSA (FIPS 204) keys; the request names the
parameter set as the size:

```go
req.KeyRequest = prov.NewKeyRequest("server-pq", csr.AlgoMLDSA, csr.MLDSA65, csr.SigningKey)
```

or, in a CSR profile, `key: {algo: ML-DSA, size: 65}`. The CSR and the
certificates issued for it carry `x509.MLDSA65`; `certutil.IsPostQuantumKey`
and `certutil.IsPostQuantumCertificate` detect such keys and certificates,
and a profile can require or forbid them with
`allowed_key_algorithms: [ml-dsa]`. A certificate for an ML-DSA key cannot have
`key encipherment`, `data encipherment`, `key agreement`, `encipher only` or
`decipher only` (RFC 9881): the request fails, so the `server` profile above
issues only to classical keys. An ML-DSA signer signs the message, not
a digest: pass the message with nil options (or `*mldsa.Options`), or a
64-byte μ with `crypto.MLDSAMu`; a digest hash is an error. Private keys
are exported as PKCS#8 (seed form); `hsm-tool hsm key generate --algo ML-DSA
--size 65` prints one.

An ML-DSA key also signs OCSP responses and JWTs. `certutil.CreateOCSPResponse`
and `certutil.ParseOCSPResponse` cover what `golang.org/x/crypto/ocsp` cannot; a
delegated responder keeps a P-256 key, whose signature that package verifies,
unless `aia.delegated_ocsp_key_algo` says otherwise. `jwt` and `jwt/dpop` use the RFC
9964 algorithms and `AKP` JWKs: a provider or `dpop.NewSigner` picks them from the
key, about 6 to 11 KB per proof, so check the header limits on the way.

The `crypto11` support needs a PKCS#11 v3.2 token; it is tested on SoftHSM 2.7.0
([softhsm2pqc](https://github.com/effective-security/softhsm2pqc)) and has run on
Kryoptic 1.5.4.
The AWS KMS request shapes are verified against the live service, and the
tests run them on local-kms 4.0.0-rc.2, the first emulator with ML-DSA keys. Google Cloud
KMS did not offer ML-DSA for HSM keys when it was tried (2026-11-12), and this
provider creates HSM keys only, so `GenerateKey` returns
`cryptoprov.ErrNotSupported` there and the GCP request shapes are not verified;
see [`Documentation/design/pqc.md`](Documentation/design/pqc.md).

### Run a CA

```go
cfg, err := authority.LoadConfig("/etc/xpki/ca-config.yaml")
if err != nil {
    return err
}
ca, err := authority.NewAuthority(ctx, cfg, crypto)
if err != nil {
    return err
}
issuer, err := ca.GetIssuerByProfile("server")
if err != nil {
    return err
}
cert, certPEM, err := issuer.Sign(ctx, csr.SignRequest{
    Request: string(csrPEM),
    Profile: "server",
    SAN:     []string{"localhost"},
})
```

`Issuer.SignOCSP` and the CRL helpers produce signed OCSP responses and
CRLs for the issuer's certificates.

### Verify a certificate chain

```go
bundle, status, err := certutil.LoadAndVerifyBundleFromPEM(
    "server.pem", "intermediates.pem", "roots.pem",
    certutil.WithKeyUsages(x509.ExtKeyUsageServerAuth),
)
```

Without a root file the bundler only checks that each certificate signs the
previous one (`Force`). To verify against the platform trust store, pass
`certutil.WithSystemRoots(true)`; system roots are never trusted implicitly.

### Check an OCSP response

```go
res, err := certutil.ParseOCSPResponseForCert(der, cert, issuer)
if err != nil {
    return err
}
// the CA or a responder it authorized signed it, for a certificate of issuer
if err := certutil.VerifyOCSPResponder(res, issuer); err != nil {
    return err
}
if !res.NextUpdate.IsZero() && res.NextUpdate.Before(time.Now()) {
    return errors.New("OCSP response is expired")
}
status := res.Status // ocsp.Good, ocsp.Revoked or ocsp.Unknown
```

The parsers check signatures only, as `golang.org/x/crypto/ocsp` does: without
`VerifyOCSPResponder` any certificate the CA issued can sign a status they
accept.

### Issue and verify JWTs

```go
prov, err := jwt.LoadProvider(ctx, "/etc/xpki/jwtprov.yaml", crypto)
if err != nil {
    return err
}
claims := jwt.CreateClaims("jti-1", "subject", prov.Issuer(), []string{"api"}, time.Hour, nil)
token, err := prov.Sign(ctx, claims)

parsed, err := prov.ParseToken(ctx, token, &jwt.VerifyConfig{
    ExpectedIssuer:   prov.Issuer(),
    ExpectedAudience: []string{"api"},
})
```

Tokens from a third-party OIDC issuer are verified with
`jwt.NewParser(cfg)`, which loads keys from a static JWKS or a `jwks_uri`.
A key is chosen by `kid` and the token algorithm; a token without `kid` needs
exactly one eligible signing key. A remote set caches the document for the
lifetime its `Cache-Control` or `Expires` header states, between 5 minutes
and 1 hour, refreshes it in the background before that ends, and keeps
expired keys for 24 hours while the endpoint fails. It also refetches when no
cached key fits, at most once per 10s, with a 10s fetch timeout and a 1 MiB
response limit. `jwt.NewRemoteKeySet` options, or `jwks_client` in the parser
configuration, change these.

## CLI tools

- [hsm-tool](cmd/hsm-tool/README.md): list, inspect, generate and delete
  keys in an HSM or KMS; create CSRs and sign certificates with those keys.
- [xpki-tool](cmd/xpki-tool/README.md): inspect and validate certificates,
  CSRs, CRLs and OCSP responses.

```sh
hsm-tool softhsm install --dir ~/softhsm --token dev   # a SoftHSM token for development, with ML-DSA
hsm-tool --cfg /etc/xpki/softhsm.json hsm key list
hsm-tool --cfg /etc/xpki/awskms.json hsm key list --usage sign --prefix issuer- --limit 20
xpki-tool cert info server.pem
```

## Development

Requirements: Go 1.27, a C compiler for PKCS#11/cgo, `openssl`, and Docker for
the local AWS KMS emulator and for SoftHSM. The PKCS#11 tests run on
[softhsm2pqc](https://github.com/effective-security/softhsm2pqc), SoftHSM 2.7
with ML-DSA, whose binaries need x86-64 Linux with glibc 2.38 or newer; no
SoftHSM has to be installed.

`make hsmconfig` builds `bin/hsm-tool` and runs its `softhsm install`, which
copies the PKCS#11 module and `softhsm2-util` out of the softhsm2pqc image that
`docker-compose.yml` pins into `~/.xpki/softhsm2pqc` and creates the test token
there, erasing the one of an earlier run. It then verifies the generated
configuration and PIN with `hsm-tool hsm key list`. The module is
loaded into the test process, so no container keeps running. The fixture has
its own `softhsm2.conf` and token directory, and leaves those of a SoftHSM the
distribution installed alone. The tests find it themselves; any other program
that loads the module needs `SOFTHSM2_CONF`, or it reads
`~/.config/softhsm2/softhsm2.conf` and the tokens of that other SoftHSM:

```sh
SOFTHSM2_CONF=~/.xpki/softhsm2pqc/softhsm2.conf \
    bin/hsm-tool --cfg ~/.xpki/softhsm_unittest.json hsm key list
```

Without Docker, download a
[release tarball](https://github.com/effective-security/softhsm2pqc/releases)
and run `make hsmconfig SOFTHSM_TARBALL=softhsm2pqc-<version>-linux-amd64.tar.gz`.

```sh
make tools            # golangci-lint, cov-report, govulncheck, gomarkdoc (pinned versions)
make hsmconfig        # install SoftHSM (softhsm2pqc), create the token and ~/.xpki/softhsm_unittest.json
make start-local-kms  # start two local-kms containers on :14555 and :14556
make test             # full test suite (needs the two steps above)
make test-tags        # vet and test the builds without a provider and without cgo (no fixture needed)
make test RACE=true   # under the race detector
make covtest coverage # coverage report
make lint             # fmt-check, go vet, govulncheck, provider dependency check, golangci-lint (read-only)
make build            # builds bin/hsm-tool and bin/xpki-tool
make docs             # regenerate Documentation/*.md (gomarkdoc) and CLI help dumps
make all              # clean, tools, generate, hsmconfig, start-local-kms, covtest
```

The AWS emulator does not check credentials, but the SDK requires them:

```sh
export AWS_ACCESS_KEY_ID=notusedbyemulator
export AWS_SECRET_ACCESS_KEY=notusedbyemulator
export AWS_DEFAULT_REGION=us-west-2
```

CI (`.github/workflows/unittest.yml`) runs `make lint`, `make test-tags`,
and `make covtest` with SoftHSM and local-kms, and requires more than 90%
total coverage;
documentation-only pull requests skip the job. Merges to `main` are tagged
from `.VERSION` plus the commit count.

## Contributing

Read [`AGENTS.md`](AGENTS.md) for coding, error handling, testing and
documentation rules, and keep [`Documentation/codemap.md`](Documentation/codemap.md)
current in the same change as the code.

Generated API reference (`make docs`, gomarkdoc, do not edit): [Documentation/api](Documentation/api)

## License

See [LICENSE](LICENSE).
