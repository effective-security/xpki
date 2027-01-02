# xpki v2.1 release notes

v2.1 lets an application list the providers of a `cryptoprov.Crypto` and
ask each for its type and its region, moves the token selection and the
revocation checks of the tools into the library, with what a key management
application needs besides (see
[For a key management application](#for-a-key-management-application)),
loads a KMS provider with the credentials of a customer (see
[KMS providers with credentials of their own](#kms-providers-with-credentials-of-their-own)),
keeps the providers of several customers apart (see
[Providers of several customers](#providers-of-several-customers)),
confines an AWS KMS provider to a part of an account (see
[An AWS KMS provider confined to a part of an account](#an-aws-kms-provider-confined-to-a-part-of-an-account)),
tells an error of a sign request from a failure of the issuer (see
[Errors of a sign request](#errors-of-a-sign-request)),
sends a failed OAuth2 code exchange once (see
[The auth style of an OAuth2 client](#the-auth-style-of-an-oauth2-client)),
signs the certificate that was checked (see
[A certificate that is checked before it is signed](#a-certificate-that-is-checked-before-it-is-signed)),
signs only the extensions that a profile lists (see
[The extensions of a request follow the profile](#the-extensions-of-a-request-follow-the-profile)),
refuses a validity that is over or too short (see
[The shortest validity of a profile](#the-shortest-validity-of-a-profile)),
and changes the fixtures of the tests:
the PKCS#11 token and the AWS KMS emulator both have ML-DSA now, so the
post-quantum paths of `crypto11` and `awskmscrypto` run in CI. An
application that uses the providers of this module and builds against v2.0
builds against v2.1. One that implements `cryptoprov.Provider` itself adds
two methods; see [Client changes](#client-changes).

## New

### Listing the providers, their type and region

An application had `Crypto.Default` and `Crypto.ByManufacturer`, a lookup by
a name it already knew, and a `Provider` said nothing about its backend but
the manufacturer and model of its token config. v2.1 adds what an
administration page or a start-up log needs to show what a process signs
with:

```go
for _, p := range crypto.Providers() {
    fmt.Println(p.Manufacturer(), p.Model(), p.Type(), p.Region())
}
```

- **`Crypto.Providers() []Provider`** returns every provider: the default
  one first, then the others in the order they were added, which for `Load`
  is the order of the configurations. A provider is listed once, also when
  it was added more than once or is the default. The slice is a copy. The
  call does not lock and may run while another goroutine calls `Add`.
- **`Provider.Type() ProviderType`** is the kind of the backend. The
  manufacturer does not say it: that is a name of the token config, and
  `crypto11` loads the token of any vendor under the name the application
  registers. `ProviderType` is a string type with a constant for each
  provider of the module; a provider of another module returns its own
  value.
- **`Provider.Region() string`** is where a cloud provider keeps its keys.
  A provider that is not a regional service returns `cryptoprov.RegionLocal`
  (`local`). An empty region means a cloud provider whose configuration
  names none.

| Provider                  | `Type()`                         | `Region()`                                                                                                                                                              |
| ------------------------- | -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `crypto11`                | `ProviderTypePKCS11` (`pkcs11`)  | `local`: the module runs in the process, wherever the HSM is                                                                                                            |
| `awskmscrypto`            | `ProviderTypeAWS` (`aws`)        | The AWS Region of the client: the `Region` attribute, else the one the SDK chain resolved (`AWS_REGION`, the shared config). Empty when neither names one               |
| `gcpkmscrypto`            | `ProviderTypeGCP` (`gcp`)        | The location of the key ring, `L` of `Keyring=projects/P/locations/L/keyRings/R`: a region, a multi-region (`us`) or `global`. Empty when the attribute has another form |
| `inmemcrypto`, `testprov` | `ProviderTypeInMemory` (`inmem`) | `local`                                                                                                                                                                 |

`Type` and `Region` read the configuration the provider was loaded with:
they make no request, cannot fail, and return the same value for the life of
the provider. Loading is unchanged: an AWS provider with no Region and a GCP
`Keyring` of another form load as before.

`Crypto.Add` of the default provider itself stays a no-op and no longer
copies it into the lookup map, which `ByManufacturer` never read for it.

### Loading the providers of an application: `cryptoprov/loader`

Each application had the same start-up code: blank imports of the
providers, `cryptoprov.Register(vendor, crypto11.LoadProvider)` for every
PKCS#11 vendor of its tokens, then `cryptoprov.Load`. The new package
`cryptoprov/loader` does it from one file:

```yaml
default: utimaco.json # a token config whose Manufacturer is "Utimaco"
providers:
  - awskms.json
pkcs11_manufacturers:
  - Utimaco
```

```go
crypto, err := loader.Load("/etc/xpki/crypto.yaml")
```

- **`loader.Load(filename)`** reads the file with `LoadConfig` and loads the
  providers with `FromConfig`. **`LoadConfig`** reads JSON (`.json`) or
  YAML, rejects an unknown key, and resolves a relative location against the
  directory of the file (`""` and `inmem`, the in-memory provider, are kept).
- **`loader.FromConfig(*CryptoConfig)`** is for an application that keeps
  the three keys in its own configuration; it uses the locations as given.
- **`loader.RegisterPKCS11(names...)`** registers the PKCS#11 provider under
  vendor names. A name that already has a loader keeps it (`SoftHSM` always
  has one), so a repeated call does nothing; an empty name or the name of a
  provider that is not PKCS#11 (`AWSKMS`, `GCPKMS`, `inmem`) is an error and
  registers no name. Registrations are process-global.
- The package imports every provider of the module, so an application that
  uses it links all of them; the build tags `xpki_without_*` still leave a
  provider out, and a token of that provider then fails with
  `ErrProviderExcluded`.

`cryptoprov.Register` of a name that has a loader returns an error that is
`cryptoprov.ErrDuplicateProvider` (`errors.Is`); before, it was an error
without a sentinel. Its text is now
`already registered: <name>: duplicate provider`.

`cryptoprov.Register` of a nil loader is an error too, `nil provider loader: <name>`,
and leaves the name free. Before, the loader was registered, and `LoadProvider` of
that manufacturer was a panic (XPKI-134).

### A registry of provider loaders

The names that `cryptoprov.Register` and `loader.RegisterPKCS11` add are global to the
process, so two parts of an application, or two tests, could not use one name for
different loaders, and a test had to unregister its names.

- **`cryptoprov.NewRegistry()`** returns a `Registry`, a copy of the registry of the
  process. Call it from `main` or later, when the imported providers are registered, and
  not for a package-level variable. Its methods are `Register`,
  `RegisterWithCredentials`, `Unregister`, `Registered`, `LoadProvider`,
  `LoadProviderFromConfig`, `LoadProviderWithCredentials` and `Load`. A later change of
  one registry is not seen by another. The zero value is an empty registry.
- **`loader.FromConfigWith(registry, cfg)`** and
  **`loader.RegisterPKCS11With(registry, names...)`** do what `FromConfig` and
  `RegisterPKCS11` do, in that registry and not in the process.
- The functions of both packages work on the registry of the process as before.
  **`cryptoprov.Registered`** now returns the names sorted; they had no order.

A registry is not needed for the providers of several customers, which differ in their
credentials and not in their loaders ([below](#providers-of-several-customers)).

### KMS providers with credentials of their own

A KMS provider authenticated as the process: the AWS SDK default chain or
Google Application Default Credentials. An application can now load one with the
credentials of a customer, from a record it keeps encrypted (roadmap item 15;
the reasons are in [design/credentials.md](design/credentials.md)):

- **`cryptoprov.LoadProviderWithCredentials(cfg, *Credentials)`** loads the
  provider of `cfg` with the credentials and never with the identity of the
  process instead. Nil, incomplete or foreign credentials are
  `ErrInvalidCredentials`, a provider that takes none (`crypto11`,
  `inmemcrypto`) is `ErrNotSupported`, and one the build left out is
  `ErrProviderExcluded`. It makes no request, also not to the metadata server of
  Google Cloud, or of EC2 with `AWS_DEFAULTS_MODE=auto` (XPKI-136): wrong
  credentials, or a process without default credentials that has to impersonate
  an account, fail the first key operation. An operation waits for a role or a
  token as long as its context allows, and one renewal ends after 30 seconds,
  with all its requests.
- **`cryptoprov.Credentials`** has `AWS` or `GCP`. AWS takes an access key, a
  role with an external ID that the process assumes, or a role that the access
  key assumes; the `Region` attribute is required. Google Cloud takes a service
  account key, or a service account that the key or the process impersonates,
  through `delegates` or not. Only a key of the type `service_account` for
  Google's token server is accepted. The JSON and YAML forms have the secrets;
  `String` and the `fmt` verbs do not (the package documentation has the two
  cases in which `fmt` does not ask the type). Decoding them is strict, with
  `json.Unmarshal` too: a field that is unknown, repeated, empty or null is
  `ErrInvalidCredentials`, since without it the record can stand for another
  identity (XPKI-135).
- **`cryptoprov.ParseTokenConfig(name, data)`** reads a token configuration from
  its content. It reads no file: a PIN with the prefix `file:` is an error.
- **`InitWithCredentials`** of `awskmscrypto` and `gcpkmscrypto` is the typed
  form, and **`cryptoprov.RegisterWithCredentials`** is how a provider of another
  module takes credentials, after `cryptoprov.Register` of the same name.
  `cryptoprov.Unregister` removes that loader too.

The application chooses the external ID and the delegates, accepts a role only
when its trust policy requires the external ID (`awskmscrypto.CheckRoleExternalID`,
below), and does not take the `Endpoint` and `TaggingEndpoint` attributes, which
say where the credentials are used, from the customer. It loads a key from the
provider of the customer and not from the one that a key URI names (below). `Load` and configuration files
are unchanged; `Init` of both packages returns an error for a nil configuration,
which was a panic.

### Providers of several customers

An application that loads the KMS accounts of its customers while it runs had to
work around `Crypto`, which finds a provider by the manufacturer and the model
that a key URI names (roadmap item 16, asked for by trustyca; the reasons are in
[design/credentials.md](design/credentials.md)):

- **`cryptoprov.LoadPrivateKeyFrom(ctx, provider, uri)`** loads a key from the
  given provider, and **`NewSignerFrom`** its signer. A URI with another
  manufacturer or model is `ErrProviderMismatch`, before any request. It takes a
  `pkcs11:` URI only, not a PEM key.
- **`Crypto.AddWithID(id, provider)`, `ByID`, `IDs` and `Remove`** keep a
  provider under an ID that the application chooses. Providers with the same
  manufacturer and model are allowed when their IDs differ, and none of them is
  found by its names: `ByManufacturer`, `LoadPrivateKey` and `Providers` do not
  return a provider that has an ID. `Remove` returns the provider and does not
  close it. An unknown ID is `ErrProviderNotFound`. The ID authorizes nobody: the
  application checks the owner. A provider with an ID must be comparable, as a
  pointer is: a struct with a slice, passed by value, is refused, because `Add`
  could not tell that it has an ID and would let a key URI reach it (XPKI-138).
  Without an ID nothing changes.
- **`awskmscrypto.CheckRoleExternalID(ctx, cfg, creds)`** checks that a role that
  the process assumes requires its external ID, so an application needs no AWS SDK
  of its own. It asks STS for the role with the external ID, without one and with a
  random one, and returns nil only when the first works and the others are denied.
  A role that is open is `ErrExternalIDNotRequired`, and one that is denied with
  its external ID, or does not exist, is `ErrRoleDenied`. A timeout, a throttled
  request, a refused identity of the process or an answer without complete
  credentials (XPKI-141) is another error and never a pass.
  A build with `xpki_without_aws` has the function, which returns
  `ErrProviderExcluded`.
- **`Close` of an AWS KMS provider stops it.** It did nothing. Now the provider and
  the signers it returned refuse new operations with `awskmscrypto.ErrClosed`, so
  the role of a customer that has left is not assumed again. `Close` waits for the
  operations in flight, as the Google Cloud provider does. The deletion of a key
  whose creation did not complete ends after 30 seconds; it had no limit.
- **A request for the identity of the process ends after 30 seconds** when an AWS
  provider assumes a role with it, and in `CheckRoleExternalID`. The SDK drops the
  deadline of the operation, so an STS that did not answer a web identity stopped
  every later renewal of that provider.
- **A key URI is percent-encoded (XPKI-137).** `ExportKey` of the AWS, Google
  Cloud, PKCS#11 and test providers wrote the names of the token configuration, and
  the serial and the label of a token, as they are. A key of a provider with a model
  such as `a;b`, `a?b`, `100%` or `a%20b` was made and could not be loaded by its
  URI. A URI without such a character is the same byte for byte, that of an AWS key
  with its ARN included. `cryptoprov.EscapeURIValue` is there for a provider of
  another module.
- **The key URI of a PKCS#11 key has its whole `CKA_ID` (XPKI-139).**
  `crypto11.ExportKey` removed white space around the ID, which is binary. The URI
  of a key whose ID ends with a tab, a new line or a space found no key, or another
  key with the shorter ID.
- **The padding of a manufacturer or a model does not select a provider
  (XPKI-140).** `ParsePrivateKeyURI` removes the spaces and NULs around these
  names, and `Crypto` kept them, so the key URI of a provider with the model
  `"a "` found the provider with the model `"a"`, or none. `Crypto` now removes
  them too: `ByManufacturer` finds the provider by both names, and two providers
  whose names differ only in the padding are `ErrDuplicateProvider`.

### An AWS KMS provider confined to a part of an account

An application that keeps the keys of several customers in one AWS account can
confine the provider of each to its keys (roadmap item 18, asked for by trustyca).
Two new attributes of an `AWSKMS` token configuration do it, together or alone:

```json
{
  "Manufacturer": "AWSKMS",
  "Model": "acme",
  "Attributes": "Region=us-west-2,AliasPrefix=acme/,RequiredTags=org=acme;env=prod"
}
```

- `GenerateKey` gives a new key the alias `alias/acme/<label>` and the tags. The
  label itself does not change.
- `GetKey`, `KeyInfo`, `ExportKey`, `DestroyKey` and each signature refuse a key of
  the account without an alias of the prefix or without one of the tags, named by
  its ID, its ARN or an alias, with the new `awskmscrypto.ErrKeyOutOfScope`. It is
  not `cryptoprov.ErrKeyNotFound`. `ListKeys` does not list such a key.
- The provider asks KMS for the aliases and the tags of the key each time. A
  signature costs one more request for each of the two attributes.
- With `AliasPrefix` a key needs a label, and `GenerateKey` fails when another key
  has the alias of the label; without the attribute it logs that and returns a key
  without an alias.

This guards against a defect of the application. The policies of the account stay
the boundary: see
[the design](design/credentials.md#a-provider-confined-to-a-part-of-an-account) for the
limits and the permissions.

A Google Cloud provider is confined to its key ring already, and a new test checks
that no key ID leaves it.

For every AWS provider: `ExportKey` makes no request when its context has ended, and
an answer of `ListResourceTags` that is truncated with an empty marker is an error;
it was read again without end. A `:` in a label is `_` in the alias of the key: AWS
has no `:` in an alias, so a key with such a label had no alias, and a listing by
the label did not find it. A label too long for an alias is no error of a listing
any more, nor is a filter with more than 50 tags with `TagSearch`.

### For a key management application

An application that lets an operator choose a token and look at its keys,
such as a terminal UI over this module, had to copy code out of `hsm-tool`
and `xpki-tool`, or could not do it at all. v2.1 moves that code into the
library and adds what was missing:

- **`cryptoprov.LoadProviderFromConfig(TokenConfig)`** loads one provider
  from a configuration that is not a file: one read with `LoadTokenConfig`
  and wrapped to supply a PIN the operator typed, or built in code.
  `LoadProvider(file)` now calls it. A nil configuration, or a typed nil, is
  an error and calls no loader; a missing loader is
  `provider not registered: <manufacturer>`; the loader's own error is
  returned unchanged.
- **`crypto11.ListModuleTokens(ctx, path)`** lists the slots with a token of
  a PKCS#11 module before there is a token configuration: no serial, label
  or PIN, no session and no login. It shares the module with the providers
  of the process as `Init` does, so it can run while a token of the module is
  open, and finalizes the module only when it loaded it. `Current` is false
  in every entry. In a build without PKCS#11 it fails with
  `ErrProviderExcluded`.
- **`KeyInfo.Meta` of a PKCS#11 key has its protection attributes** when the
  call asks for `KeyFieldMetadata`: `cryptoprov.MetaExtractable`,
  `MetaSensitive`, `MetaAlwaysSensitive` and `MetaNeverExtractable`
  (`extractable`, `sensitive`, `always_sensitive`, `never_extractable`),
  each `"true"` or `"false"`, read in the same request as the other
  attributes. `Meta` stays free-form, but an entry under a documented
  constant may be read. A key of a KMS has none of them.
- **`cryptoprov.SelectTokens(ctx, provider, TokenSelector{Serial, Label})`**
  is the token selection of `hsm-tool hsm key`: the tokens of a
  `TokenManager` that match, each with the `KeyManager` of its keys, or the
  current token when the selector is empty. A provider that is not a
  `TokenManager` is one current token. No match is an error that is
  `cryptoprov.ErrTokenNotFound`; a provider that is not a `KeyManager` is
  `ErrNotSupported`.
- **`csr.DecodeProfile(name, data, &req)`** reads a CSR profile, JSON when
  the name ends in `.json` and YAML otherwise, and rejects a key the request
  does not have, at the top, in a name or in an extension, a second YAML
  document and data after the JSON object. Fields the file does not set keep
  the values `req` had, such as a key request; a field set to `null` is
  cleared, `extensions` included, in JSON as in YAML.
- **`certutil.CheckOCSP`, `CheckCRL` and `FetchCRL`** check the revocation
  status of a certificate over HTTP; they were `OCSPValidation` and
  `CRLValidation` of `xpki-tool`. Both bound a request by
  `DefaultRevocationTimeout` (10 s) when the client has no timeout, and
  never read more than `MaxOCSPResponseSize` (1 MiB) or `MaxCRLSize`
  (64 MiB). A response other than HTTP 200 is an error. A nil client is a
  client with the default timeout. `CheckCRL` returns the DER of the CRL and
  checks more than `CRLValidation` did, so that it says good only when a
  CRL of the issuer covers the certificate (RFC 5280, sections 5.2, 5.3 and
  6.3.3):
  - the issuer must have issued the certificate (its subject is the issuer
    name of the certificate and its key signed it), checked before the
    download, as `CreateOCSPRequest` checks it; before, a valid CRL of an
    unrelated CA that did not list the serial said good;
  - the CRL must be issued under the subject name of the issuer and not be
    past its `NextUpdate`;
  - a delta CRL, an indirect CRL (an `indirectCRL` issuing distribution
    point or a `certificateIssuer` entry extension), an issuing distribution
    point that limits the CRL to some reasons, to attribute certificates, to
    CA or end entity certificates when the certificate is not one, or to a
    distribution point that is none of the URIs of the certificate, and an
    unknown critical extension of the CRL or of an entry give
    `ocsp.Unknown` with an error. A delta CRL without new entries said good
    for a certificate its base CRL revoked.
- **`cryptoprov/loader.Providers()`** says which providers the binary was
  built with, without a configuration: a `ProviderBuild` for `pkcs11`,
  `aws`, `gcp` and `inmem`, with its manufacturer and, when the build left it
  out, the reason (`build tag xpki_without_aws`, `built without cgo`).
  `crypto11`, `awskmscrypto` and `gcpkmscrypto` each have
  `ExcludedReason()`, empty in a build with the provider, and `crypto11` now
  exports `ProviderName` (`SoftHSM`), as the KMS packages did.

- **`authority.ParseConfig(name, data, expander)`** loads a CA configuration
  from its content: `LoadConfig` without the file. With a nil expander every
  value is what the content says, so a digest of the content stands for the
  configuration. With a `configloader.Expander` the values are replaced as it
  is set up; this one replaces variables of the environment and fails on a
  `file://` or a `secret://` value:

  ```go
  cfg, err := authority.ParseConfig(name, data, &configloader.Expander{
      ReadFile: configloader.FilesIn(),
  })
  ```

- **`csr.ExpandProfile(name, data, lookup)`** returns the content of a CSR
  profile with its variables replaced, so one profile serves several subjects
  and key sizes:

  ```yaml
  common_name: ${CA_CN}
  key:
    algo: ECDSA
    size: ${CA_KEY_SIZE}
  ```

  ```go
  data, err = csr.ExpandProfile(filename, data, os.LookupEnv)
  ```

  `csr.DecodeProfile` then reads the result; it still reads a `${` as text. The
  result has the values, so a digest or a copy of it stands for the request. A
  variable that is not set is an error, which names all of them, and not an
  empty field. A value is never more than one value: it cannot add a key to
  the profile. JSON and TOML have a variable in quotes, also for a number. Only
  `${NAME}` is a variable: there is no `${file://}`, `${env://}` or
  `${secret://}` here.
- **`authority.ExpandConfig(name, data, lookup)`** does the same for a CA
  configuration, for an application that keeps or digests what it loads, and
  keeps `${ISSUER_ID}`. `LoadConfig` and `ParseConfig` are unchanged: with them a
  variable that is not set is still an empty string.
- **`Issuer.Preview(req)` and `authority.PreviewRoot(profile, cfg, req)`**
  return the certificate that `Issuer.Sign` and `authority.NewRoot` would
  make, or the error that refuses it, without a signature: the key of the CA
  is not used, and no key is made for a root, so an operator can review a
  certificate before the key signs. The serial number and the validity are
  those of the call, the signature is empty, and a root has a placeholder
  public key of its algorithm and size.

### Errors of a sign request

A service had to look for words such as "not allowed" in the error of
`authority.Issuer.Sign` to answer with a bad request or with a failure of its
own, so a changed message changed the answer. The messages are as they were, and
the errors have an identity now (roadmap item 17, asked for by trustyca):

- **`csr.ErrInvalidRequest`** is what `errors.Is` reports for every error that
  the request causes, from `Issuer.Sign`, `Issuer.Preview`,
  `authority.PreviewRoot`, `authority.NewRoot` and `Issuer.GenCert`, and from the
  functions of `csr` that check a request (`Parse`, `ParsePEM`, `ParseSAN`,
  `ApplySAN`, the `Validate` methods, `GenerateKeyAndRequest`, `SignRequest`). It
  covers the CSR, the profile name, the names, the key algorithm, the extensions,
  the validity, and a subject or an extension that X.509 cannot encode.
- **It never matches** an error of the CA key, of a key provider or of a context
  that ended, an expired CA, or a profile that is not valid: one without expiry
  or usages, or with invalid policies or extensions. A profile that refuses the
  delegated OCSP responder of the issuer is no error of a request either. The
  whole table is in
  [`authority/README.md`](../authority/README.md#errors-of-a-request).
- **`CertProfile.DisplayName`** is the name of the profile in these errors, for
  an application that registers profiles under names of its own that a client
  must not see. It is set in code before the profile is registered; a
  configuration file cannot set it. Without it the errors have the registered
  name, as before.

```go
crt, certPEM, err := issuer.Sign(ctx, req)
if errors.Is(err, csr.ErrInvalidRequest) {
    // the client can fix it: err.Error() says what
}
```

### The auth style of an OAuth2 client

An `oauth2.Config` that does not name the auth style of its provider sends a
code exchange that fails twice: with the client credentials in the header, and
after any error in the body. A code can be used once, so when the first request
spends it and then fails, the second one is answered `invalid_grant`, and a
failure of the provider reads as a refused login. `jwt/oauth2client` had no
setting for the style. It has now (asked for by trustyca):

```yaml
clients:
  - provider_id: github
    token_url: https://github.com/login/oauth/access_token
    auth_style: params
```

- **`ClientConfig.AuthStyle`** (`auth_style`) is `header` (HTTP Basic
  authentication) or `params` (the body of the request). Without it nothing
  changes: both are tried. Any other value is an error of `New`,
  `NewProvider`, `RegisterClient` and the functions that load a file.
- **`Client.Endpoint()`** returns the `oauth2.Endpoint` of the provider: the
  authorization URL, the token URL and the style.
- `CreateTokenRequest` and `CreateTokenRequestWithContext` still take the style
  from their caller and do not read the setting.

### A certificate that is checked before it is signed

An application that must not sign a certificate it cannot store called
`Issuer.Preview` and then `Issuer.Sign`. Each parsed the request, verified its
signature and built a certificate, and the two had another serial number and
could have another validity. `Issuer.Prepare` does it once (roadmap item 19,
asked for by trustyca):

```go
prepared, err := issuer.Prepare(req)
if err != nil {
    return err
}
if err := check(prepared.Certificate()); err != nil {
    return err
}
crt, certPEM, err := prepared.Sign(ctx)
```

- **`PreparedCertificate.Certificate()`** is what `Issuer.Preview` returns, and
  **`Sign(ctx)`** signs that certificate: `RawTBSCertificate` of the two is the
  same, with the serial number, the validity and every extension. A request that
  its caller changes after `Prepare` changes nothing.
- **`Sign` succeeds once.** Another call, also a simultaneous one, gets
  `authority.ErrPreparedSigned`: it would make a second certificate with the
  serial number. A signature that failed may be tried again.
- **`Sign` refuses a certificate prepared more than a minute ago**
  (`authority.MaxPreparedAge`), or whose validity is over, with
  `authority.ErrPreparedExpired`. Prepare the
  request again. Neither error is `csr.ErrInvalidRequest`.
- `Issuer.Preview` and `Issuer.Sign` are as they were.

### The extensions of a request follow the profile

`allowed_extensions` had two meanings when it was empty: no extension of a CSR,
and every extension of `SignRequest.Extensions`. So a profile that said nothing
let the caller of `Issuer.Sign` replace its key usages, its extended key usages
and the names. With `omit_disabled_extensions` of the issuer, an extension that
was not allowed was left out of the certificate without an error.

- **An extension is signed when the profile lists it**, whether the
  `SignRequest` or the CSR has it. Any other fails the request with
  `extension not allowed: <OID>`, which is `csr.ErrInvalidRequest`. An empty list
  allows none. `CertProfile.IsAllowedExtention` answers for both.
- **`IssuerConfig.OmitDisabledExtensions` is removed.** A configuration file that
  still has `omit_disabled_extensions` loads, since unknown keys are ignored, and
  what it dropped is refused.
- As before, the key usages, the SAN, the basic constraints, the key identifiers
  and OCSP no-check of a CSR are ignored, and the `extensions` of a profile need
  no entry in the list.

### The shortest validity of a profile

`expiry` of a profile is the default validity and the longest one. New is the
shortest one, and two requests that were signed are refused:

- **`min_expiry`** (`CertProfile.MinExpiry`), optional, refuses a certificate whose
  validity, from NotBefore to NotAfter, is shorter: one that the request asks
  for, and what is left when the issuer ends first, which was signed for the
  minutes that were left. It is `csr.ErrInvalidRequest` when the request has a
  `NotBefore` or `NotAfter` and the issuer lasts long enough for another. A
  `delegated_ocsp_profile` must not set it.
- **A `NotAfter` that has passed is refused.** It was compared with `NotBefore`
  only, which is earlier than now by the `backdate`. An issuer that expired within
  the `backdate` signs nothing either.
- **The limits hold for the validity the certificate has**, in whole seconds: a
  request whose `NotBefore` and `NotAfter` are in one second is refused, and was
  signed with an empty validity.
- **A negative `expiry` is refused** by `CertProfile.Validate` and by `Sign`. It
  passed, and a request with a `NotAfter` then had no upper bound.
- **A number of seconds that `csr.Duration` does not hold is refused** in JSON, for
  `expiry`, `min_expiry` and `backdate`. It became another duration.

### TOML configuration files

Every configuration file and CSR profile of the module may be TOML, by the
extension `.toml`, next to JSON (`.json`) and YAML (any other). TOML has the
keys of YAML:

```toml
[[authority.issuers]]
label = "TrustyCA"
cert = "/etc/ca/l2_ca.pem"
key = "/etc/ca/l2_ca.key"

[profiles.server]
expiry = "168h"
usages = ["signing", "key encipherment", "server auth"]
```

This is `effective-security/x` v1.1, which `authority.LoadConfig`, `jwt` and
`jwt/oauth2client` load with, and which `cryptoprov.LoadTokenConfig` and
`crypto11.LoadTokenConfig` now use too, in the place of two copies of the
same code. `loader.LoadConfig` and `csr.DecodeProfile` stay strict. The
extension is matched regardless of case everywhere.

### `allowed_names` and a subject with several common names

`AllowedNames` of a profile was compared with one common name. A subject may have
several, of which `crypto/x509` reports the last one while all of them are signed: a
CSR with `a.bad.example` and then `a.good.example` passed `^.*\.good\.example$`,
and the certificate had both. `Issuer.Sign`, `Prepare` and `Preview` now match
every common name of the subject that is signed, and refuse the request
(`csr.ErrInvalidRequest`) when one does not match. An empty common name is
refused too, unless the expression matches it. A common name that is not a string, such as an ASN.1 INTEGER,
was not compared at all and is refused too. A subject without a common name is
allowed, as before.

### The name of a PIN file is not logged

`cryptoprov.LoadTokenConfig` logged a WARNING with the name of a `file:` PIN for each
folder that did not have it, also when the next one did, and the error of a file that
could not be read had the name too. The name can tell where a secret of the
deployment is. Nothing is logged now, and the error has the name of the token
configuration and the cause, such as `no such file or directory`. `errors.Is` with
`fs.ErrNotExist` works as before; the error has no `*fs.PathError` any more.

### The answer of a PKCS#11 module in an error

A refusal of a token that lasts (`CKR_TOKEN_WRITE_PROTECTED`, `CKR_PIN_LOCKED`) could
be told from a failure that may pass (`CKR_DEVICE_ERROR`) only with the error type of
`github.com/miekg/pkcs11`, which needs cgo. The new interface
`cryptoprov.PKCS11Error` has the code and its name, and compiles in every build:

```go
var answer cryptoprov.PKCS11Error
if errors.As(err, &answer) {
    fmt.Println(answer.PKCS11Code(), answer.PKCS11Name()) // 164 CKR_PIN_LOCKED
}
```

The errors of `crypto11` have it: those of loading a provider, of its operations on
keys and tokens, and of its signers and decrypters. Messages did not change, and
`errors.Is` with `cryptoprov.ErrKeyNotFound` or a `pkcs11.Error` works as before. A
code without a known name, such as one of a vendor, has the name `0x80000001`. Which
codes are refusals is for the caller to decide.

### Listing the keys of a token that others change

`ListKeys` of `crypto11` returned the error of the token, and no key, when
another application destroyed one key of the page after the search had found it
(`CKR_OBJECT_HANDLE_INVALID`), or changed it while it was read
(`CKR_BUFFER_TOO_SMALL`) (XPKI-133).

- **A key that is destroyed meanwhile is left out** of the page, and the next page
  continues with the key that follows it. A page may have fewer keys than
  `PageSize`, or none, and still a `NextPageToken`, as before.
- **A key that changes meanwhile is read again**, three times in all. The error of
  the third read is returned.
- **A logout does not look like destroyed keys.** Every private key looks destroyed
  after one. When a `PKCS11Lib` of the process logged in to the token meanwhile,
  the first page is read again, up to three times in all. A token that is logged
  out is `CKR_USER_NOT_LOGGED_IN`. A logout just before the search gave an empty page
  without an error, and no longer does. A login that an application makes with
  `PKCS11Lib.Ctx` itself is not seen.
- **Every other error of the token** still fails the listing.
- **`KeyInfo`** of a key that is destroyed after it was found is
  `cryptoprov.ErrKeyNotFound`, not the error of the token.

- **A page token is valid for one login to the token (XPKI-142).** A token may
  search its keys in another order after a logout and the next login, as SoftHSM
  does, and a listing then missed one key and repeated another. `ListKeys` now
  returns `cryptoprov.ErrInvalidPageToken` for a page token from before the
  login, and for one of another process.

### Operations during a login to a PKCS#11 token

An operation of `crypto11` that failed because the token was logged out was not run
again, and returned the error of the token, when another `PKCS11Lib` of the process,
or another operation, logged in to the token at that moment (XPKI-143). It is now
run again once, as after a login of its own.

### `DestroyKey` on a PKCS#11 token that is logged out

The private key of a token that is logged out is invisible, and the public key is not.
`DestroyKey` of `crypto11` took the private key for missing, destroyed the public key
and returned no error, so the private key stayed on the token (XPKI-144). It now logs
in again and destroys both. On a token that the `PKCS11Lib` does not log in to, as
that of `Token(slotID)`, it returns `CKR_USER_NOT_LOGGED_IN` and destroys nothing.
A second `DestroyKey` destroys a private key that an earlier version left.

### AES-GCM in FIPS 140-only mode

`dataprotection.NewSymmetric` (XPKI-132), and `GcmEncrypt` and `GcmDecrypt` of
`cryptoprov` (XPKI-145), returned an error in a process run with
`GODEBUG=fips140=only`, where the standard library refuses AES-GCM with a nonce of the
caller. The standard library now draws the nonce, and all three work in that mode. In a
build with `GOEXPERIMENT=boringcrypto`, which has no such mode, they work as before. The
blobs have the same layout: those of earlier versions are readable, and earlier versions
read the new ones. The errors are the same. A secret of `NewSymmetric` shorter than 112
bits is still an error in that mode.

### Fixes of configuration files

- **`${ISSUER_ID}` in the AIA URLs of a CA configuration works in a file.**
  `LoadConfig` replaced it with the variable of the environment, usually an
  empty string, so `http://ca/cert/${ISSUER_ID}` was issued as
  `http://ca/cert/`. It is now the Subject Key Identifier of the issuer, as
  documented, unless the environment has `ISSUER_ID`.
- **`crl_expiry`, `ocsp_expiry` and `crl_renewal` in JSON** may be strings such
  as `"72h"`, as in YAML; only a number of nanoseconds was accepted.
- **A profile that is null** in a CA configuration is the error
  `empty profile: <name>`; it was a panic.
- **`authority.NewRoot` with a nil request or configuration** is an error; it
  was a panic.

### Installing SoftHSM: `hsm-tool softhsm install`

A repository that needs a SoftHSM token for development or tests had to run a
script of this one. The tool that it installs with `go install` does it now
(asked for by trustyca, [design](design/softhsm-install.md)):

```sh
hsm-tool softhsm install --dir ~/softhsm --token dev
SOFTHSM2_CONF=~/softhsm/softhsm2.conf hsm-tool --cfg ~/softhsm/token.json hsm key list
```

- It installs [softhsm2pqc](https://github.com/effective-security/softhsm2pqc),
  SoftHSM with ML-DSA, from its image with Docker (`--image` for another
  version) or from a release tarball without (`--tarball`), creates the token
  with a generated PIN, and writes the configuration that `cryptoprov.Load`
  reads (`--out-cfg`, a `.json` file, default `token.json` in the directory).
- A token or a configuration that exists is refused, also one that appears while
  the command runs. `--force` replaces them and erases the keys of the token.
- It needs x86-64 Linux with glibc 2.38 or newer, and is an error elsewhere.

### Changes of behavior in the tools

- **`hsm-tool` without `--cfg`** is no longer refused by the parser, because
  `softhsm install` needs none. An `hsm` or `csr` command without it fails with
  `use --cfg flag to specify PKCS11 config file` and exit status 1; it was
  `missing flags: --cfg=STRING` and 80.
- **`hsm-tool hsm key list|info|remove --serial S --token L`** selects the
  token that has both the serial number and the label. Before, a token with
  either matched, so a wrong serial with a right label still selected the
  token. With one of the two flags nothing changes. A selector that matches
  nothing still makes `list` print nothing, and `info` and `remove` fail
  with `token not found: serial="S", label="L"`.
- **`hsm-tool csr create|gen-cert --csr-profile`** rejects a profile with a
  key the request does not have, such as `C:` for the country, which is
  `c:`. Before, the key was ignored and the request had no country. The
  error names the line or the field, for example
  `invalid CSR profile: yaml: unmarshal errors:\n  line 3: field C not found in type csr.X509Name`;
  `csr create` said `invalid CSR` before. Every profile under
  `authority/testdata/csrprofiles` decodes.
- **`hsm-tool csr create|gen-cert --csr-profile`** replaces `${NAME}` in the
  values of the profile with the variable of the environment
  (`csr.ExpandProfile` above), and fails before a key is made when one is not
  set. Before, `${NAME}` was in the request as it is.
- **`hsm-tool hsm key` on a provider without key management** fails with
  `key management: not supported by the provider` (`ErrNotSupported`),
  which was `unsupported command for this crypto provider`.
- **`hsm-tool hsm key info` and `list` print the four protection entries**
  of a PKCS#11 key in its provider details.
- **`xpki-tool cert validate --revocation`, `ocsp fetch` and `crl fetch`**
  treat an HTTP status other than 200 and an oversized response as a failed
  endpoint, and `cert validate --revocation` reports a CRL of another issuer
  name, past its `NextUpdate`, or that does not cover the certificate
  (`CheckCRL` above) as an error with status unknown, where it
  used to report the serial lookup. `crl fetch` reports a malformed CRL as
  `failed to parse CRL from <url>: ...` (was `unable to parse CRL: ...`).

## Build and test

### `check-provider-deps` accepts the Protocol Buffers runtime

`make lint` failed with `x` v1.1: its package `ctl` imports `values`, and that
`enum`, which imports `google.golang.org/protobuf`. The script took it for the
GCP SDK. It is the runtime of Protocol Buffers and reaches no key backend, so
only `google.golang.org/api`, `genproto` and `grpc` count now, next to
`cloud.google.com` and `github.com/googleapis`.

### The SoftHSM fixture is softhsm2pqc

The PKCS#11 tests (`crypto11`, `cryptoprov`, `csr`) ran on the SoftHSM that
the machine had installed, 2.6.1 on Ubuntu and Debian, which has no
post-quantum algorithm. They now run on
[softhsm2pqc](https://github.com/effective-security/softhsm2pqc): SoftHSM
2.7.0 built from the upstream `main` branch with ML-DSA, ML-KEM and SLH-DSA,
with OpenSSL 3.5 linked in. `docker-compose.yml` pins its image
(`effectivesecurity/softhsm2pqc:0.1.6`, the `softhsm` service).

- **`make hsmconfig` needs Docker and no installed SoftHSM.** A PKCS#11
  module is loaded into the process that uses it, so no container is left
  running: `hsm-tool softhsm install` (first `scripts/config-softhsm.sh`,
  [see below](#hsm-tool-softhsm-install-replaces-the-script)) runs the image
  once to copy the module and `softhsm2-util` into `~/.xpki/softhsm2pqc`, writes a
  `softhsm2.conf` and a generated PIN there, and creates the token
  `xpki_unittest`. The service has a profile, so `make start-local-kms` does
  not start it. The binaries need x86-64 Linux with glibc 2.38 or newer.
  `make hsmconfig SOFTHSM_TARBALL=<file>` installs from a release tarball
  instead, without Docker.
- **The fixture is apart from an installed SoftHSM.** It has its own module,
  `softhsm2.conf` and token directory, and reads and writes nothing under
  `~/.config/softhsm2` or `~/softhsm2`, which the old fixture shared with
  every other user of the installed SoftHSM. `~/.xpki/softhsm_unittest.json`
  (`testenv.SoftHSMConfig`) is still the token configuration; it names the
  new module and `~/.xpki/softhsm2pqc/pin.txt`.
- **The tests select the `softhsm2.conf` of the fixture themselves.** SoftHSM
  reads `SOFTHSM2_CONF`, else `~/.config/softhsm2/softhsm2.conf`.
  `testenv.UseSoftHSMConf` sets the variable to
  `~/.xpki/softhsm2pqc/softhsm2.conf` before a test process loads the
  module, unless it is set already or the file does not exist, and
  `testenv.RequireSoftHSM` is the gate of a SoftHSM test: `RequireFile` on
  the token configuration, then `UseSoftHSMConf`, which parallel tests may
  call. `go test` outside make needs no environment.
- **`crypto11` tests ML-DSA in CI.** The token is a PKCS#11 v3.2 token with
  ML-DSA, and the existing `crypto11` code works on it as it is, through
  `miekg/pkcs11` and its locally declared constants. `TestMLDSAOnSoftHSM`
  generates a key of each parameter set, finds it by id and by label, signs,
  verifies, reads its information, lists it by its exact label, exports it
  and destroys it, and the conformance suite generates an ML-DSA key
  (`provtest.Config.MLDSA`).
  It replaces `TestGenerateMLDSAKeyOnSoftHSM`, which asserted that SoftHSM
  refuses the mechanism. `TestMLDSAOnPKCS11v32Token` runs the same flow on
  another PKCS#11 v3.2 token and stays opt-in (`make kryoptic-config
  test-kryoptic`).
- **`scripts/config-softhsm.sh` has new options**: `--dir`, `--slot`,
  `--out-cfg`, `--tarball`. The options of the old script (`--pin`,
  `--pin-file`, `--generate-pin`, `--module`, `--tokens-dir`, `--cfg-dir`,
  `--list-slots`, `--list-object`, `--delete`, `--force`) are gone: the
  script installs one SoftHSM and creates one token in one directory, anew
  on each run. It refuses a directory that is neither empty nor one it
  created, and, as the Kryoptic script does, a location another user can
  replace; the two scripts share those checks in `scripts/fixture-lib.sh`.
- **The token JSON cannot be redirected in a shared directory.** `--out-cfg`
  may name a file in a sticky directory other users write to, such as `/tmp`.
  The scripts removed the old file first and wrote the new one last, and in
  between another user could put a symlink or a file of their own at the
  name: the write would then follow the symlink, or leave the configuration,
  which names the module to load, writable by that user. Both scripts now
  write through `publish_file` (`scripts/fixture-lib.sh`): the text goes to a
  file that `mktemp` creates in the same directory, mode 0600, and is renamed
  over the name (`mv -T`). A rename follows no symlink: it replaces an entry
  of this user, and the run fails, writing nothing elsewhere, when the name
  is a directory or, in a sticky directory, an entry of another user. The
  scripts need `mktemp`.
- **`scripts/config-softhsm.sh` takes a configuration under its own
  directory.** `--dir D --out-cfg D/config/token.json` failed on a new `D`:
  the script created `D/config` and then found `D` not empty. It now checks
  that `D` is empty, and marks it, before it creates the directory of the
  configuration.
- **CI** no longer installs `softhsm2` with apt: the Prepare step
  (`make hsmconfig`) pulls the image.

A host that is not x86-64 Linux (macOS, arm64) cannot load the module, so the
SoftHSM tests skip there, or fail with `XPKI_INTEGRATION=required`; the old
script could use a SoftHSM from Homebrew.

### `hsm-tool softhsm install` replaces the script

`scripts/config-softhsm.sh` and its test are gone. `make hsmconfig` runs the
[new command](#installing-softhsm-hsm-tool-softhsm-install) with `--force`, and
the paths, the token label and `SOFTHSM_TARBALL` are the same. The checks of
the script are in the command. It differs in this: SoftHSM is unpacked and
creates the new token before the earlier one is removed, so a pull that fails or
a module that does not load leaves the fixture as it was, and neither `openssl` nor `tar` is needed. The image tag is
in two places now, `docker-compose.yml` and `defaultSoftHSMImage`, and a test
compares them. `scripts/fixture-lib.sh` stays for the Kryoptic script.

### The AWS KMS emulator has ML-DSA

`docker-compose.yml` pins `nsmithuk/local-kms:4.0.0-rc.2` for both emulators
(`kms1` on `:14555`, `kms2` on `:14556`); it was 3.11.7. local-kms 4.0 is the
first with the key specs `ML_DSA_44`, `ML_DSA_65` and `ML_DSA_87`. The tag is
a release candidate: move the pin to 4.0.0 when it is released.

- **`awskmscrypto` runs the ML-DSA flow of the live test on the emulator.**
  `TestKmsProviderMLDSA` skipped on 3.11.7, which refused the key spec. It
  now runs `mldsaKeyFlow`, which `TestLiveKMSMLDSA` runs on the real service,
  for the three parameter sets: a key is created, a message, a μ and a
  message with a context are signed through `EXTERNAL_MU` and verified with
  `crypto/mldsa`, a CSR and a certificate are signed, the key is read back
  and described, and it is scheduled for deletion. The test then lists an
  ML-DSA key by its type. It no longer skips on a `ValidationException`, so
  an emulator without ML-DSA fails it. `TestLiveKMSFlowOnFake` runs the same
  key flow on the in-process KMS.
- **Four more packages use an ML-DSA key in an emulator**, next to the
  classical one they used: `authority` creates an ML-DSA-65 root
  (`TestNewRoot`), `jwt` signs and verifies an `ML-DSA-65` token with a
  provider on the key URI and on the signer (`Test_SignPrivateKMS`),
  `certutil` reads the key information (`TestKeyInfoKMS`), and `hsm-tool`
  creates a request from `csrprofiles/mldsa_server.yaml` and has an ECDSA
  root sign it, which a profile with key encipherment refuses
  (`TestCsrSuite/TestMLDSA`). `jwt` and `hsm-tool` use `kms1`, the others
  `kms2`.
- The tests that were there pass on the new image unchanged, the RSA-PSS one
  with its allowance for the salt length of the emulator included.

## Client changes

- An application that uses the providers of this module changes nothing, unless one
  of the next eleven points is about it.
- **An application that keeps the keys of several customers in one AWS account** can
  set `AliasPrefix` and `RequiredTags` for the provider of each. Keys that exist
  need the alias and the tags first.
- **A profile with `allowed_names`** refuses a request with a common name that does
  not match, wherever it is in the subject. Certificates that were issued before may
  have such a name next to the last one; look for them when the profile is for
  requests of others.
- **A profile without `allowed_extensions` whose requests have
  `SignRequest.Extensions`** lists them now, also those of the
  `csr.CertificateRequest` of `Issuer.GenCert`. Names in `SignRequest.SAN` are not
  extensions and need no entry.
- **An issuer with `omit_disabled_extensions`** refuses what it dropped. List the
  extension to sign it, or take it out of the request. A CSR of a tool that adds
  extensions of its own, such as the certificate template of Microsoft, is made
  without them.
- **Code that compares an error of `crypto11` with `==`**, or with a type assertion to
  `pkcs11.Error`, uses `errors.Is` or `errors.As`.
- **An application that destroys the keys of a PKCS#11 token** that can be logged out
  while it runs should list the private keys, and destroy again the ones that
  `DestroyKey` left (XPKI-144).
- **An application that keeps the page token of a PKCS#11 listing** has to start the
  listing again, without a `PageToken`, when `ListKeys` returns
  `cryptoprov.ErrInvalidPageToken`: after a logout of the token, and in another
  process. `AllKeys` returns the error too.
- **An application that uses an AWS KMS provider, or a signer from it, after
  `Close`** gets `awskmscrypto.ErrClosed`. Close it when the last signer is no
  longer used. `Close` now also waits for the operations in flight, so do not call
  it from one.
- **`ExportKey` returns another text for a value with a character that RFC 7512
  does not allow**, such as the space in the token label `my token`, which is now
  `my%20token`. `ParsePrivateKeyURI` returns the same values for both, and stored
  URIs that worked still do. Code that compares URIs as text, or reads them without
  `ParsePrivateKeyURI`, has to decode them.
- **A stored URI of a PKCS#11 key whose `CKA_ID` begins or ends with white space**
  lost these bytes and can not be repaired from its text: find the key with
  `ListKeys` and export it again. The IDs that this module generates have none.
- **Two token configurations whose manufacturer and model differ only in spaces or
  NULs around them** can not be in one `Crypto`: `Load`, `New` and `Add` return
  `ErrDuplicateProvider`. Rename one, or give the providers an ID.
- **Code that looks for words in the errors of `Issuer.Sign`** tests
  `errors.Is(err, csr.ErrInvalidRequest)` instead. Nothing requires it, since the
  messages did not change. An invalid profile (`expiry is not set`,
  `invalid profile: no key usages`) is not an error of the request, which code
  that looks for "invalid" may take it for.
- **An application that runs the code exchange with `jwt/oauth2client`** sets
  `auth_style` for each provider and uses `client.Endpoint()` in its
  `oauth2.Config`, in place of an `oauth2.Endpoint` of its own. Nothing requires
  it; without both, a failed exchange is still sent twice.
- **An application that calls `Issuer.Preview` and then `Issuer.Sign`** for one
  request may use `Issuer.Prepare`. Code that carries the validity of the preview
  into the request, or copies the request between the two, is then not needed.
- **`effective-security/x` is v1.1**, which changes how a configuration is
  read. Read the
  [release notes of x](https://github.com/effective-security/x/blob/main/Documentation/RELEASE_NOTES_1.1.md);
  for the configurations of this module:
  - **A `jwt` provider whose `seed` is a `file://` value gets another HS256 key
    when the file ends with a new line**, because the end of the line is no
    longer a part of the value: tokens signed before do not verify. Rotate the
    key, or set a `seed` with the new line in it.
  - `$NAME` without braces is not a variable, so a `$` in a regular expression
    of a profile or in a secret is kept.
  - `${env://X}`, `${file://x}` and `${secret://x}` of a source that does not
    exist is an error.
  - A string in the typed `content` of a profile extension is expanded too.
- **A CA configuration file with `${ISSUER_ID}`** issues certificates with the
  Subject Key Identifier in its URLs from now on: check that they are served.
- **A token configuration file without any key** is the error
  `empty token configuration: <file>` (was `EOF`), and the error of one that
  can not be decoded names the format after `failed to decode file: <file>`.
  `crypto11.LoadTokenConfig` also looks for a relative `file:` PIN in the
  directory of the configuration.
- **`loader.LoadConfig` rejects** a second YAML document and data after the
  JSON value. An empty file is `empty crypto config`, which was `EOF`.
- An application that registers PKCS#11 vendor names and calls
  `cryptoprov.Load` itself may replace that code with `loader.Load` or
  `loader.FromConfig`; nothing requires it. When it does, a relative
  location in its configuration file is relative to that file, no longer to
  the working directory.
- Code that matched the text of the duplicate error of
  `cryptoprov.Register` (`already registered: <name>`) tests
  `errors.Is(err, cryptoprov.ErrDuplicateProvider)` instead.
- **A type that implements `cryptoprov.Provider` outside this module needs
  `Type() cryptoprov.ProviderType` and `Region() string`**, or it no longer
  compiles where a `Provider` is expected (`missing method Region`). That
  includes a test double and a wrapper that does not embed a `Provider`; a
  wrapper that embeds one gets both from it. Return a `ProviderType` of your
  own when none of the four constants fits, and the region of the service or
  `cryptoprov.RegionLocal`.
- A development checkout runs `make start-local-kms` again, which replaces
  the emulators: on a local-kms older than 4.0 the tests of `awskmscrypto`,
  `authority`, `jwt`, `certutil` and `cmd/hsm-tool/cli` that create an ML-DSA
  key fail with a `ValidationException` for the key spec.
- A development checkout runs `make hsmconfig` again, with Docker running.
  The SoftHSM package (`softhsm2`) is no longer needed for xpki. What the
  old fixture left behind is not removed, because other projects may use the
  same token directory: the token `xpki_unittest` in the directory that
  `~/.config/softhsm2/softhsm2.conf` names (`softhsm2-util --delete-token
  --token xpki_unittest` with the installed SoftHSM) and
  `~/softhsm2/xpki_pin_unittest.txt`.
- A program other than the tests that loads the module of the fixture, such
  as `hsm-tool --cfg ~/.xpki/softhsm_unittest.json`, sets
  `SOFTHSM2_CONF=~/.xpki/softhsm2pqc/softhsm2.conf`. Without it the module
  reads `~/.config/softhsm2/softhsm2.conf` when that file exists and opens
  the tokens of the installed SoftHSM.
- A caller of `scripts/config-softhsm.sh` runs `hsm-tool softhsm install`:
  `--slot` is `--token`, `--dir` has no default, and `--force` is needed to
  replace a token.
- A script that tells a missing `--cfg` of `hsm-tool` by the exit status 80
  expects 1.
- Code that called `cli.OCSPValidation` or `cli.CRLValidation` of
  `cmd/xpki-tool/cli` calls `certutil.CheckOCSP` or `certutil.CheckCRL`;
  `CheckCRL` returns the DER of the CRL as a second value.
- A script that runs `hsm-tool hsm key` with both `--serial` and `--token`
  passes values of one token, or only one of the flags.
- A CSR profile with a misspelled or uppercase key is fixed before
  `hsm-tool csr` reads it; check one with
  `hsm-tool csr create --cfg inmem --csr-profile <file> --key-label test`.
- Code that matched `unsupported command for this crypto provider` tests
  `errors.Is(err, cryptoprov.ErrNotSupported)`.

## Validation

### KMS providers with credentials of their own

Run on 2026-12-23 on linux/amd64 with Go 1.27.5, the softhsm2pqc token and both
`local-kms` containers, with `XPKI_INTEGRATION=required`: `make lint`
(0 issues), `make test-tags`, `make covtest` (94.6% total, 10604 of 11203
statements) and `make test RACE=true` pass. The tests give the process an
identity of its own and read the identity of each request on local servers: STS
and KMS for AWS, and the token server, the IAM Credentials API and a KMS over TLS
for Google Cloud. They found that the Google SDK adds the
`GOOGLE_CLOUD_QUOTA_PROJECT` of the process to requests with other credentials,
which the provider now avoids. A review before the release found eight defects
of the new code, fixed with it; each test for one fails on the code before the fix:
operations that waited for a token or a role after their context ended or without
a limit, secrets printed by a wrong `fmt` verb, a panic for a nil configuration or
loader, malformed role ARNs that were accepted, a request to the metadata server
at load, and a credentials loader registered for an unknown provider. The review
of the pull request found two more, fixed the same way: the requests of one
renewal of a Google token had 30 seconds each and not together, and the error for
a key with another token server had its `token_uri`, which may have a password.
A last review found XPKI-135 and XPKI-136, above; their tests start from encoded
records and from a local EC2 metadata server, and fail on the code before the
fix.

Run on 2026-12-31 against the real services, AWS in `sa-east-1` and Google Cloud in
`us-central1`, with `TestLiveKMSCredentials` of both packages. Each of these made a
P-256 key, signed, listed and scheduled the key for deletion:

- AWS: a temporary access key; a role with an external ID that the process
  assumes; a role that the access key assumes.
- Google Cloud, with an HSM key: a service account key; an account impersonated with
  Application Default Credentials, directly and through a delegate.

What has to be refused was tried once with a listing, by a program that is not in the
module. AWS refused an access key that does not exist and a wrong external ID, while
the process had a valid identity, which was not used instead. Google Cloud refused the
impersonation without the delegate, and a service account key seconds after it was
deleted. `CheckRoleExternalID` accepts the role that requires its external ID, returns
`ErrExternalIDNotRequired` for one that does not, and `ErrRoleDenied` for one that does
not exist. The runs found no difference from the fake servers that needs a change. The
permissions they had are in
[the design](design/credentials.md#permissions-that-were-enough).

Not run: an AWS access key of an IAM user and one that was revoked, impersonation with
a service account key, and an application that uses the new functions.

### Providers of several customers

Run on 2026-12-23 on linux/amd64 with Go 1.27.5, the softhsm2pqc token and both
`local-kms` containers, with `XPKI_INTEGRATION=required`: `make lint`
(0 issues), `make test-tags`, `make covtest` (94.7% of 11394 statements) and
`make test RACE=true` pass. The tests of XPKI-137 in the four providers, on the
SoftHSM token for `crypto11`, those of `Close` and those of XPKI-138 to XPKI-141
(XPKI-139 on the SoftHSM token) fail on the code before the change.
`CheckRoleExternalID` ran against a local STS server that gives each answer: open,
open for any external ID, denied, throttled, unavailable, incomplete credentials,
an expired identity and a refused web identity.

`CheckRoleExternalID` ran against the real AWS STS on 2026-12-31, see above. Not run:
an application that uses the new functions.

### Errors of a sign request

Run on 2026-12-24 on linux/amd64 with Go 1.27.5, the softhsm2pqc token and both
`local-kms` containers: `make lint` (0 issues), `make test-tags` and
`make covtest` (94.8% of 11443 statements) pass, and `authority` and `csr` pass
under the race detector. The tests have each refusal of a request, and each
failure of the issuer that reads like one, for `Sign`, `Preview`, `PreviewRoot`
and `NewRoot`; the cases of a request fail on the code before the change. The
tests of the signing packages of trustyca (`internal/ca`,
`server/service/backend`) and those of kubeca (`internal/...`) pass with this
version and no change of theirs.

Not run: the race detector on the whole module (no shared state changed), and an
application that uses `ErrInvalidRequest` or `DisplayName`.

### The auth style of an OAuth2 client

Run on 2026-12-28 on linux/amd64 with Go 1.27.5, the softhsm2pqc token and both
`local-kms` containers: `make lint` (0 issues) and `make covtest` (94.7% of 11734
statements) pass, and `jwt/...` passes under the race detector. The test of a
failed exchange counts the requests that `golang.org/x/oauth2` v0.38.0 sends to a
local token endpoint: two without a style, where the caller gets the answer to the
second one, and one with `header` or `params`. trustyca builds with this version
and no change of its own.

Not run: a login with a real identity provider, and an application that uses
`auth_style`.

### A certificate that is checked before it is signed

Run on 2026-12-28 on linux/amd64 with Go 1.27.5, the softhsm2pqc token and both
`local-kms` containers: `make lint` (0 issues), `make test-tags`, `make covtest`
(94.7% of 11770 statements) and `make test RACE=true` pass. The tests compare the
bytes that are signed with those that were prepared, for RSA, ECDSA and ML-DSA
issuers and a self-signed root. The tests of the signing packages of trustyca
(`internal/ca`, `server/service/backend`) pass with this version and no change of
theirs.

`BenchmarkIssuerSign` with P-256 keys in memory, on one CPU (Xeon E5-2699 v3, five
runs):

| Calls | Time | Allocations |
| ----- | ---- | ----------- |
| `Sign` | 0.42 to 0.43 ms | 581 |
| `Preview`, then `Sign` | 0.63 to 0.64 ms | 1073 |
| `Prepare`, then `Sign` of the prepared certificate | 0.49 to 0.51 ms | 956 |

Not run: a KMS or PKCS#11 key with `PreparedCertificate`, which signs with the code
of `Issuer.Sign`, and an application that uses it.

### A registry of provider loaders

Run on 2026-12-28 on linux/amd64 with Go 1.27.5, the softhsm2pqc token and both
`local-kms` containers: `make lint` (0 issues), `make test-tags`, `make covtest` (94.7% of
11923 statements) and `make test RACE=true` pass. `TestRegistry_Concurrent` overlaps
registrations, loads and copies of two registries and of the process. The existing tests
of the package functions pass without a change.

`TestFromConfigWith_SoftHSM` loads the SoftHSM token under a vendor name that only its
registry has.

Not run: an application that uses a registry of its own.

### An AWS KMS provider confined to a part of an account

Run on 2026-12-30 on linux/amd64 with Go 1.27.5: `make lint`, `make test-tags` and
`make covtest` (95.0% of 12154 statements) pass, and `cryptoprov` with its providers passes under the race
detector. On the fake KMS, a key with another prefix or other tags is refused by each
operation, named by its ID, its ARN and its alias, and is in no listing; an alias that
moves after the check does not carry a request with it; a check that fails refuses
the key; and the conformance suite passes on confined providers. On `local-kms`, two
confined providers of one account do not reach the key of the other. For Google
Cloud, the resource name of every request for 34 key IDs is checked on the fake
server.

On the real AWS KMS, on 2026-12-31 in `sa-east-1`: a provider with both attributes made,
used, listed and destroyed its key, and providers of the account with another prefix,
another tag, or both, refused that key in `GetKey`, `KeyInfo`, `ExportKey` and
`DestroyKey`, named by its ID, its ARN and its alias, and did not list it.

Not run on the real service: a signer whose key leaves the scope, and a key of
another account. The error for the aliases of such a key is taken from the
documentation; any error refuses the key.

### Common names, the name of a PIN file, and the answer of a PKCS#11 module

Run on 2026-12-30 on linux/amd64 with Go 1.27.5, the softhsm2pqc token and both
`local-kms` containers: `make lint` (0 issues), `make test-tags` and `make covtest`
(94.8% of 11960 statements) pass, and `authority`, `cryptoprov` and `crypto11` pass
under the race detector. The new tests fail on the code before the change. They sign,
prepare and preview a CSR with several common names in each order; load a PIN file
from each folder with the log at TRACE; and read the code of a `DestroyKey` that the
SoftHSM token refuses (`CKR_ACTION_PROHIBITED`, for a key with `CKA_DESTROYABLE`
false). `make test-tags` compiles and tests the interface with `CGO_ENABLED=0`.

Not run: the race detector on the other packages (no shared state changed), an HSM
that is write-protected or has a locked PIN (the tests have these answers from a fake
session), and trustyca with this version.

### AES-GCM in FIPS 140-only mode, and a nil loader

Run on 2026-12-28 on linux/amd64 with Go 1.27.5, the softhsm2pqc token and both
`local-kms` containers: `make lint` (0 issues), `make test-tags` and `make covtest`
(94.7% of 11897 statements) pass, and `cryptoprov` and `dataprotection` pass under the
race detector. The tests run again in a process with `GODEBUG=fips140=only`, and read
blobs that the code before the change made. They, and the test of a nil loader
(XPKI-134), fail on that code.

The packages with AES-GCM also pass in a build with `GOEXPERIMENT=boringcrypto` and in one
with the `purego` tag, where the tests of FIPS 140-only mode are skipped. A review found
that a first version of the fix failed in the former.

Not run: the race detector on the whole module (no shared state changed), and a build
with `GOFIPS140`.

### Variables in a CSR profile

Run on 2026-12-15 on linux/amd64, the softhsm2pqc token and both `local-kms`
containers, with `XPKI_INTEGRATION=required`: `make lint` (0 issues),
`make test-tags` and `make covtest` pass, 94.6% total. `FuzzExpand` ran for one
minute (1.1 million inputs) without a document that a variable changed the
structure of. `hsm-tool csr create --cfg inmem` made a P-384 request from a
profile with `${CA_CN}` and `${CA_KEY_SIZE}`, and failed with
`variables are not set: CA_KEY_SIZE` without the second. Not run: the race
detector (the code shares no state).

### Key management application

Run on 2026-12-09 on linux/amd64 with Go 1.27.4, the softhsm2pqc token and
both `local-kms` containers (4.0.0-rc.2), with `XPKI_INTEGRATION=required`:

- `make lint` (0 issues, `check-provider-deps` ok) and `make test-tags` pass.
  `TestProviders` runs in the full build, with the three tags and without
  cgo, and checks that a provider a build leaves out fails to load with its
  `Excluded` reason; `TestExcluded` of `crypto11` checks the stub of
  `ListModuleTokens`.
- `make covtest`: every package passes, 94.4% total (9944 of 10530
  statements). `CheckOCSP`, `CheckCRL`, `FetchCRL`, `SelectTokens`,
  `LoadProviderFromConfig`, `Providers` and `DecodeProfile` are covered in
  full.
- `make test RACE=true`: every package passes.
- On the SoftHSM token: `TestKeyProtectionMeta` reads the four protection
  entries of generated RSA and ECDSA keys (sensitive, not extractable) and of
  a key generated extractable and not sensitive; `Test_ListModuleTokens`
  lists the same tokens as `ListTokens` and leaves the module refcount as it
  was; `TestLifecycle_ListModuleTokens` lists in a fresh process before any
  `Init` and while a lib is open.
- `hsm-tool csr create --cfg inmem` rejects a profile with `C:` and `O:` with
  the line of each key, and creates a request from
  `authority/testdata/csrprofiles/root_ca.yaml`.
- After the review of pull request 595: `TestCheckCRL_Scope` checks each
  case of the scope of a CRL, the delta CRL without entries for a revoked
  certificate included, and an issuer that did not issue the certificate
  (no request is sent); `TestDecodeProfile_ExtensionDefaults` checks that
  an omitted `extensions` keeps the extensions of the caller and that `null`
  and `[]` clear them, and fails on the code before the fix for JSON `null`.
  `make lint`, `make test-tags` and `make test RACE=true` (with the fixtures)
  pass on the dependencies of `go.mod` at that time; `checkCRLScope` and
  `CheckCRL` are covered in full. `make covtest` was not run again.

Not run: a PKCS#11 module of another vendor for `ListModuleTokens` and the
protection attributes, the revocation functions against a public OCSP
responder or CRL distribution point (they run against local `httptest`
servers), and the terminal UI that asked for these functions.

### Providers, type and region

Run on 2026-12-08 on linux/amd64 with Go 1.27.4, the softhsm2pqc token and
both `local-kms` containers, with `XPKI_INTEGRATION=required`:

- `make test RACE=true`: every package passes. `TestCryptoConcurrentAddLookup`
  now overlaps `Providers` with `Add` and the lookups and checks that each
  listing starts with the default, has what its goroutine added and has no
  provider twice.
- `make covtest`: every package passes, 94.4% total; `Crypto.Providers`,
  `Add`, and `Type`, `Region` and `keyringLocation` of the providers are
  covered in full. `make lint` (0 issues) and `make test-tags` pass.
- The conformance suite asserts the type and the region of each provider on
  its backend or fake (`TestDescription`): SoftHSM, the fake AWS KMS with
  and without a `Region` attribute, the in-process Cloud KMS, `inmemcrypto`
  and `testprov`. The AWS Region is also asserted from the attribute, from
  `AWS_REGION`, from the shared config and with none, the GCP location on a
  table of key ring names, and `Load` of an in-memory, an AWS and a GCP
  config on the order, types and regions of the listing.

Not run: the real AWS KMS and Cloud KMS (the region is read from the
configuration and no request is involved), and a `Provider` of another
module against the new interface.

### Application loader

Run on 2026-12-08 on linux/amd64 with Go 1.27.4, the softhsm2pqc token and
both `local-kms` containers:

- `go test` of `cryptoprov/loader` with `XPKI_INTEGRATION=required`:
  `TestLoad_SoftHSM` loads the token of the fixture under a vendor name that
  only `pkcs11_manufacturers` registers, and under `SoftHSM`, and both are
  logged in to it; `TestLoad_AWS` lists keys on both containers. 97.9% of
  the package is covered (the remaining line is a `Register` error other
  than a duplicate, which cannot happen today).
- `make test RACE=true` (with `TestRegisterPKCS11_Concurrent`),
  `make test-tags` (`TestLoad_PKCS11Excluded`, `TestLoad_AWSExcluded`) and
  `make lint` (`check-provider-deps` with the loader allowed) pass.

Not run: `make covtest`, and a PKCS#11 module of another vendor (the vendor
name is exercised on SoftHSM).

### `hsm-tool softhsm install`

Run on 2026-12-28 on linux/amd64 (glibc 2.43) with Go 1.27.5 and softhsm2pqc
0.1.6:

- From the image: a token was created, an ML-DSA-65 key generated in it and
  listed. A second run without `--force`, and one with `--force` and an image
  tag that does not exist, failed with exit status 1 and left the key; one with
  `--force` erased it.
- From a tarball made of the files of the image: the token was created and
  `hsm key list` logged in to it. One with an empty module failed with `--force`
  too, and left the key.
- A configuration written while the command ran was kept, and nothing was
  installed.
- `make hsmconfig`, `make covtest` (94.7%),
  `make test RACE=true`, `make test-tags` and `make lint` pass, and
  `go vet` of the tool for darwin and windows.

Not run: a published release tarball, a machine with a glibc older than 2.38,
and another platform, where the command was compiled only.

### Fixtures

Run on 2026-12-07 on linux/amd64 (glibc 2.43) with Go 1.27.4 and softhsm2pqc
0.1.6 (SoftHSM 2.7.0, OpenSSL 3.5.10). The SoftHSM change was validated with
both `local-kms` containers at 3.11.7:

- Before any change to the tests, the three packages ran on a softhsm2pqc
  token: `cryptoprov` and `csr` passed, and `crypto11` failed in
  `TestGenerateMLDSAKeyOnSoftHSM` only, because the generation succeeded.
  `TestMLDSAOnPKCS11v32Token` pointed at that token passed for the three
  parameter sets.
- `make hsmconfig` from the image: SoftHSM installed, the token created,
  `hsm-tool hsm key list` logged in and listed it. The token directory of
  the installed SoftHSM 2.6.1 was not touched by it, and its tokens still
  list and log in with that SoftHSM.
- `make covtest`: every package passes, 94.3% total (9779 of 10368
  statements; the gate is above 90%). `make lint` (0 issues) and
  `make test-tags` pass. `make test RACE=true` passed before the last changes
  to the tests of `crypto11` and `internal/testenv`, and those two packages,
  `cryptoprov` and `csr` passed under the race detector after them.
- The script installed SoftHSM from the downloaded v0.1.6 release tarball,
  whose checksum matched (`--tarball`), into a scratch `HOME`, and the three
  packages passed on that token.
- Reliability: the three packages ran 30 times on the commit before this
  change with SoftHSM 2.6.1, 30 times on this change with SoftHSM 2.7.0, and
  40 times on a token the script had just created, with no failure, each on
  a token nothing else used. Two of 17 earlier runs on the token of
  `~/.xpki` had failed: one in `cryptoprov`, whose output was not kept, and
  one in `TestRelogin_CloseAllSessions` with `CKR_BUFFER_TOO_SMALL` from a
  listing of every key of the token, which is XPKI-133. Another build used
  that token within minutes of them. A stress run, one process listing while
  another generates and destroys keys, shows the listing error on both
  SoftHSM versions.
- `go test` of `crypto11`, `cryptoprov` and `csr` without `SOFTHSM2_CONF`
  finds the fixture. With the variable naming a missing file, and with the
  `softhsm2.conf` of the fixture removed, the token tests fail, as they
  should.
- `scripts/config-softhsm_test.sh` passes, and fails on each of 15 faults
  planted in the script one at a time (no check of the directory, of a
  location others can replace, of the installed module or of the label
  length; an old installation, token, configuration or PIN file kept; a
  printed PIN; a permissive mode; another service name; no
  `SOFTHSM2_CONF` for `softhsm2-util`). `scripts/config-kryoptic_test.sh`
  passes with the shared functions.
- SoftHSM 2.7.0 decrypted RSA-OAEP with SHA-256, SHA-384 and SHA-512 in a
  probe, which 2.6.1 refused; the tests still use SHA-1 OAEP only.
- The workflow on GitHub passed on that state (pull request 592): `make lint`,
  `make test-tags` and `make covtest` with the image pulled in the Prepare
  step, 94.3%.
- `make kryoptic-config test-kryoptic`, run by the maintainer on that state
  with the real Kryoptic 1.5.4 build: `TestMLDSAOnPKCS11v32Token` passed for
  ML-DSA-44, ML-DSA-65 and ML-DSA-87. It is the first pass on Kryoptic since
  the v2 `GenerateKey`, which the v2.0 notes left to confirm (PLAN.md KM13,
  now removed), and the first with the script on `scripts/fixture-lib.sh` and
  the listing by exact label.

Then, the same day, with both `local-kms` containers at 4.0.0-rc.2 and the
two script fixes:

- Before any change to the tests, the packages that use an emulator passed on
  the new image (`awskmscrypto`, `cryptoprov`, `authority`, `jwt`,
  `certutil`, `cmd/hsm-tool/cli`), and `TestKmsProviderMLDSA` ran instead of
  skipping.
- The ML-DSA tests on the emulators pass: `TestKmsProviderMLDSA` for the
  three parameter sets and the listing by type, `TestNewRoot`,
  `Test_SignPrivateKMS`, `TestKeyInfoKMS` and `TestCsrSuite/TestMLDSA`. Each
  passed three times in a row on the same containers, so a run on the keys
  and aliases of an earlier one works, and the five packages passed under the
  race detector.
- `make covtest`: every package passes, 94.3% total (9781 of 10368
  statements). `make lint` (0 issues) and `make test-tags` pass.
- `scripts/config-softhsm_test.sh` and `scripts/config-kryoptic_test.sh` pass
  with the new cases: a configuration under `--dir`, and, in a sticky
  directory, a symlink to a file and to a directory, a file others can write
  and a directory at the name of the token JSON. They fail on each of five
  faults planted one at a time: a direct write, a rename without `-T`, a
  temporary file left after a failed rename, and, for the SoftHSM script, the
  old order of the emptiness check and the marker written late.
- The SoftHSM script, run on a scratch `HOME` from the release tarball with
  `--out-cfg` under `--dir`, wrote the configuration with mode 0600 in a
  directory of mode 0700, and the token tests of `csr` and `cryptoprov`
  passed on it.

Not run: the workflow on GitHub with the changes of this second part; `make
test RACE=true` on the whole module after them (they change tests and scripts
only); the new emulator tests against local-kms 3.11.7, whose
`ValidationException` for an ML-DSA key spec was seen before the upgrade; the
real Kryoptic build since its script writes the token JSON through
`publish_file`, which the stub test covers; a second user in the sticky
directory, where the cases used entries of one user; and a host with a glibc
older than 2.38 or another architecture.
