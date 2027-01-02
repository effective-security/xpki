# Code map

Navigation index for agents and new contributors: concept → file → entry
points → invariants. Start here instead of grepping the tree. If you had to
grep for something that belongs in this map, add the row in the same change
(see [AGENTS.md](../AGENTS.md)).

- High level purpose and samples: [README.md](../README.md)
- Known defects and verified fixes, with IDs referenced from code comments: [FINDINGS.md](../FINDINGS.md)
- Larger planned work: [ROADMAP.md](../ROADMAP.md)
- High-level design per package (why it is built this way, extension points, post-quantum readiness): [design](./design/README.md)
- The v2 key management contract (`KeyManager`, `KeyGenerator`, listing rules, what each provider does for a listing, decisions K1 to K12): [design/keymanager.md](./design/keymanager.md)
- Choosing the providers of a build: the build tags `xpki_without_*` and the stubs are implemented ([Providers of a build](#providers-of-a-build)); provider modules are proposed and not approved (roadmap items 14.4 and 14.5). Design: [design/cryptoprov.md](./design/cryptoprov.md#provider-selection-at-build-time)
- What changed from v1 and how a client migrates: [RELEASE_NOTES_2.0.md](./RELEASE_NOTES_2.0.md)
- What changed since v2.0: [RELEASE_NOTES_2.1.md](./RELEASE_NOTES_2.1.md)
- Generated API reference (`make docs`, gomarkdoc, do not edit): [api](./api)

## Module layout

`github.com/effective-security/xpki/v2`, Go 1.27. Library packages plus two CLIs.
The module is major version 2 since the key management redesign
([RELEASE_NOTES_2.0.md](./RELEASE_NOTES_2.0.md)): import paths carry `/v2`,
`.VERSION` is `v2.1`, the `Makefile` sets `PROJ_PACKAGE` to the `/v2` path,
and the `xlog` logger namespace stays `github.com/effective-security/xpki`.
v1 has no branch: `release-v1` is cut from its last commit (`b5001f2`) when a
v1 fix is requested.

| Path                                                             | Purpose                                                                 |
| ---------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `cryptoprov/`                                                    | Provider abstraction, loader registry, token config, key URIs, PEM      |
| `crypto11/`                                                      | PKCS#11 provider (manufacturer `SoftHSM`), cgo, fork of Thales crypto11 |
| `cryptoprov/awskmscrypto/`                                       | AWS KMS provider (`AWSKMS`)                                             |
| `cryptoprov/gcpkmscrypto/`                                       | GCP KMS provider (`GCPKMS`)                                             |
| `cryptoprov/inmemcrypto/`                                        | In-memory provider (`inmem`), exportable keys                           |
| `cryptoprov/testprov/`                                           | Test provider, non-exportable keys, not self-registered                 |
| `cryptoprov/loader/`                                             | Loads an application's providers from one config; imports every provider |
| `csr/`                                                           | CSR types, key requests, CSR create/parse, SAN and CRL-DP encoding      |
| `authority/`                                                     | CA: config, profiles, issuers, `Sign`, OCSP, root bootstrap             |
| `certutil/`                                                      | PEM/cert/key helpers, chain bundler, hashes, OCSP request               |
| `jwt/`                                                           | JWT sign/verify, claims, JWKS key sets                                  |
| `jwt/dpop/`                                                      | DPoP proofs (RFC 9449)                                                  |
| `jwt/accesstoken/`                                               | Opaque encrypted `pat.` tokens over `jwt` + `dataprotection`            |
| `jwt/oauth2client/`                                              | OAuth2/OIDC client registry and token-request builder                   |
| `dataprotection/`                                                | AES-GCM `Provider` with HKDF key derivation                             |
| `oid/`                                                           | OID names, extension registry and typed X.509 extensions                |
| `armor/`, `x/print/`, `metricskey/`, `internal/version/`          | Helpers (see below)                                                     |
| `internal/configfile/`                                           | Decodes a config in memory, or strictly: JSON, YAML or TOML             |
| `internal/aesgcm/`                                               | AES-GCM with random nonces, for `cryptoprov` and `dataprotection`       |
| `internal/testenv/`                                              | Test-only gate for external fixtures (`XPKI_INTEGRATION`)               |
| `internal/pagetoken/`                                            | Opaque page tokens bound to a request, used by `cryptoprov`             |
| `internal/signctx/`                                              | Context for a signer: the implementation of `cryptoprov.SignContext`    |
| `internal/provtest/`                                             | Test-only conformance suite of the key management contract              |
| `testca/`                                                        | Test-only CA and certificate generator                                  |
| `cmd/hsm-tool/`, `cmd/xpki-tool/`                                | CLIs (kong)                                                             |

Dependency direction (non-test): `cryptoprov` ← `crypto11`, `awskmscrypto`,
`gcpkmscrypto`, `inmemcrypto`, `testprov`, `csr`, `authority`, `jwt`, `cmd/*`.
`cryptoprov/loader` imports `cryptoprov` and the four providers (`crypto11`,
`awskmscrypto`, `gcpkmscrypto`, `inmemcrypto`); it is the only library
package that imports a provider, and nothing in the module imports it.
`certutil` is a leaf used by almost everything. `csr` ← `authority`, `jwt`,
`cmd/hsm-tool`. `jwt` ← `dpop`, `accesstoken`. `oid` ← `authority`, `csr`,
`x/print`, `internal/configfile` (`oid` imports no package of the module). `metricskey` ← `authority`,
KMS providers. `armor` has no in-repo
consumers. Nothing in the library imports `cmd/`.

## Concept index

| Concept                                    | File(s)                                                                                      | Entry points                                                                                                                                                                                                                                                                                                                                                  |
| ------------------------------------------ | -------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Provider interfaces                        | `cryptoprov/provider.go`                                                                     | `Provider` (`Manufacturer`, `Model`, `Type`, `Region`), `KeyGenerator` (`GenerateKey`, `GetKey`, `IdentifyKey`, `ExportKey`), `KeyManager` (`ListKeys`, `KeyInfo`, `DestroyKey`), `TokenManager` (`ListTokens`, `Token`); every method takes `ctx`                                                                                                                                                        |
| Key management types, listing helpers      | `cryptoprov/keys.go`, `cryptoprov/errors.go`                                                 | `KeyInfo`, `TokenInfo`, `KeyUsage`, `KeyState`, `KeyFields`, `KeyFilter` (`Match`, `Fields`), `ListKeysRequest`/`Response`, `GenerateKeyRequest` (`Validate`), `AllKeys`, `PageKeys`, `PageCursor`, `NewPageToken`, `ParsePageToken`, `ECDSACurve`, `ParseKeyUsage`, `ParseKeyState`, `ErrKeyNotFound`, `ErrNotSupported`, `ErrInvalidPageToken`, `MarkError` |
| Answer of a PKCS#11 module in an error     | `cryptoprov/errors.go`, `crypto11/errors.go` | `PKCS11Error` (`PKCS11Code`, `PKCS11Name`; found by `errors.As`, needs no cgo), `moduleAnswer` |
| Page tokens                                | `internal/pagetoken/pagetoken.go`                                                            | `Encode`, `Decode`, `Binding`, `ErrInvalid`, `MaxTokenSize`                                                                                                                                                                                                                                                                                                   |
| Context on the signing path                | `cryptoprov/sign.go`, `internal/signctx/signctx.go`                                          | `ContextSigner` (`SignContext`), `ContextDecrypter` (`DecryptContext`), `SignContext`, `DecryptContext`, `BindContext` (for `x509`/`ocsp` calls); `signctx.Sign`, `Decrypt`, `Bind` for `certutil`                                                                                                                                                         |
| Provider conformance suite                 | `internal/provtest/testsuite.go`                                                             | `Run`, `Config`; run by `inmemcrypto` (through `internal/provtest`), `testprov`, `crypto11`, `awskmscrypto`, `gcpkmscrypto`                                                                                                                                                                                                                                   |
| ML-DSA signer contract, μ, parameter sets  | `cryptoprov/mldsa.go`                                                                        | `MLDSAParameters`, `MLDSASize`, `MLDSASignerOptions`, `MLDSAMu`, `MLDSA44/65/87`, `MetaParameterSet`, `MLDSAMuSize`                                                                                                                                                                                                                                           |
| Provider registry / loading                | `cryptoprov/loader.go`, `cryptoprov/registry.go`                                                                       | `Register` (wrapped `ErrDuplicateProvider` for a taken name), `Unregister`, `LoadProvider`, `LoadProviderFromConfig` (a `TokenConfig` that is not a file, such as one with a typed PIN), `Load`, `Registered` (sorted), on the registry of the process; `Registry` and `NewRegistry` for one of the caller, with the same methods                                                                                                                                                  |
| Provider credentials that are not those of the process | `cryptoprov/credentials.go`, `cryptoprov/credentials_decode.go`, `cryptoprov/loader.go`, `cryptoprov/{awskmscrypto,gcpkmscrypto}/credentials.go` | `Credentials` (`AWSCredentials`, `GCPCredentials`, `Validate`), `LoadProviderWithCredentials`, `RegisterWithCredentials`, `CredentialsLoader`, `ErrInvalidCredentials`; `InitWithCredentials` and `KmsCredentialsLoader` of the KMS packages; [design](./design/credentials.md) |
| Check that an AWS role requires its external ID | `cryptoprov/awskmscrypto/rolecheck.go`, `name.go` (errors) | `CheckRoleExternalID`, `ErrExternalIDNotRequired`, `ErrRoleDenied` |
| Providers of several customers (IDs, a key from a given provider) | `cryptoprov/provider.go`, `utils.go`, `signer.go`, `provider_id_test.go` | `Crypto.AddWithID`, `ByID`, `IDs`, `Remove`, `ErrProviderNotFound`; `LoadPrivateKeyFrom`, `NewSignerFrom`, `ErrProviderMismatch` |
| Application crypto config, PKCS#11 vendor names | `cryptoprov/loader/loader.go` | `CryptoConfig` (`default`, `providers`, `pkcs11_manufacturers`), `LoadConfig`, `FromConfig`, `Load`, `RegisterPKCS11`; `FromConfigWith`, `RegisterPKCS11With` with a registry of the caller |
| Providers of a build (build tags, stubs)   | `cryptoprov/loader.go`, `crypto11/excluded*.go`, `crypto11/included.go`, `cryptoprov/{awskmscrypto,gcpkmscrypto}/{excluded,included}.go`, `name.go` of the three packages, `scripts/check-provider-deps.sh` | `ErrProviderExcluded`; tags `xpki_without_pkcs11`, `xpki_without_aws`, `xpki_without_gcp`; stub `LoadProvider`/`ListModuleTokens`/`KmsLoader`/`KmsCredentialsLoader`/`CheckRoleExternalID` (AWS); `ProviderName` and `ExcludedReason` of each package; `make test-tags`, `make check-provider-deps`, `make lint-tags` |
| Which providers a build has, and why one is left out | `cryptoprov/loader/build.go` | `Providers`, `ProviderBuild` (`Type`, `Manufacturer`, `Excluded`, `Built`) |
| Token selection by serial number and label | `cryptoprov/tokens.go`                                                                       | `TokenSelector` (`Match`, `IsDefault`), `SelectTokens`, `SelectedToken`, `ErrTokenNotFound`; used by `hsm-tool hsm key`                                                                                                                                                                                                                                      |
| Multi-provider registry                    | `cryptoprov/provider.go`, `crypto_concurrency_test.go`                                       | `Crypto`, `New`, `Add`, `ByManufacturer`, `Providers`, `Default`, `ErrNilProvider`, `ErrDuplicateProvider`                                                                                                                                                                                                                                                                 |
| Provider type and region, listing providers | `cryptoprov/provider.go`; `Type`/`Region` in `crypto11/provider.go`, `awskmscrypto/awskmsprov.go`, `gcpkmscrypto/gcpkmsprov.go` (`keyringLocation`), `inmemcrypto/provider.go`, `testprov/provider.go` | `ProviderType`, `ProviderTypePKCS11`/`AWS`/`GCP`/`InMemory`, `RegionLocal`, `Provider.Type`, `Provider.Region`, `Crypto.Providers` |
| Config file formats (JSON, YAML, TOML), strict decoding | `internal/configfile/configfile.go`, `x/configloader` | `Unmarshal`, `UnmarshalStrict`, `IsJSON`, `Expand` (`expand.go`); `configloader.Unmarshal`, `UnmarshalAndExpand`, `Expander` |
| Token config file (JSON/YAML/TOML, `file:` PIN) | `cryptoprov/config.go`, `crypto11/config.go`                                                 | `LoadTokenConfig`, `ParseTokenConfig` (content, no file), `TokenConfig`                                                                                                                                                                                                                                                                                                                              |
| PKCS#11 key URI                            | `cryptoprov/uri.go`                                                                          | `ParseTokenURI`, `ParsePrivateKeyURI`, `PrivateKeyURI`, `EscapeURIValue` (for `ExportKey`)                                                                                                                                                                                                                                                                                                        |
| Load key from PEM or URI                   | `cryptoprov/utils.go`, `cryptoprov/signer.go`                                                | `Crypto.LoadPrivateKey`, `NewSignerFromPEM`, `NewSignerFromFromFile`, `LoadTLSKeyPair`, `TLSKeyPair`, and from a given provider `LoadPrivateKeyFrom`, `NewSignerFrom` (all take `ctx`)                                                                                                                                                                                                                                         |
| AES-GCM helpers                            | `cryptoprov/gcm.go`, `internal/aesgcm/aesgcm.go`                                                                          | `GcmEncrypt`, `GcmDecrypt`                                                                                                                                                                                                                                                                                                                                    |
| PKCS#11 init / token select / login        | `crypto11/config.go`                                                                         | `Init`, `selectToken`, `ConfigureFromFile`, `LoadTokenConfig`, `WithMaxSessions`, `DefaultMaxSessions`                                                                                                                                                                                                                                                        |
| PKCS#11 module sharing / finalize          | `crypto11/module.go`, `crypto11/crypto11.go`                                                 | `openModule`, `module.release`, `PKCS11Lib.Close`                                                                                                                                                                                                                                                                                                             |
| PKCS#11 session pool                       | `crypto11/sessions.go`                                                                       | `withSession`, `withSessionCtx` (context-aware borrow), `sessionPool`, `sessionUnusable`, `NewSession`                                                                                                                                                                                                                                                        |
| PKCS#11 key generation / lookup            | `crypto11/keys.go`, `rsa.go`, `ecdsa.go`, `mldsa.go`                                         | `GenerateKey`, `Generate{RSA,ECDSA,MLDSA}KeyPair*`, `FindKeyPair*`, `GetKey`, `ExportKey`, `IdentifyKey`, `PKCS11Object.Handle()`                                                                                                                                                                                                                             |
| PKCS#11 signing / decryption               | `crypto11/rsa.go`, `crypto11/ecdsa.go`, `crypto11/mldsa.go`                                  | `PKCS11PrivateKeyRSA.Sign/Decrypt`, `PKCS11PrivateKeyECDSA.Sign`, `PKCS11PrivateKeyMLDSA.Sign` (message, PKCS#11 v3.2)                                                                                                                                                                                                                                        |
| PKCS#11 token / key listing                | `crypto11/provider.go`, `crypto11/util.go`                                                   | `ListKeys`, `KeyInfo`, `DestroyKey`, `ListTokens`, `Token` (per-slot `KeyManager`), `TokensInfo`, `CurrentSlotID`, `newKeySearch`, `findObjectsWindow`, `slotTokens`, `tokenInfos`                                                                                                                                                                            |
| Tokens of a PKCS#11 module without a login | `crypto11/util.go`, `crypto11/excluded.go`                                                   | `ListModuleTokens` (no token config, no session, no login; the module is shared as `Init` shares it)                                                                                                                                                                                                                                                         |
| Key protection attributes (PKCS#11)        | `cryptoprov/keys.go`, `crypto11/provider.go`                                                 | `MetaExtractable`, `MetaSensitive`, `MetaAlwaysSensitive`, `MetaNeverExtractable` in `KeyInfo.Meta`; `protectionAttributes`, `readKeyDetails`, `setMeta`                                                                                                                                                                                                       |
| AWS KMS                                    | `cryptoprov/awskmscrypto/awskmsprov.go`, `signer.go`, `lifecycle.go` (`Close`)               | `Init`, `KmsLoader`, `KmsClientFactory`, `KmsClient`, `TaggingClientFactory`, `TaggingClient`, `NewSigner`, `Signer.SigningAlgorithms`, `Provider.GenerateKey`, `KeyInfo`, `DestroyKey`, `Close`, `ErrClosed`                                                                                                                                                                       |
| AWS KMS listing planner                    | `cryptoprov/awskmscrypto/listkeys.go`, `metacache.go`                                        | `Provider.ListKeys`, `sources`, `listing.fetch`/`evaluate`/`resolve`, `metadataCache`, token config attributes `TagSearch`, `TaggingEndpoint`, `LabelSearch`, `DescribeConcurrency`, `MetadataCacheSize`                                                                                                                                                      |
| AWS KMS provider confined to a part of an account | `cryptoprov/awskmscrypto/confine.go`, `name.go` (error); GCP: `cryptoprov/gcpkmscrypto/keyring_test.go` | Token config attributes `AliasPrefix`, `RequiredTags`; `ErrKeyOutOfScope`; `scope`, `parseScope`, `Provider.scopedKey`/`checkScope`/`aliasOf`/`settle`, `Signer.check`; [design/credentials.md](./design/credentials.md) |
| GCP KMS                                    | `cryptoprov/gcpkmscrypto/gcpkmsprov.go`, `signer.go`                                         | `Init`, `KmsLoader`, `KmsClientFactory` (takes the endpoint), `KmsClient`, `KeyLabelAndID`, `NewSigner`, `Signer.Algorithm`, `Signer.SignatureAlgorithm`, `Crc32c`, `Provider.GenerateKey`, `ListKeys` (`pushdownFilter`), `KeyInfo`, `DestroyKey`, `Close`, `ErrClosed`                                                                                      |
| In-memory keys                             | `cryptoprov/inmemcrypto/provider.go`, `concurrency_test.go`                                  | `NewProvider`, `Loader`, `ProviderName`, `Provider.GenerateKey`, `GetKey`, `ExportKey`, `ListKeys`, `KeyInfo`, `DestroyKey`                                                                                                                                                                                                                                   |
| Test-provider key registry                 | `cryptoprov/testprov/provider.go`, `concurrency_test.go`                                     | `Init`, `Loader`, `Provider.GenerateKey`, `GetKey`, `ExportKey`, `ListKeys`, `KeyInfo`, `DestroyKey`                                                                                                                                                                                                                                                          |
| CSR request types                          | `csr/csr.go`, `csr/extension.go`                                                                                 | `CertificateRequest`, `SignRequest`, `X509Subject`, `X509Name`, `X509Extension` (`Value` or typed `Content`), `NewExtension`, `AllowedFields`                                                                                                                                                                                                                                                              |
| CSR create / sign / parse                  | `csr/csrprov.go`, `csr/csr.go`                                                               | `NewProvider`, `GenerateKeyAndRequest(ctx, …)`, `CreateRequestAndExportKey(ctx, …)`, `SignRequest`, `Parse`, `ParsePEM`                                                                                                                                                                                                                                       |
| Variables (`${NAME}`) in a CSR profile or a CA config, as content with the values | `internal/configfile/expand.go` | `csr.ExpandProfile`, `authority.ExpandConfig`, `configfile.Expand` |
| CSR profile file, strict decoding          | `csr/profile.go`, `csr/extension.go`                                                         | `DecodeProfile` (`.json`, `.toml` or YAML; unknown keys, a second document and trailing data are errors), `strictJSONExtensions`, `X509Extension.unmarshalJSON`, `yamlExtension`                                                                                                                                                                                       |
| Key request (algo/size/purpose)            | `csr/keyreq.go`                                                                              | `KeyRequest`, `KeyRequest.Validate`, `NewKeyRequest`, `KeyPurpose`, `SigAlgo`, `AlgoRSA/ECDSA/MLDSA`, `MLDSA44/65/87`, `IsPostQuantumAlgo`                                                                                                                                                                                                                    |
| Subject merge, SAN classification          | `csr/csr.go`, `csr/san.go`                                                                   | `PopulateName`, `ApplySAN`, `ParseSAN`, `FindAttr`                                                                                                                                                                                                                                                                                                            |
| CRL distribution point extension           | `csr/csr.go`                                                                                 | `EncodeCDP`, `EncodeCDPFull`, `DecodeCDP`, `DecodeCDPFull`, `GeneralName`                                                                                                                                                                                                                                                                                     |
| JSON/YAML/TOML OID and Duration                 | `csr/types.go`                                                                               | `OID`, `Duration`, `ParseObjectIdentifier`                                                                                                                                                                                                                                                                                                                    |
| CA config and profiles                     | `authority/config.go`                                                                        | `Config`, `IssuerConfig`, `AIAConfig` (`DelegatedOCSPKey`), `CertProfile` (`AllowedKeyAlgorithms`), `LoadConfig`, `ParseConfig`, `Validate`, `Usages`                                                                                                                                                                                                                        |
| CA issuer registry                         | `authority/authority.go`                                                                     | `NewAuthority(ctx, …)`, `GetIssuerBy{Label,Profile,KeyID,KeyHash,NameHash}`                                                                                                                                                                                                                                                                                   |
| Preview of a certificate, not signed       | `authority/preview.go` | `Issuer.Preview`, `PreviewRoot` |
| Check a certificate, then sign that one    | `authority/prepare.go` | `Issuer.Prepare`, `PreparedCertificate`, `MaxPreparedAge`, `ErrPreparedExpired`, `ErrPreparedSigned` |
| Common names of a certificate, `allowed_names` | `authority/issuer.go`, `authority/config.go` | `subjectCommonNames`, `CertProfile.AllowedNames` |
| Error of a request or of the issuer        | `csr/errors.go`, `authority/request_error.go` | `csr.ErrInvalidRequest`, `invalidRequest`, `refused`, `notRequested`, `createError`, `extensionError`; `CertProfile.DisplayName` |
| Issuer construction / signing              | `authority/issuer.go`                                                                        | `NewIssuer(ctx, …)`, `NewIssuerWithBundles(ctx, …)`, `CreateIssuer`, `Issuer.Sign(ctx, …)`, `SignProof(ctx, …)`, `VerifyProof`                                                                                                                                                                                                                                              |
| OCSP signing, delegated responder          | `authority/ocsp.go`                                                                          | `SignOCSP(ctx, …)`, `OCSPSignRequest`, `CreateDelegatedOCSPSigner(ctx)`, `OCSPReasonStringToCode`, `validateDelegatedOCSPKey`                                                                                                                                                                                                                                          |
| OCSP responder renewal / locking           | `authority/ocsp.go` (`delegatedResponder`, `renewDelegated`), `authority/issuer.go` (`Issuer`) | `caResponder`, `delegated`, `renewal` (`ocspRenewal`), `renewing` (`ocspRenewCall`), `ocspRenewTimeout`, `renewWaitHook`, `validateDelegatedOCSPProfile`, `signWithProfile`                                                                                                                                                                                           |
| Certificate policies, SKI                  | `authority/extensions.go`                                                                    | `addPolicies`, `CTPoisonOID`, `SCTListOID`                                                                                                                                                                                                                                                                                                                    |
| ML-DSA key usage rule (RFC 9881)           | `authority/extensions.go`, `authority/config.go`                                             | `mldsaForbiddenKeyUsage`, `checkMLDSATemplate`, `CertProfile.checkMLDSAKeyUsage`                                                                                                                                                                                                                                                                              |
| Root bootstrap / cert files                | `authority/root.go`, `authority/util.go`                                                     | `NewRoot(ctx, …)`, `Issuer.GenCert(ctx, …)`                                                                                                                                                                                                                                                                                                                   |
| PEM parse / encode                         | `certutil/pem.go`                                                                            | `ParseFromPEM`, `ParseChainFromPEM`, `Load*FromPEM`, `EncodeToPEM*`, `ParsePrivateKeyPEM*`, `EncodePrivateKeyToPEM`, `ParsePublicKeyFromPEM`                                                                                                                                                                                                                  |
| Chain bundling / verification              | `certutil/bundler.go`, `certutil/bundle.go`                                                  | `NewBundler*`, `LoadBundler`, `Bundler.Bundle`/`BundleContext`, `VerifyBundleFromPEM`, `LoadAndVerifyBundleFromPEM`, `Bundle`, `BundleStatus`                                                                                                                                                                                                                 |
| Hashes, thumbprints, IDs                   | `certutil/hash.go`, `certutil/cert_id.go`                                                    | `Digest`, `SHA1*`, `SHA256*`, `NewHash`, `GetThumbprintStr`, `GetSubjectID`, `GetIssuerID`                                                                                                                                                                                                                                                                    |
| Key info (type, size, hash, JWK)           | `certutil/keyinfo.go`                                                                        | `NewKeyInfo`, `KeyInfo`                                                                                                                                                                                                                                                                                                                                       |
| Post-quantum detection                     | `certutil/pqc.go`                                                                            | `IsPostQuantumKey`, `IsPostQuantumCertificate`, `IsPostQuantumSignatureAlgorithm`, `KeyTypeRSA/ECDSA/MLDSA`                                                                                                                                                                                                                                                   |
| OCSP request, extensions                   | `certutil/ocsp.go`, `certutil/extensions.go`                                                 | `CreateOCSPRequest`, `FindExtension`, `IsOCSPSigner`, `HasOCSPNoCheck`                                                                                                                                                                                                                                                                                        |
| OCSP response create / verify (ML-DSA too) | `certutil/ocsp.go`                                                                           | `CreateOCSPResponse`, `ParseOCSPResponse`, `ParseOCSPResponseForCert`                                                                                                                                                                                                                                                                                         |
| OCSP responder authorization, CertID check | `certutil/ocsp.go`                                                                           | `VerifyOCSPResponder` (`checkDelegatedOCSPResponder`, `checkOCSPCertID`, `ocspIssuerHashes`); used by `CheckOCSP`                                                                                                                                                                                                                                         |
| Revocation checks over HTTP (OCSP, CRL)    | `certutil/revocation.go`                                                                     | `CheckOCSP`, `CheckCRL`, `FetchCRL`, `fetchHTTP`, `DefaultRevocationTimeout`, `MaxOCSPResponseSize`, `MaxCRLSize`; used by `xpki-tool cert validate --revocation`, `ocsp fetch`, `crl fetch`                                                                                                                                                                 |
| Randomness                                 | `certutil/random.go`                                                                         | `Random`, `RandomString`, `RandReader`                                                                                                                                                                                                                                                                                                                        |
| JWT provider (sign + verify)               | `jwt/jwt.go`                                                                                 | `ProviderConfig`, `LoadProvider(ctx, …)`, `NewProvider(ctx, …)`, `MustNewProvider(ctx, …)`, `NewProviderFromCryptoSigner`, `NewProviderWithSymmetricKey`, `WithHeaders`                                                                                                                                                                                       |
| JWT signing internals                      | `jwt/sign.go`                                                                                | `NewSignerInfo`, `VerifySignature`, `mldsaParameterSets`, `mldsaKeyFits`                                                                                                                                                                                                                                                                                      |
| JWT parsing (third-party tokens)           | `jwt/parser.go`                                                                              | `ParserConfig` (`JWKSClient`), `RemoteKeySetConfig` (`Options`), `LoadParserConfig`, `NewParser`, `TokenParser`, `Keyfunc`                                                                                                                                                                                                                                    |
| Claims                                     | `jwt/claims.go`                                                                              | `Claims`, `MapClaims`, `NumericDate`, `Audience`, `CreateClaims`, `SetClaimsExpiration`, `TimeNowFn`                                                                                                                                                                                                                                                          |
| JWKS key sets                              | `jwt/jwks.go`                                                                                | `KeySet`, `AlgorithmKeySet`, `StaticKeySet`, `RemoteKeySet`, `NewRemoteKeySet`, `WithHTTPClient`, `WithRefreshCooldown`, `WithFetchTimeout`, `WithMaxResponseSize`, `WithMinCacheTTL`, `WithMaxCacheTTL`, `WithStaleIfError`                                                                                                                                  |
| JWKS cache lifetime, refresh, stale keys   | `jwt/httpcache.go`, `jwt/jwks.go`                                                            | `cacheLifetime` (Cache-Control `max-age`, `Expires`), `responseAge` (`Age`, `Date`), `RemoteKeySet.cacheTTL`, `refreshAhead`, `outcomeLocked`, `DefaultJWKSMinCacheTTL`, `DefaultJWKSMaxCacheTTL`, `DefaultJWKSStaleIfError`                                                                                                                                  |
| DPoP proof create / verify                 | `jwt/dpop/signer.go`, `jwt/dpop/verify.go`                                                   | `NewSigner`, `ForRequest`, `VerifyRequestClaims`, `VerifyClaims`, `VerifyClaimsContext`, `AccessTokenHash`, `GetTokenInfo`                                                                                                                                                                                                                                    |
| DPoP replay cache (`jti`)                  | `jwt/dpop/replay.go`                                                                         | `ReplayCache`, `NewMemoryReplayCache`, `NewSharedReplayCache`, `SharedReplayCacheConfig`, `ReplayStore`, `ReplayStoreFunc`, `ErrReplay`, `ErrReplayCacheFull`                                                                                                                                                                                                 |
| DPoP server nonces (`DPoP-Nonce`)          | `jwt/dpop/nonce.go`                                                                          | `VerifyConfig.NonceSource`, `NonceSource`, `NewHMACNonceSource`, `HMACNonceConfig`, `ErrUseDPoPNonce`, `NonceHTTPHeader`, `ClaimNonce`, `ErrorUseDPoPNonce`, `UseDPoPNonceChallenge`                                                                                                                                                                          |
| DPoP `htu` request URI / normalization     | `jwt/dpop/htu.go`                                                                            | `VerifyConfig.ExternalURL`, `requestURI`, `normalizeHTU`                                                                                                                                                                                                                                                                                                      |
| DPoP keys                                  | `jwt/dpop/keys.go`                                                                           | `GenerateKey`, `LoadKey`, `SaveKey`, `Thumbprint`                                                                                                                                                                                                                                                                                                             |
| Opaque access tokens                       | `jwt/accesstoken/accesstoken.go`                                                             | `New`, `Provider`, `WithTokenExpiry`, `WithAllowNoExpiry`, `TokenPrefix`                                                                                                                                                                                                                                                                                      |
| OAuth2 client registry                     | `jwt/oauth2client/*.go`                                                                      | `LoadProvider`, `NewProvider`, `RegisterClient`, `ClientFor*`, `Client.Endpoint`, `AuthStyle`, `Client.CreateTokenRequest[WithContext]`                                                                                                                                                                                                                       |
| Data protection                            | `dataprotection/dp.go`, `symmetric.go`                                                       | `Provider`, `NewSymmetric`, `ProtectObject`, `UnprotectObject`                                                                                                                                                                                                                                                                                                |
| Human-readable printing                    | `x/print/certutil.go`, `x/print/extensions.go`                                                                        | `Certificate(s)`, `CertificateRequest`, `Extensions`, `CertificateList`, `OCSPResponse`, `CertAndKey`, `JSON`                                                                                                                                                                                                                                                               |
| OID / usage names | `oid/oidinfo.go`, `oid/registry.go` | `KeyUsage*`, `ExtKeyUsage*`, `KeyUsages`, `ExtKeyUsages`, `Strings`; `Name`, `Lookup`, `Parse`, `Register`, `ID` (`DisplayName` is deprecated) |
| Extension registry (OID ↔ name ↔ Go type) | `oid/registry.go`, `oid/builtin.go` | `ExtensionValue`, `ExtensionInfo`, `RegisterExtension`, `LookupExtension`, `Extensions`, `NewExtensionValue`, `DecodeExtension`, `ErrNotRegistered`; tables `builtinExtensions`, `builtinNames` |
| Typed extensions, RFC 5280 | `oid/ext_rfc5280.go`, `oid/ext_basic.go` | `KeyUsageBits`, `ExtendedKeyUsage`, `BasicConstraints`, `NameConstraints`, `CRLDistributionPoints`, `CertificatePolicies`, `PolicyMappings`, `PolicyConstraints`, `AuthorityKeyID`, `InfoAccess`; `OctetString`, `Integer`, `Null`, `IA5String`, `BMPString` |
| Typed extensions, STIR/SHAKEN (RFC 8226, RFC 9118) | `oid/ext_stir.go` | `TNAuthList`, `TNEntry`, `TNRange`, `JWTClaimConstraints`, `EnhancedJWTClaimConstraints` |
| Typed extensions, CT, TLS feature, QC, S/MIME, Microsoft, Netscape | `oid/ext_pkix.go`, `oid/ext_vendor.go` | `SCTList`, `TLSFeatures`, `QCStatements`, `SMIMECapabilities`, `MSCertificateTemplate`, `NetscapeCertType` |
| GeneralName, distinguished name strings (RFC 4514) | `oid/generalname.go`, `oid/dn.go` | `GeneralName`, `GeneralNames`, `OtherName`; `parseDN`, `formatDN`, `dnValueTag` |
| Typed extensions in profiles and requests (`content`), extension names as OIDs | `csr/extension.go`, `csr/types.go` | `X509Extension.UnmarshalJSON/UnmarshalYAML`, `checkContent`, `NewExtension`, `resolveOID`, `OID.MarshalYAML` |
| Extension printing (profile syntax) | `x/print/extensions.go` | `Extensions`, `extensionNode` |
| ASCII armor decoding                       | `armor/armor.go`                                                                             | `Decode`, `Block`                                                                                                                                                                                                                                                                                                                                             |
| Metrics descriptors                        | `metricskey/metricskey.go`                                                                   | `PerfCryptoOperation`, `PerfCAOperation`, `PerfCASignRequest`, `Metrics`                                                                                                                                                                                                                                                                                      |
| Build version                              | `internal/version/*.go`                                                                      | `Current`, `Info`, `PopulateFromBuild`                                                                                                                                                                                                                                                                                                                        |
| Integration fixture gating (tests)         | `internal/testenv/testenv.go`                                                                | `RequireTCP`, `RequireFile`, `RequireSoftHSM`, `RequireFIPS140`, `SoftHSMConfig`, `SoftHSMConf`, `UseSoftHSMConf`, `SoftHSMConfEnv`, `IntegrationRequired`, `IntegrationEnv`, `Required` |
| SoftHSM fixture setup (softhsm2pqc)       | `cmd/hsm-tool/cli/softhsm.go` (flags), `softhsm_linux_amd64.go` (the installation), `softhsm_other.go`, `docker-compose.yml` (service `softhsm`) | `hsm-tool softhsm install` (`SoftHSMCmd`, `SoftHSMInstallCmd`), `make hsmconfig` (`SOFTHSM_DIR`, `SOFTHSM_TARBALL`) |
| Kryoptic fixture setup (a second PKCS#11 v3.2 token) | `scripts/config-kryoptic.sh`, `scripts/config-kryoptic_test.sh`, `scripts/fixture-lib.sh`, `scripts/p11-init-token.go` | `make kryoptic-config`, `make test-kryoptic`, `make test-scripts` |
| Live KMS confirmation (opt-in)             | `cryptoprov/awskmscrypto/*_live_test.go`, `cryptoprov/gcpkmscrypto/*_live_test.go`           | `TestLiveKMSMLDSA`, `TestLiveKMSListKeys`, `TestLiveKMSCredentials`, `TestLiveKMSSign` (GCP), `XPKI_LIVE_AWS_KMS_REGION`, `XPKI_LIVE_AWS_KMS_TAGSEARCH`, `XPKI_LIVE_AWS_KMS_CREDENTIALS`, `XPKI_LIVE_GCP_KMS_KEYRING`, `XPKI_LIVE_GCP_KMS_CREDENTIALS`                                                                                                                                                                                                    |
| Test CA fixtures                           | `testca/entity.go`, `configuration.go`, `mkcert.go`, `testca.go`, `utils.go`                 | `NewEntity`, options (`MLDSAKey`), `MakeSelfCert*`, `MakeValidCertsChainTSA`, `ToPEM`, `GenerateMLDSAKeyInPEM`                                                                                                                                                                                                                                                |
| Concurrent test CA names / serials         | `testca/configuration.go`, `entity.go`, `concurrency_test.go`                                | `NewEntity`, `Entity.Issue`, `Entity.IncrementSN`, `NextSerialNumber`                                                                                                                                                                                                                                                                                         |
| CLI: HSM/KMS key management                | `cmd/hsm-tool/cli/hsm.go`, `csr.go`, `cli.go`                                                | `Cli`, `HsmCmd`, `KeysCmd`, `CsrCmd`                                                                                                                                                                                                                                                                                                                        |
| CLI: PKI inspection                        | `cmd/xpki-tool/cli/certs.go`, `crl.go`, `ocsp.go`, `csr.go`                                  | `CertInfoCmd`, `CertValidateCmd`, `CRL*Cmd`, `OCSP*Cmd` (revocation through `certutil.CheckOCSP`, `CheckCRL`, `FetchCRL`)                                                                                                                                                                                                                                     |

## Package cryptoprov

Provider-agnostic key abstraction: `Provider` (generate/lookup/export keys +
`Manufacturer`/`Model`, and `Type`/`Region`, which describe the backend), `KeyManager` (list keys by page and filter, key info
by field mask, destroy), `TokenManager` (the tokens of a PKCS#11 module), the
key management types and listing helpers, the `Crypto` registry keyed by
manufacturer and model, which also lists its providers, the process-global
loader registry, token config loading, PKCS#11 URI parsing, PEM/DER key
parsing, TLS key-pair loading and AES-GCM helpers.

### Files

| File          | Role                                                                                                                                                                                                                                                                                                   |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `provider.go` | Interfaces (`Provider`, `KeyGenerator`, `KeyManager`, `TokenManager`), `ProviderType` and its constants, `RegionLocal`, `Crypto` (`New`, `Add`, `ByManufacturer`, `Providers`, `Default`; `AddWithID`, `ByID`, `IDs`, `Remove`), `ErrNilProvider`, `ErrDuplicateProvider`, `ErrProviderNotFound`, `ErrProviderMismatch`, `isNil` (nil or typed nil) |
| `tokens.go`   | `TokenSelector` (serial and label, both when both are set; empty is the current token), `SelectTokens` (a non-`TokenManager` is one current token), `SelectedToken`, `ErrTokenNotFound` (marked on the error that names the selector) |
| `keys.go`     | `KeyInfo`, `TokenInfo`, `KeyUsage`, `KeyState`, `KeyFields`, `KeyFilter`, `ListKeysRequest`/`ListKeysResponse`, `GenerateKeyRequest`, `PageCursor` with `NewPageToken`/`ParsePageToken`, `PageKeys`, `AllKeys`, `ECDSACurve`, the `KeyInfo.Meta` names `MetaExtractable`, `MetaSensitive`, `MetaAlwaysSensitive`, `MetaNeverExtractable`, the sentinels `ErrKeyNotFound`, `ErrNotSupported`, `ErrInvalidPageToken` |
| `errors.go`   | `MarkError`: a backend error with a sentinel as a second identity; `PKCS11Error`: the answer of a PKCS#11 module, without cgo                                                                                                                                                                                                                                      |
| `registry.go` | `Registry`: the loaders by manufacturer name, both maps under one `sync.RWMutex`, not held while a loader runs; `NewRegistry` (a copy of the registry of the process), the zero value is empty |
| `loader.go`   | `processRegistry`, which these functions work on: `Register` (a taken name is a wrapped `ErrDuplicateProvider`, a nil loader an error), `Unregister`, `Registered`, `LoadProvider`, `LoadProviderFromConfig` (no file; a nil or typed nil config is an error), `RegisterWithCredentials` and `LoadProviderWithCredentials` (`Unregister` removes both loaders), `Load` (closes loaded providers on error); `ErrProviderExcluded`, the cause of a stub loader's error                                                          |
| `credentials.go` | `Credentials`, `AWSCredentials`, `GCPCredentials` (`Validate`; `String`/`Format` redact, JSON and YAML do not), `ErrInvalidCredentials` |
| `credentials_decode.go` | Strict `UnmarshalJSON`/`UnmarshalYAML` of the three types: an unknown, repeated, empty or null field is `ErrInvalidCredentials` (names from the `json` tags, which must equal the `yaml` ones) |
| `config.go`   | `TokenConfig` interface, JSON/YAML/TOML struct, `LoadTokenConfig` (`configloader.Unmarshal`) with `file:` PIN resolution (absolute, cwd, config dir), `ParseTokenConfig` (content through `internal/configfile`; a `file:` PIN and a config without a known field are errors)                                                                                                                                                                                   |
| `uri.go`      | RFC 7512 parser (`parsePKCS11URI`), `ParseTokenURI`, `ParsePrivateKeyURI`, `pin-value` redaction                                                                                                                                                                                                       |
| `utils.go`    | `Crypto.LoadPrivateKey` (PEM or `pkcs11:` URI), `ParsePrivateKeyPEM*`, `ParsePrivateKeyDER`, `LoadTLSKeyPair`, `TLSKeyPair`                                                                                                                                                                            |
| `signer.go`   | `NewSignerFromFromFile`, `NewSignerFromPEM`                                                                                                                                                                                                                                                            |
| `sign.go`     | `ContextSigner`, `ContextDecrypter`, `SignContext`, `DecryptContext`, `BindContext` (wrappers of `internal/signctx`)                                                                                                                                                                                   |
| `mldsa.go`    | ML-DSA (FIPS 204): `MLDSAParameters` (44/65/87), the signer contract `MLDSASignerOptions`, `MLDSAMu` (Algorithm 7), `MetaParameterSet`                                                                                                                                                                 |
| `gcm.go`      | `GcmEncrypt`/`GcmDecrypt` (a blob is the 12-byte nonce, the ciphertext and the 16-byte tag; `internal/aesgcm`, so they work under `GODEBUG=fips140=only`; `TestGcmFIPS140Only` re-executes the test binary in that mode)                                                                                                                                                                                                                                                             |

### Invariants

- Providers self-register in `init()`: `crypto11`→`SoftHSM`, `awskmscrypto`→`AWSKMS`,
  `gcpkmscrypto`→`GCPKMS`, `inmemcrypto`→`inmem`. `testprov` does not. Blank-import
  the provider packages before `Load` (or use
  [`cryptoprov/loader`](#package-cryptoprovloader), which imports them). The first three register a stub
  instead when the build leaves them out; see
  [Providers of a build](#providers-of-a-build). `Register` of a name that
  has a loader keeps that loader and returns a wrapped `ErrDuplicateProvider`
  (`already registered: <name>: duplicate provider`); a nil loader for a free
  name is an error (`nil provider loader: <name>`) and registers nothing.
- The package functions work on the registry of the process. A `Registry` of
  `NewRegistry` is a copy at that moment, with the loaders for credentials:
  neither sees a later change of the other. It is for vendor names and tests,
  not for customers, whose providers differ in credentials and not in loaders.
  `NewRegistry` in a package-level variable or an `init()` may run before the
  provider packages register. A loader may use its registry (no lock is held).
  `registry_test.go` covers it, with a race test of two registries and the process.
- `LoadProviderWithCredentials(cfg, creds)` (v2.1,
  [design/credentials.md](./design/credentials.md)) fails closed: nil, empty,
  incomplete or foreign credentials are `ErrInvalidCredentials`, a registered
  provider without a `CredentialsLoader` (`crypto11`, `inmemcrypto`) is
  `ErrNotSupported`, a stub is `ErrProviderExcluded`, and the
  `ProviderLoader` is never called instead. No request is made at load.
  Decoding `Credentials` is strict, because a dropped field can leave valid
  credentials of another identity.
  `RegisterWithCredentials` refuses a nil loader and a name without a
  `ProviderLoader`.
- Config location `""` or `"inmem"` maps to manufacturer `inmem`; `.json`
  selects JSON, `.toml` TOML, otherwise YAML (regardless of case). JSON keys: `Manufacturer, Model, Path, TokenSerial,
TokenLabel, Pin, Attributes`; YAML and TOML keys are
  snake_case. A file without any key is an error, unknown keys are not. Values are not expanded
  (`${X}`, `env://`, `secret://`); only a `file:` PIN is resolved.
  `crypto11.LoadTokenConfig` is the same function, but for its type.
- Configuration files: `cryptoprov` (token configs), `jwt` and
  `jwt/oauth2client` load through `effective-security/x/configloader`, which
  imports the archived `gopkg.in/yaml.v3` (an indirect dependency).
  `authority`, `csr`, `cryptoprov/loader` and `cryptoprov.ParseTokenConfig`
  decode content in memory, or strictly, which it can not: they use
  [`internal/configfile`](#package-internalconfigfile).
- `Provider` does not embed `KeyManager`, `TokenManager` or `Close`;
  type-assert when needed. Every provider of this module is a `KeyManager`;
  only `crypto11` is a `TokenManager`.
- `Provider.Type` and `Provider.Region` (v2.1) describe the backend and are
  part of the interface, so every implementation has them. They make no
  request and are constant for the life of the provider. `Type` is a
  `ProviderType`, an open string type: `pkcs11` (`crypto11`), `aws`
  (`awskmscrypto`), `gcp` (`gcpkmscrypto`), `inmem` (`inmemcrypto`,
  `testprov`); a provider of another module may return its own value. It is
  what `Manufacturer` is not: a name the token config chooses (`crypto11`
  can be registered under any manufacturer). `Region` is the AWS Region of
  the client (the `Region` attribute, else what the SDK chain resolved), the
  location of the GCP key ring (`us-east1`, `us`, `global`: the `locations`
  segment of the `Keyring` attribute), and `RegionLocal` (`local`) for
  `crypto11` and the in-memory providers. It is empty only for a cloud
  provider whose configuration names no region: an AWS provider with neither
  the attribute nor an SDK region, a GCP `Keyring` that is not
  `projects/P/locations/L/keyRings/R` (the attribute is not validated).
- The v2 contract ([design/keymanager.md](./design/keymanager.md)): every
  method takes `ctx`. `GenerateKey(ctx, *GenerateKeyRequest)` creates every
  key (`Type` is `certutil.KeyTypeRSA/ECDSA/MLDSA`, `Size` the bits, the curve
  size or the ML-DSA parameter set, `Usage` zero means `KeyUsageSign`, `Tags`);
  providers call `GenerateKeyRequest.Validate` first, and a valid request the
  backend cannot serve is a wrapped `ErrNotSupported`. `MLDSAParameters` and
  `MLDSASize` convert between the parameter set number and `mldsa.Parameters`,
  `ECDSACurve` returns the curve of a size.
- Listing rules: `ListKeys` returns at most `PageSize` keys (default
  `DefaultPageSize` where the backend has no page of its own, never more than
  `MaxPageSize`); a page may be short or empty and still have a
  `NextPageToken`; the listing ends when it is empty (`AllKeys` hides the
  loop and rejects a token that does not advance). A page token is opaque,
  unauthenticated, and bound by a hash to `Filter` and `Fields`
  (`internal/pagetoken`; the page size is not bound): another request or a
  malformed token is a wrapped `ErrInvalidPageToken`. `KeyFieldPublicKey` in a
  listing is an error: a public key is fetched by `KeyInfo` only. A filter
  condition a provider cannot evaluate is `ErrNotSupported`, never an empty
  result; there is no default state filter. `KeyFilter.Match` evaluates a
  filter on a filled `KeyInfo` and `KeyFilter.Fields` names the groups it
  reads; `PageKeys` answers a request from a complete in-memory list with an
  offset token.
- Errors: `ErrKeyNotFound` is in the chain of the error `GetKey`, `KeyInfo`,
  `DestroyKey` (and `ExportKey` where it reads the backend) return for a
  missing key. A provider that keeps the backend error uses `MarkError`, which
  satisfies the standard `errors.Is` (a `cockroachdb/errors.Mark` does not)
  while `errors.As` still finds the service error.
- The answer of a PKCS#11 module is a `PKCS11Error` in the chain: the code and
  its `CKR_` name. The interface is here so that a caller compiles without cgo.
  `crypto11` implements it; no other provider does.
- ML-DSA signer contract (D4, `MLDSASignerOptions`): every ML-DSA signer of
  the module signs the **message** with nil options, a zero `HashFunc`
  (`x509.CreateCertificate` passes `crypto.Hash(0)`) or `*mldsa.Options`
  (context ≤ 255 bytes), signs a 64-byte μ with `crypto.MLDSAMu`
  (`MLDSAMuSize`), and rejects every digest hash with `ML-DSA signs a
  message, not a digest`. A typed nil `*mldsa.Options` counts as nil; a
  nil pointer of another options type is rejected with that error. KMS
  signers compute μ locally with `MLDSAMu` (tr ‖ 0x00 ‖ len(ctx) ‖ ctx ‖ M)
  and use the external-μ operation, so the message never leaves the
  process. ML-DSA signatures are hedged (D6). `KeyInfo.Type` is `ML-DSA`
  and `Meta[MetaParameterSet]` the parameter set name (D3).
- Key URI (RFC 7512, `uri.go`): `pkcs11:` then path attributes
  `manufacturer`, `model`, `serial`, `token`, `id`, `type` separated by `;`,
  then `?` and the query attributes `module-name`, `module-path` (overrides
  `module-name`, must be absolute), `pin-value` and `pin-source` (`file:`
  URIs only, content trimmed) separated by `&`. Values are percent-decoded
  with `+` kept literal, attribute names are case-sensitive, unknown and
  vendor attributes and empty segments (a trailing or doubled separator)
  are ignored, and the URI is trimmed of surrounding whitespace. The four
  query attributes are also accepted in the path (the
  form this package accepted before), but not in both places. A duplicate
  attribute, `pin-source` together with `pin-value` (RFC 7512 §2.4, by
  presence, even when one is empty), a
  relative `module-path`, a bad percent escape or a malformed segment is a
  wrapped `ErrInvalidURI`; `ParsePrivateKeyURI` requires `type=private`,
  `serial` and `id` (`ErrInvalidPrivateKeyURI`; `id` may be binary).
  Manufacturer and model are always trimmed of spaces and NULs. Error
  messages quote the URI with every `pin-value` redacted per component (a
  path value ends at `;`, a query value at `&`, and a quoted segment is
  redacted whole); an unreadable
  `pin-source` file keeps its `*fs.PathError` in the chain (`uriError`
  unwraps to both `ErrInvalidURI` and the cause) (XPKI-027, fixed).
- `ExportKey` percent-encodes the values of a key URI with `EscapeURIValue`
  (XPKI-137, fixed): letters, digits and `-._~:[]@!$'()*+,=&/` stay, "/" because
  applications store the URIs of KMS keys. The `CKA_ID` of a `crypto11` key is
  binary and is not trimmed (XPKI-139, fixed).
- `trimTokenField` removes the padding of a manufacturer and a model (white space,
  NULs at the end) and is idempotent. `ParsePrivateKeyURI`, `providerKey`
  (`newProviderKey`: `Add`, `New`, `ByManufacturer`) and `LoadPrivateKeyFrom` all
  use it, so names that differ only in padding are one provider (XPKI-140, fixed).
- `Crypto` is safe for concurrent use (XPKI-016): `Add`, `AddWithID` and
  `Remove` are serialized by a mutex and publish a new `providerSet` (the
  `providerKey{manufacturer, model}` map, the providers in the order of
  `Add`, and the `byID` map) through an `atomic.Pointer`; `ByManufacturer`,
  `ByID` and `Providers` do not lock. The default provider's key is memoized in `New` and checked
  first; the default is never in the set. The zero value works (no default).
- `Crypto.Providers` (v2.1) returns the default provider first, then the
  others in the order they were added (for `Load`, the order of the
  configs), each once, in a new slice. It is a snapshot: a provider added
  meanwhile is in that result or in the next.
- A provider of `Crypto.AddWithID` (v2.1) is found by `ByID` only, never by
  `ByManufacturer`, `LoadPrivateKey` or `Providers`; its names may be those of
  other providers. One instance is in a `Crypto` either with one ID or without
  one, otherwise it is `ErrDuplicateProvider`; a value that is not comparable can
  not be recognized, so it gets no ID (XPKI-138, fixed). `Remove` returns the
  provider and does not close it. The ID authorizes nobody.
- `LoadPrivateKeyFrom` compares the manufacturer and the model of the URI with
  those of the given provider (both trimmed) before `GetKey`; a difference is
  `ErrProviderMismatch`. What is not a `pkcs11:` URI is refused without quoting
  it, since it may be a PEM key.
- Duplicates: re-adding the same instance, including the default, is a
  no-op when its dynamic value is comparable (pointers; every provider in
  this module). Instances are compared with `reflect`, never panicking; a
  non-comparable value (a struct holding a map/slice/func) can not be
  matched, so re-adding it is `ErrDuplicateProvider`. A different instance with a registered or the default key returns wrapped
  `ErrDuplicateProvider`, so `Load` fails when two configs share
  manufacturer and model. `New(nil, …)`, a nil entry in `New`'s list and
  `Add(nil)` return wrapped `ErrNilProvider`; typed nils (nil pointer, map,
  func, …) count as nil (XPKI-026). Sentinels are wrapped with
  `errors.Wrap(f)`, so stdlib and cockroachdb `errors.Is` both match.
- `Load` does not add the default provider to the map (`ByManufacturer`
  checks the default first), so a non-comparable default loads (XPKI-113).
  It closes the providers it already loaded (those with `Close() error`)
  when it returns an error.
- `file:` PIN content has trailing `\r`/`\n` stripped; other whitespace is part of the PIN.
  The name of the file is never logged and in no error (`readPINFile` drops the
  `*fs.PathError` and keeps its cause): the error names the token configuration.
- `ParsePrivateKeyDER` accepts PKCS#8 (RSA, ECDSA, Ed25519, ML-DSA in the
  RFC 9881 seed form only; the seed-and-expanded form fails with the x509
  error), PKCS#1 and SEC1; the parse error from each attempt is preserved
  (`errors.Join`) under `failed to parse key`.
- `TLSKeyPair`/`LoadTLSKeyPair` set `Certificate.Leaf` and return an error
  when the private key's public half does not `Equal` the leaf's public key.
- `LoadPrivateKey`, `NewSignerFromPEM`, `NewSignerFromFromFile`,
  `LoadTLSKeyPair` and `TLSKeyPair` take `ctx` (v2): it reaches
  `Provider.GetKey` when the key is a `pkcs11:` URI and is not used for a PEM
  key. The loaders (`Load`, `LoadProvider`, `ProviderLoader`) have no context.
- Signing path (v2, roadmap item 1): every key handle of a provider of this
  module is a `ContextSigner` (`SignContext`), and an RSA key of `crypto11`,
  `inmemcrypto` and `testprov` a `ContextDecrypter`; `Sign`/`Decrypt` are the
  context variants with `context.Background()`, so a plain `Sign` (a TLS
  handshake, third-party code) is unbounded as before. `SignContext` and
  `DecryptContext` use the context variant when the key has one and
  otherwise check `ctx` before calling the plain method. `BindContext`
  returns a signer whose `Sign` is `SignContext(ctx, signer, …)`, for an API
  that only calls `Sign` (`x509.CreateCertificate`,
  `CreateCertificateRequest`, `ocsp.CreateResponse`); it keeps `SignMessage`
  of a `crypto.MessageSigner` that is not a `ContextSigner` (`SignMessage`
  takes no context, so `crypto.SignMessage` of a bound `ContextSigner` goes
  through the bound `Sign`) and hides every other method, so callers bind
  at the call and keep the key for type checks (`csr.SignatureAlgorithmer`).
  The implementation is `internal/signctx`, which `certutil` (below
  `cryptoprov` in the import graph) uses directly; the interfaces of both
  packages have the same method sets.
- Errors are `cockroachdb/errors`; sentinels `ErrInvalidURI`, `ErrInvalidPrivateKeyURI`.

### Providers of a build

A build with no tag has every provider its source imports, as before. A
build tag, and for `crypto11` also a build without cgo, replaces one provider
package by a stub that imports no SDK (v2.0, roadmap 14.1 to 14.3; the
reasons are in
[design/cryptoprov.md](./design/cryptoprov.md#provider-selection-at-build-time)).

| Package                   | Left out by                               | `//go:build` of its files     | Stub files                                                         | The stub exports            |
| ------------------------- | ----------------------------------------- | ----------------------------- | ------------------------------------------------------------------ | --------------------------- |
| `crypto11`                | `xpki_without_pkcs11`, or `CGO_ENABLED=0` | `cgo && !xpki_without_pkcs11` | `excluded.go`, `excluded_tag.go`, `excluded_nocgo.go` (the reason) | `ProviderName`, `ExcludedReason`, `LoadProvider`, `ListModuleTokens` |
| `cryptoprov/awskmscrypto` | `xpki_without_aws`                        | `!xpki_without_aws`           | `excluded.go`                                                      | `ProviderName`, `ExcludedReason`, `KmsLoader`, `KmsCredentialsLoader` |
| `cryptoprov/gcpkmscrypto` | `xpki_without_gcp`                        | `!xpki_without_gcp`           | `excluded.go`                                                      | `ProviderName`, `ExcludedReason`, `KmsLoader`, `KmsCredentialsLoader` |

- Every `.go` file of the three packages, tests included, has the constraint
  of the table (`module_dl_unix.go` and `module_dl_other.go` add `unix` and
  `!unix` to it). The exceptions are `doc.go` and `name.go`, which every
  build compiles: `name.go` holds the manufacturer name (`ProviderName`)
  and `ExcludedReason`, which returns the `excludedReason` constant: the
  reason of the stub, or `""` from `included.go`, which has the package
  constraint. A new file in one of these packages needs the constraint, or
  `make lint` fails (`check-provider-deps`).
- `loader.Providers` (`cryptoprov/loader/build.go`) reads `ExcludedReason`
  of the three packages, so an application learns which providers its
  binary has without loading a configuration; `inmem` is always built.
- The stub registers its loader for the same manufacturer name from
  `init()`, so `Registered` lists the name, and the loader returns
  `errors.Wrapf(cryptoprov.ErrProviderExcluded, "%s: %s", manufacturer, reason)`.
  For AWS the text is
  `AWSKMS: build tag xpki_without_aws: provider is excluded from this build`.
  The reason of `crypto11` is `build tag xpki_without_pkcs11`, or
  `built without cgo` when only cgo is missing, and its manufacturer is the
  one of the token config, since an application may register
  `crypto11.LoadProvider` for other names. `LoadProvider` and `Load` return
  the error unchanged; test it with
  `errors.Is(err, cryptoprov.ErrProviderExcluded)`.
- Nothing else of a provider package exists in a build without it: code
  that names `crypto11.PKCS11Lib` or `awskmscrypto.Init` does not compile
  there. In this module only tests do, so a test that needs a provider is
  in a file with that provider's constraint (`*_pkcs11_test.go`,
  `*_kms_test.go`; see the test layouts), and the stub tests
  (`excluded_test.go`) have the opposite one.
- `inmemcrypto` and `testprov` have no tag. `cmd/hsm-tool` and
  `cryptoprov/loader` import the three packages and need no change: a default build has every provider, and a
  reduced one (`make build BUILD_FLAGS="-tags xpki_without_gcp"`, or
  `CGO_ENABLED=0`) fails with the error above when a configuration names
  the missing provider.
- The tags do not change `go.mod`: `go mod tidy` reads constrained files
  too. Taking the SDKs out of the module graph is roadmap 14.4 and 14.5,
  which are not approved.
- Checks: `make test-tags` runs `go vet` with each tag, the tests with the
  three tags, then vet and the tests with `CGO_ENABLED=0`, and needs no
  fixture. `scripts/check-provider-deps.sh` (`make check-provider-deps`,
  part of `make lint`) reads the package graph with `go list`: no package
  other than the three providers, `cryptoprov/loader` and `cmd/hsm-tool` depends on a provider
  package or on an SDK, and no package or test of a reduced build depends
  on the SDK that build leaves out. A `go list` that fails or lists nothing
  fails the check, so a graph that could not be read never counts as a
  graph without the SDK. `google.golang.org/protobuf` is not counted as the
  GCP SDK: `x/enum`, behind `x/values` and `x/ctl`, imports it.

### Test layout

Only `Test_LoadConfig`, `Test_Load`, `Test_P11` and `Test_LoadSigner_P11`
need SoftHSM at `testenv.SoftHSMConfig`, `~/.xpki/softhsm_unittest.json` (`make hsmconfig`); they
call `requireSoftHSM` (`testenv.RequireSoftHSM`, XPKI-100), and
`loadP11Provider` closes the library at cleanup. The last three use
`crypto11`, so `loader_test.go` and `provider_pkcs11_test.go` have its
constraint (`cgo && !xpki_without_pkcs11`). Everything else is
fixture-free with `inmemcrypto`/`testprov`. `crypto_test.go` covers the
`Crypto` nil/duplicate contract and the `Providers` listing (order, no
duplicate, a copy), and registers a throwaway loader
(`cryptoprov-test-closer`, unregistered at cleanup) for `LoadProvider` and
`Load` close-on-error tests; no test unregisters a built-in loader.
`TestLoad_ExcludedProvider` registers a loader that fails as a stub does and
asserts that `LoadProvider` and `Load` return its error unchanged and close
what they had loaded. `TestLoadProviderFromConfig` checks that the loader
gets the config as given (a wrapper with a typed PIN) and that a nil or
typed nil config fails without calling a loader; `credentials_test.go` covers
the validation, the redaction with every `fmt` verb, the strict decoding of JSON
and YAML records, `ParseTokenConfig`, and
`LoadProviderWithCredentials` with a throwaway loader (also concurrently, run
with `-race`); `tokens_test.go` covers
`TokenSelector.Match` and `SelectTokens` on a fake `TokenManager` and on a
single-token provider. `TestRegistered` (`provider_test.go`) expects the four
manufacturer names in every build, since a stub registers too.
`TestLoad_KMSProviders` (`provider_kms_test.go`, built with neither
`xpki_without_aws` nor `xpki_without_gcp`) loads the self-registered AWS (lazy client) and GCP
(stubbed `KmsClientFactory`, restored at cleanup) loaders without KMS
(XPKI-099), and asserts the listing of the three with their types and
regions. `crypto_concurrency_test.go` has the Add/lookup/listing race test and
`BenchmarkByManufacturer`/`BenchmarkByManufacturerWithAdd`.
`provider_id_test.go` has the providers with an ID, with a race test, and
`LoadPrivateKeyFrom`. `mldsa_test.go`
tables the parameter sets and the signer-option contract and proves μ
against the standard library (a signature over the local μ verifies the
message, with and without a context). `keys_test.go` covers the key
management types without a provider: usage and state parsing, the field
mask, `KeyFilter.Match`/`Fields`, request validation, `PageKeys` and its
tokens, `AllKeys` over a paged fake (empty middle page, a token that does not
advance, an error after a page, cancellation), `GenerateKeyRequest.Validate`
and `MarkError` with both `errors.Is`. `errors_test.go` finds a `PKCS11Error`
without a provider, and `config_pin_test.go` checks that the name of a PIN file is
not logged and in no error (not parallel: global log formatter). `testdata/`
holds `inmem_testprov.{json,yaml}`, `inmem_pin.txt`, `test-{cert,key}.pem`.

## Package cryptoprov/loader

Loads the providers of an application from one configuration file: the
code each application repeated (blank imports of the providers,
`cryptoprov.Register(name, crypto11.LoadProvider)` for each PKCS#11 vendor,
`cryptoprov.Load`).

| File        | Role                                                                                                                                                      |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `loader.go` | `CryptoConfig`, `LoadConfig` (JSON/YAML/TOML, strict, locations relative to the file), `FromConfig`, `Load`, `RegisterPKCS11`, `FromConfigWith`, `RegisterPKCS11With`, `resolveLocation`, `notPKCS11` |
| `build.go`  | `Providers` (a new slice per call: `pkcs11`, `aws`, `gcp`, `inmem`), `ProviderBuild` (`Type`, `Manufacturer`, `Excluded`, `Built`) |
| `doc.go`    | Package comment with a YAML sample and the call                                                                                                           |

Invariants:

- It imports `crypto11`, `awskmscrypto`, `gcpkmscrypto` and `inmemcrypto`,
  so an application needs no blank import, and it is the only library
  package allowed to (`SDK_USERS` in `scripts/check-provider-deps.sh`).
  A reduced build compiles it with the stubs; a token of the provider the
  build leaves out fails with `cryptoprov.ErrProviderExcluded`.
- Config keys (JSON, YAML and TOML): `default`, `providers`,
  `pkcs11_manufacturers`. The extension selects the format as for a
  token config. Decoding is strict (`configfile.UnmarshalStrict`): an unknown
  key, an empty file, a second YAML document and data after the JSON value
  are errors.
- `LoadConfig` resolves a relative `default` or `providers` location
  against the directory of the config file; `""` and `"inmem"` (the
  in-memory provider) and absolute paths are kept. `FromConfig` uses the
  locations as given (relative to the working directory).
- `RegisterPKCS11` validates every name first (empty, or `AWSKMS`,
  `GCPKMS`, `inmem` is an error and registers nothing), then registers
  `crypto11.LoadProvider`; a name that already has a loader (`SoftHSM`
  always) keeps it (`errors.Is(err, cryptoprov.ErrDuplicateProvider)` is
  skipped), so the call is idempotent and safe from several goroutines.
  Registrations are process-global and stay when the load fails.
  `RegisterPKCS11With` and `FromConfigWith` do the same in a
  `*cryptoprov.Registry` of the caller (nil is an error) and leave the process
  as it is; `loader_registry_test.go` checks that.
- `FromConfig` registers, then calls `cryptoprov.Load`, which closes what it
  loaded on error; `Load` wraps an error of `FromConfig` with
  `unable to load crypto providers of <file>`. A nil config is an error.
- No context, as for `cryptoprov.Load`: an AWS client is created lazily,
  while a PKCS#11 module is opened and logged in to during the load.

Test layout: `loader_test.go` is fixture-free and in every build (config
parsing and a table of locations, decode errors, in-memory loads, load
errors, `RegisterPKCS11` validation and idempotence, a concurrent
registration race test); tests register names `xpki-loader-test-*` and
unregister them; its `TestProviders` checks `Providers` in every build (a
provider that is not built fails to load with its `Excluded` reason), and
`loader_full_test.go` (the three provider constraints) that a full build
has them all. `loader_kms_test.go` (`!xpki_without_aws`) loads
`testdata/providers.{json,yaml}` (two AWS configs relative to the file,
`SoftHSM` listed and skipped) and asserts model, type and region without a
request; then, gated by `testenv.RequireTCP`, it lists one key page on each
local-kms container. `loader_pkcs11_test.go` (`cgo && !xpki_without_pkcs11`,
`TestLoad_SoftHSM`, gated by `testenv.RequireSoftHSM`) writes the token
config of the fixture under a vendor name of its own into `t.TempDir()`,
next to a config that lists that vendor in `pkcs11_manufacturers`, the
fixture's own config by absolute path, and `inmem`. It asserts that the
vendor has no loader before the load, the listing (two `pkcs11` providers
and the in-memory one), and that both PKCS#11 providers are logged in to
the fixture token (`ListTokens`, `Current`).
`loader_pkcs11_excluded_test.go` (`!cgo || xpki_without_pkcs11`) and
`loader_aws_excluded_test.go` (`xpki_without_aws`) assert
`ErrProviderExcluded` in the reduced builds (`make test-tags`).
`testdata/` holds `providers.{json,yaml,toml}` and `aws-local-kms{1,2}.yaml`
(models and endpoints `14555` and `14556`).

## Package internal/configfile

`configfile.go`: the formats of a configuration, for what
`x/configloader` does not do: content that is in memory (`Unmarshal`, with
the rules and errors of `configloader.Unmarshal`) and strict decoding
(`UnmarshalStrict`: an unknown key, no content, a second YAML document with
content or data after the JSON value is an error that names the `kind` of
the content). The format is the extension of the name, regardless of case:
`.json`, `.toml`, any other YAML. TOML is decoded to a tree and goes through
YAML, so `yaml` tags and `UnmarshalYAML` methods apply; the errors of that
YAML lose their line numbers, which are not those of the file (a syntax error
keeps its line and column). Used by `authority`, `csr` and
`cryptoprov/loader`. Tests: `configfile_test.go` compares the three formats
with each other and with `configloader`.

`expand.go`: `Expand` returns a content with each `${NAME}` in a value replaced
from a lookup such as `os.LookupEnv`, before it is decoded. Invariants: the
document is parsed first and a value is written back quoted, so a variable
cannot add a key (`FuzzExpand`); the text of a decimal integer, `true` or
`false` is written bare, so it fits a number or a bool (YAML and TOML give a
text field its text; JSON looks at the type of the field, for the content of an
extension at the type `oid` registers for its id, and a type that decodes
itself, such as `oid.TLSFeature`, gets text); a name that is not set, a `${` that is no
variable, and a value with a control character, invalid UTF-8 or a `${` are
errors, which never have the value; YAML and JSON are edited in place and keep
their lines, TOML with a variable is marshaled again; keys and comments are left
alone, and a content without a variable is returned as it is. A YAML value with
a variable is on one line, without a tag or an anchor. It is not
`configloader.Expander`, which gives an empty string for a name that is not set
and reads `file://` and `secret://`.

## Package internal/pagetoken

`pagetoken.go`: a page token is the base64url of a JSON envelope (version,
binding, payload). `Binding(v)` is the first 8 bytes of the SHA-256 of the
JSON of `v`, which must marshal deterministically; `Encode(binding, payload)`
and `Decode(binding, token, &payload)`. `Decode` fails with a wrapped
`ErrInvalid` for a token that is not base64url or JSON, has another version,
another binding or another payload shape, or is longer than `MaxTokenSize`
(8 KiB). Tokens are neither secret nor authenticated. `cryptoprov` wraps it
(`NewPageToken`, `ParsePageToken`) and maps `ErrInvalid` to
`ErrInvalidPageToken`; providers do not import it.

## Package internal/aesgcm

`aesgcm.go`: `New(key)` returns a `GCM` whose `Seal` and `Open` write and read
`nonce(12) || ciphertext || tag(16)` (`NonceSize`, `TagSize`), the blob of
`cryptoprov.GcmEncrypt` and `dataprotection.NewSymmetric`. It uses
`cipher.NewGCMWithRandomNonce`, because `cipher.NewGCM` is refused under
`GODEBUG=fips140=only`, and `cipher.NewGCM` with a nonce from `crypto/rand` in a
build with `GOEXPERIMENT=boringcrypto`, whose AES the first one refuses. The
tests run both in every build; CI does not build with BoringCrypto.

## Package internal/signctx

`signctx.go`: `Signer` and `Decrypter` (the method sets of
`cryptoprov.ContextSigner` and `ContextDecrypter`), `Sign`, `Decrypt` and
`Bind`, which `cryptoprov.SignContext`, `DecryptContext` and `BindContext`
wrap. It exists so that `certutil.CreateOCSPResponse` can take a context
without importing `cryptoprov`, which imports `certutil`. An ended context
fails with an error that wraps `ctx.Err()` before a plain signer is called;
the bound signer of `Bind` stores the context and must not outlive it.
`signctx_test.go` covers it completely.

## Package internal/provtest

`testsuite.go` (excluded from coverage by its name): the conformance suite
of the key management contract, a `testify/suite` started with
`provtest.Run(t, Config)`. `Config.New` returns the provider; `Type` and
`Region` are what it must return from `Type` and `Region`
(`TestDescription`; `Type` is required); `Tags`,
`Encrypt`, `MLDSA`, `DestroyRemoves` declare what the backend can do (what it
cannot is asserted as `ErrNotSupported`, not skipped); `ListedID` maps a
signer's key ID to its listing ID (GCP lists the key and identifies a signer
by its version); `PagingByLabel` makes the paging test give its keys one
label and list by that exact label, for a store other tests change while the
suite runs (the SoftHSM token, whose page token is an offset in the search
order). The suite generates keys with a random label prefix, runs
`TestDescription`, `TestPaging`, `TestFilters`, `TestFields`, `TestPageToken`,
`TestInvalidRequests`, `TestNotSupported`, `TestKeyInfo`, `TestGetKey`,
`TestKeyNotFound`, `TestCancelledContext`, `TestSignContext` (every signing
key is a `ContextSigner` that signs a certificate through `BindContext` and
fails with a cancelled context; an encryption key is a `ContextDecrypter`,
checked with OAEP SHA-1, which SoftHSM has) and `TestDestroyKey`, and destroys
its keys in `TearDownSuite`. The filter tests read one page of
`MaxPageSize`. Run by `internal/provtest` itself on `inmemcrypto` (both
paging modes), and by `testprov`, `crypto11` (SoftHSM), `awskmscrypto` (fake
KMS: alias index, `TagSearch`, `LabelSearch=scan`) and `gcpkmscrypto`
(in-process KMS).

## Package crypto11

PKCS#11 wrapper over `github.com/miekg/pkcs11` exposing HSM-resident RSA,
ECDSA and (PKCS#11 v3.2) ML-DSA keys as `crypto.Signer`/`crypto.Decrypter`, with a per-slot session pool,
key generation/lookup/destroy, token enumeration and HSM randomness. Requires a
C toolchain (cgo) and dlopens the module named in the config. A build with
`xpki_without_pkcs11` or without cgo compiles the stub of
[Providers of a build](#providers-of-a-build) instead: `ProviderName`,
`ExcludedReason`, `LoadProvider` and `ListModuleTokens`, which fail with
`cryptoprov.ErrProviderExcluded`.

### Files

| File                                      | Role                                                                                                                                                                                                                                                                                                                                                           |
| ----------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `doc.go`                                  | Package comment                                                                                                                                                                                                                                                                                                                                                |
| `name.go`                                 | `ProviderName` (`SoftHSM`), `ExcludedReason`, compiled in every build                                                                                                                                                                                                                                                                                          |
| `included.go`                             | `excludedReason = ""` in a build with the provider                                                                                                                                                                                                                                                                                                             |
| `excluded.go`, `excluded_*.go`            | The stub (`!cgo \|\| xpki_without_pkcs11`): `init()` registration, a `LoadProvider` that returns `cryptoprov.ErrProviderExcluded` with the manufacturer of the config, and a `ListModuleTokens` that returns it with the module path; `excludedReason` is `build tag xpki_without_pkcs11` in `excluded_tag.go` and `built without cgo` in `excluded_nocgo.go` |
| `crypto11.go`                             | Sentinel errors (`errClosed` after Close), `PKCS11Lib`, `PKCS11Object`, `PKCS11PrivateKey`, `Close() error`                                                                                                                                                                                                                                                    |
| `config.go`                               | `TokenConfig`, `Init` (module ref, `selectToken` by every configured serial/label, login session, unwind on error), `Option`/`WithMaxSessions`, `ConfigureFromFile`, `LoadTokenConfig`                                                                                                                                                                         |
| `module.go`                               | Process-wide module registry matched by loader handle, else `moduleID`, with the logins to its tokens: `openModule`, `module.release` (last ref finalizes and unloads)                                                                                                                                                                                                                        |
| `module_dl_unix.go`, `module_dl_other.go` | `loadedHandle` (cgo `dlopen`/`dlclose`, `-ldl` on Linux); 0 on non-unix                                                                                                                                                                                                                                                                                        |
| `errors.go`                               | `moduleAnswer`: marks an error that wraps a `pkcs11.Error` as a `cryptoprov.PKCS11Error`. `withSessionCtx` does it for every operation in a session; `Init`, `Close`, `NewSession`, `TokensInfo`, `ListModuleTokens`, the listing and the `*OnSession` methods call it themselves, and so does a new exported operation that uses `Ctx` directly |
| `sessions.go`                             | `sessionPool` (bounded per slot), `withSession`, `withSessionCtx` (the borrow waits no longer than its context), `NewSession`, lifecycle guard (`acquirePool`/`enter`/`exit`), `sessionOps` test seam                                                                                                                                                          |
| `provider.go`                             | `cryptoprov` glue: `init()` registration, `LoadProvider`, `Type` (`pkcs11`) and `Region` (`local`); the `KeyManager` (`ListKeys`, `KeyInfo`, `DestroyKey`) and `TokenManager` (`ListTokens`, `Token` returning a per-slot `tokenKeyManager`); `keySearch`/`newKeySearch` (filter to search template), `findObjectsWindow`, `keyInfoOfObject`, `readKeyDetails` (with `protectionAttributes` into `KeyInfo.Meta`), `setMeta`, the `keyAttributesRead` test hook        |
| `keys.go`                                 | `findKey`, `FindKeyPair*`, `ConvertToPublic`, `GenerateKey`, `GetKey`, `ExportKey`, `IdentifyKey`, `Identify`, `keyError` (marks `cryptoprov.ErrKeyNotFound`)                                                                                                                                                                                                  |
| `rsa.go`                                  | `PKCS11PrivateKeyRSA`: generate, `Sign` (PKCS#1 v1.5, PSS), `Decrypt` (PKCS#1 v1.5, OAEP), `Validate`                                                                                                                                                                                                                                                          |
| `ecdsa.go`                                | `PKCS11PrivateKeyECDSA`: curve table (P-224/256/384/521), generate, `Sign` (DER r,s)                                                                                                                                                                                                                                                                           |
| `mldsa.go`                                | `PKCS11PrivateKeyMLDSA` (PKCS#11 v3.2; constants declared locally since miekg/pkcs11 v1.1.2 lacks them): `GenerateMLDSAKeyPairWithLabel`/`OnSlot` (`CKM_ML_DSA_KEY_PAIR_GEN`, `CKA_PARAMETER_SET` on the public template), public key from `CKA_PARAMETER_SET` + `CKA_VALUE`, `Sign` over the message (`CKM_ML_DSA`, no parameter). Runs on the SoftHSM fixture (2.7.0) and ran against Kryoptic 1.5.4 |
| `common.go`                               | Attribute/class/type name maps, CK_ULONG codec (`ulongSize`, checked `bytesToUlong`, `keyTypeAndClass`, `UlongToBytes`), ECDSA signature DER helpers, label/ID generation on the held session                                                                                                                                                                  |
| `util.go`                                 | `CurrentSlotID`, `TokensInfo`, `ListModuleTokens` (the tokens of a module path, no login), `slotTokens`, `tokenInfos`, `destroyKeyPairOnSession`, `getPublicKeyPEM` (on a given session)                                                                                                                                                                       |
| `rand.go`                                 | `GenRandom`                                                                                                                                                                                                                                                                                                                                                    |

### Invariants

- Module ownership (XPKI-001/007): every `PKCS11Lib` on one library file
  shares one `*pkcs11.Ctx` from the `modules` registry (`modulesMu`). On unix
  a module is identified by the dynamic loader handle (`loadedHandle` in
  `module_dl_unix.go`, `dlopen(RTLD_NOLOAD)` after `pkcs11.New`), so a bare
  name found on the search path, a path, a symlink and a hardlink to one
  loaded library share it; a duplicate load only drops its extra loader
  reference. Elsewhere (`module_dl_other.go`) `moduleID` matches paths by
  `os.SameFile` and bare names by name. The first reference runs `C_Initialize`; the last `Close`
  runs `C_Finalize` and then `Destroy`. If `C_Initialize` returned
  `CKR_CRYPTOKI_ALREADY_INITIALIZED` (initialized outside this package), the
  module is shared but never finalized here. `Init` releases its reference and
  sessions on every error after the load.
- Each `PKCS11Lib` owns a login session (`Session`, opened and logged in by
  `Init` through the `sessionOps.login` seam) that keeps the token logged in
  while pooled sessions come and go; it is closed by `Close` and not counted
  in the pool limit. No `C_Logout`.
- Re-login and handle refresh (XPKI-110): `withSession` recovers two
  failures, each at most once per call (the callback runs at most three
  times). An idle pooled session whose handle is stale
  (`staleSessionErrors`: `CKR_SESSION_HANDLE_INVALID`, `CKR_SESSION_CLOSED`,
  as after a token was removed and reinserted) is discarded together with
  every other idle session of the slot (`purgeIdle`) and the callback runs
  on a new session. A logged-out login slot (the callback failed with a
  `loginSensitiveError`: `CKR_USER_NOT_LOGGED_IN`,
  `CKR_OBJECT_HANDLE_INVALID`, `CKR_KEY_HANDLE_INVALID` or `errKeyNotFound`,
  while `C_GetSessionInfo`
  reports a public session, since private objects are invisible without a
  login) triggers `relogin` (a no-op when the generation advanced) and one
  retry. When the token was logged in to during the callback, by another
  caller or another `PKCS11Lib` (`slotLogins`), such a failure costs the retry
  only, on every slot (XPKI-143). Only the slot `Init` selected is
  logged in again (`isLoginSlot`); a `CKR_USER_NOT_LOGGED_IN` from a still
  logged-in token (`CKA_ALWAYS_AUTHENTICATE` keys) or from another slot is
  returned as is. Device errors only discard the session, so the re-login
  is lazy. `relogin` is serialized by `loginMu` and guarded by the `loginGen`
  generation, so concurrent failures cost one `C_Login`: it opens a new
  session on `Slot.id`, logs in with `Config.Pin()` (no other PIN storage),
  replaces `Session` and then closes the old one (the slot never has zero
  sessions, which logs a SoftHSM token out). `CKR_USER_ALREADY_LOGGED_IN` is
  success. A PIN failure (`stickyLoginErrors`) is kept in `loginErr` and
  returned by every later operation without touching the token, so a changed
  PIN cannot lock it; a new `Init` is needed. Other login failures are
  retried by the next operation. A logout invalidates private object handles
  for good (PKCS#11 §5.7.2), so `PKCS11PrivateKeyRSA`/`PKCS11PrivateKeyECDSA`
  carry an unexported `objectRef` (class, an owned copy of the CKA_ID,
  current handle; the id is read once by the constructors, or passed when
  the key was found by id or generated) and `withKeyCtx`, used by RSA/ECDSA
  `SignContext`, RSA `DecryptContext` and `IdentifyKey`, looks the object up again by
  CKA_ID on `CKR_OBJECT_HANDLE_INVALID` or `CKR_KEY_HANDLE_INVALID` (the
  code C_Sign/C_Decrypt use, `staleKeyHandleErrors`) and runs the callback
  once more (so
  up to six runs per call with the `withSession` retries). `PKCS11Object`
  holds the handle it was found with and the `objectRef` (both unexported
  since v2); `PKCS11Object.Handle()` returns the current handle, which
  follows a refresh, and `Identify(ctx, *PKCS11Object)` uses the handle as
  given. A key
  without CKA_ID gets no `objectRef` and keeps its handle, and a lookup
  matching several objects is `errAmbiguousObject`, never a guess.
  Key generation: once `C_GenerateKeyPair` succeeded, a failure to
  read the public key or CKA_ID destroys the pair (`discardGeneratedPair`,
  best effort) and is returned wrapped by `noRetry`, which `withSession`
  returns unwrapped without running the callback again, so a retry never
  generates a second pair or duplicates a caller-supplied id; a failure of
  `C_GenerateKeyPair` itself (nothing committed) is retried like any other. `ListKeys` on the login slot checks the session state
  first and re-logs in when it is public, since a logged-out token silently
  lists no private keys. `Session` is replaced by a re-login: callers must
  not cache or close it. Callbacks passed to `withSession` must be safe to
  run again after such a failure (which leaves no PKCS#11 operation active).
- Session pools (XPKI-002/003/005): one `sessionPool` per slot, created on
  first use under `PKCS11Lib.mu`. At most `maxSessions` live sessions per slot
  (default `DefaultMaxSessions` = 1024, `WithMaxSessions`); a borrower waits
  (`sync.Cond`, no FIFO) for a returned session. Returns never block. A
  session whose callback failed with `sessionUnusable` codes
  (`CKR_SESSION_HANDLE_INVALID`, `CKR_SESSION_CLOSED`, `CKR_OPERATION_ACTIVE`,
  device/token removed or error) or panicked is closed, not reused; it keeps
  its capacity until `CloseSession` returns (a failed close releases it).
  `Init` rejects a nil `Option`.
  `withSession` callbacks must not borrow again (key-label/ID randomness uses
  the held session). Sign/Decrypt use the slot recorded on the key object
  (`PKCS11Object.Slot`), so keys found on other slots work.
- `Close() error` runs once (`closeOnce`); every call, concurrent or later,
  waits for it and returns the same result. New and queued operations get
  `errClosed`; it waits for borrowed sessions (in-flight operations) to
  return, closes all sessions of this `PKCS11Lib` (joining close errors,
  including sessions returned during `Close`), releases the module and sets
  `Ctx` to nil. Every method that touches `Ctx` goes through `withSession` or
  `enter`/`exit`, including `ExportKey` (lookup and token info in one pooled
  operation, never a nested guarded call), `ListTokens`, `Token` and the
  public caller-session methods (`FindKeyPairOnSession`,
  `Generate{RSA,ECDSA}KeyPairOnSession`), which wrap unexported versions used
  inside pooled operations. `ListKeys` keeps its own read-only session, which
  it closes before it returns, so write-protected tokens list. Direct use of the exported `Ctx` and caller
  sessions from `NewSession` are untracked; close them before `Close`, and do
  not call `Close` from inside an operation.
- Token selection (XPKI-006, `selectToken`): a token must match every
  nonempty configured field (serial AND label when both are set); empty fields
  are ignored, never matched against empty token fields. `Init` returns
  `errNoTokenSelector` before loading the module when both are empty, and
  `errTokenNotFound` when nothing matches; among several matches the first
  slot wins. `Pin` may be `file:<path>` (trailing line endings stripped,
  other whitespace kept).
- CK_ULONG attributes (XPKI-011): values are exactly `ulongSize` bytes
  (`C.sizeof_ulong`: 8 on LP64 unix, 4 on Windows/32-bit) in host byte order,
  decoded with `encoding/binary.NativeEndian`, no `unsafe`. Internal readers
  (`ListKeys`, `KeyInfo`, `FindKeyPair`/`FindKeyPairOnSession`)
  use `bytesToUlong` and return `errMalformedUlong` for any other length.
  The exported `BytesToUlong` was removed in v2.
- RSA: exponent 65537; PSS accepts `PSSSaltLengthAuto` (largest salt that
  fits, as `crypto/rsa`), `PSSSaltLengthEqualsHash` or an explicit length;
  PKCS#1 v1.5 and OAEP support SHA-1/224/256/384/512 (SoftHSM 2.6 only does
  SHA-1 OAEP; 2.7.0, the fixture, decrypted SHA-256/384/512 OAEP when probed
  on 2026-12-07, and the tests still use SHA-1 only), any other hash is
  rejected with `errUnsupportedRSAOptions`.
  `Decrypt` accepts nil, `*rsa.PKCS1v15DecryptOptions` (SessionKeyLen 0 only)
  or `*rsa.OAEPOptions`. OAEP/PSS parameters use
  `pkcs11.NewOAEPParams`/`NewPSSParams`.
- Public key export needs a separate `CKO_PUBLIC_KEY` object with the same ID/label.
- Key management (v2, [design/keymanager.md](./design/keymanager.md)):
  `PKCS11Lib` is the `cryptoprov.KeyManager` of the token it is logged in to
  and a `cryptoprov.TokenManager`: `ListTokens` marks that token `Current`,
  and `Token(slotID)` returns a manager for another slot (which sees what a
  public session sees). `ListKeys` turns the filter into the
  `C_FindObjectsInit` template (`newKeySearch`): the private key class,
  `CKA_KEY_TYPE` for one type, `CKA_LABEL` for the exact label, `CKA_SIGN`
  for the signing usage, and `CKA_DECRYPT` with `CKK_RSA` for the encryption
  usage (only an RSA key decrypts). A label prefix, several types and "either
  usage" are checked on each candidate (`keySearch.match`); with such
  conditions a call examines at most `max(page, 100)` candidates and may
  return a short page. A filter on tags is `ErrNotSupported`; every key is
  `enabled`, so states without it list nothing. The page token is the offset
  in the token's search order (`findObjectsWindow` drains `C_FindObjects` in
  batches of 100, skips the offset and finishes the search before any
  attribute is read), so a key created or destroyed between two pages can be
  repeated or missed. Attributes are read for the keys of the page only
  (`keyInfoOfObject`: ID, label, type, class; `readKeyDetails` with
  `KeyFieldMetadata` or the "either usage" filter: `CKA_SIGN`, `CKA_DECRYPT`
  and the size attribute of the type, read one by one when the token refuses
  one of them). `Usage` is what the token says, masked to signing for keys
  that are not RSA. `ctx` is checked between search batches and between keys.
  A key that another application destroys after the search found it
  (`CKR_OBJECT_HANDLE_INVALID`) is left out, and one that changes while it is
  read (`CKR_BUFFER_TOO_SMALL`) is read again, at most `maxListAttempts` (3)
  times in all; every other error fails the call. A logout makes every handle
  invalid too, so a search belongs to one login (`currentLogin`, `sameLogin`):
  the session state and the count of `slotLogins`. It is checked after the
  search and after a read of a key that is gone. When it changed, the page is
  searched again, at most 3 times in all (`errLoginChanged`). A token that is
  logged out fails the call with `CKR_USER_NOT_LOGGED_IN`. `KeyInfo` has the
  same check before it takes a key for destroyed (`objectGone`) or for one that
  the token does not have (`sameSearchLogin`), and `DestroyKey` before it
  destroys a public key alone (`privateKeysVisible`, which also refuses a token
  that needs a login and has none, XPKI-144): both return
  `CKR_USER_NOT_LOGGED_IN`, for which `withSession` runs them again. The page token
  does not count a key that is gone, since the next search does not find it. A
  page whose keys are all gone is searched again in the same call
  (`pageGoneError`), and fails when the same key is found and not readable 3
  times, or after `maxListSearches` (32) searches. A token that finds such a key
  among others can repeat a key on the next page (XPKI-133). The page token
  names its login (`tokenLogin.marker` in `PageCursor.Marker`), since the search
  order may be another one after the next login; under another login, and in
  another process, it is `ErrInvalidPageToken` (XPKI-142).
- Logins (`moduleLogins`, `slotLogins` in `sessions.go`): the logins to a token
  that changed its state are counted by slot, on the `module`, so every
  `PKCS11Lib` on it shares them. `PKCS11Lib.login` is the only way to `C_Login`;
  a login that the application makes with `PKCS11Lib.Ctx` is not counted.
  `count` waits for a `C_Login` that has started, and is read after the session
  state: then a logout shows in one of the two. The random `epoch` tells the
  counts of another process, or of the module loaded again, apart.
- `GenerateKey` sets both usage permissions of an RSA key explicitly
  (`CKA_SIGN`/`CKA_VERIFY` and `CKA_DECRYPT`/`CKA_ENCRYPT`, the one not asked
  for to false): SoftHSM defaults both to true, which made every v1 key
  report both usages. `Generate{RSA}KeyPair*` with a zero usage leaves them
  to the token. `req.Tags` is `ErrNotSupported`.
- Context (roadmap item 6): `withSessionCtx(ctx, slot, f)` bounds the wait
  for a session (`sessionPool.get(ctx)`: an `AfterFunc` broadcast wakes the
  wait, and a waiter that gives up passes on the wake-up it consumed) and
  fails before borrowing when `ctx` is done. `GenerateKey`, `GetKey`,
  `ExportKey`, `IdentifyKey`, `Identify`, `KeyInfo`, `DestroyKey`,
  `FindKeyPair*` and `Generate*KeyPair*` (not the `*OnSession` variants) take
  `ctx`, and so do `SignContext` of the RSA, ECDSA and ML-DSA keys and
  `DecryptContext` of an RSA key (v2, roadmap items 1 and 6); `Sign` and
  `Decrypt` are those with `context.Background()`, which waits at the session
  limit without a deadline. A PKCS#11 call that has started is never
  interrupted.
- `DestroyKey` returns an error that is both `errKeyNotFound` and
  `cryptoprov.ErrKeyNotFound` when neither the private nor the public object
  exists (`keyError`, also used by `GetKey`, `KeyInfo` and `ExportKey`);
  `ConvertToPublic` also accepts the wrapper returned by `GenerateKey`.
- ML-DSA (v1.1, `mldsa.go`): `KeyTypeNames[CKK_ML_DSA]` is `ML-DSA`, so
  `ListKeys`/`KeyInfo` report the type, and `readKeyDetails` reads the
  parameter set from `CKA_PARAMETER_SET` of the private key into `Size` and
  `Meta[cryptoprov.MetaParameterSet]`. `PKCS11PrivateKeyMLDSA.Sign` validates options with
  `cryptoprov.MLDSASignerOptions`, then signs the message with `CKM_ML_DSA`
  through `withKeyCtx` (handle refresh as for RSA/ECDSA); a μ
  (`crypto.MLDSAMu`) and a context string are errors
  (`errMLDSAExternalMu`, `errMLDSAContext`): v3.2 has no external-μ
  mechanism and the `CK_SIGN_ADDITIONAL_CONTEXT` parameter is deliberately not
  built, since X.509, OCSP and JOSE need an empty context and hedged signing.
  Generation follows the ECDSA path (random label/ID, orphan cleanup with
  `noRetry`). The SoftHSM fixture is a v3.2 token with ML-DSA since it is
  softhsm2pqc (SoftHSM 2.7.0; 2.6 fails the generation with a `pkcs11.Error`
  and leaves no key): `TestMLDSAOnSoftHSM` runs the generate/find/sign/list/
  export/destroy flow (`testMLDSAKeyFlow`) for the three parameter sets, and
  `TestConformance` generates an ML-DSA key (`provtest.Config.MLDSA`), so CI
  covers the path. `TestMLDSAOnPKCS11v32Token` runs the same flow on another
  v3.2 token when `XPKI_PKCS11_V32_CONFIG` names its config, which
  `make kryoptic-config` writes; it passed on Kryoptic 1.5.4 on 2026-11-09
  and, with this flow, on 2026-12-07.
- Panics: `mustMarshal` at init,
  RSA `Sign(nil opts)` (same as stdlib). Everything else returns wrapped errors.

### Test layout

`TestMain` calls `testenv.UseSoftHSMConf` first (the module, and a
re-executed child, which inherits the variable, must read the softhsm2.conf
of the fixture), loads `~/.xpki/softhsm_unittest.json` only when the file
exists, and closes `p11lib` (checking the error) before `os.Exit`. SoftHSM
tests call `requireP11`, which uses `testenv.RequireSoftHSM` (missing config
skips, or fails with `XPKI_INTEGRATION=required`) and fails when a present
config did not load.
Fixture-free: `sessions_test.go` (pool bounds, disposal, panic, open errors,
Close waiting/wakeups, concurrent pool creation vs Close) and
`relogin_test.go` (retry bounds, one re-login under concurrency, sticky PIN
errors, stale idle sessions, handle refresh, Close during a re-login)
through the `sessionOps` seam (`open`/`close`/`login`/`state`/`find`/`attributes`, with
`fakeSessions` counters, gates and `logout()`), `errors_test.go` (the
`cryptoprov.PKCS11Error` of each operation; `TestModuleAnswer_OnToken` has a key
of a session with `CKA_DESTROYABLE` false on SoftHSM), config/DSA tests,
`TestKeySignContext_BoundsTheWait` (`provider_test.go`: `SignContext` of
every key type and RSA `DecryptContext` give up at the session limit when
their context ends);
`relogin_softhsm_test.go` covers a real logout, a listing after a logout,
concurrent operations costing one login, a sticky wrong PIN, and
`C_CloseAllSessions` in a re-executed child (`runChild`), since it
invalidates the shared `p11lib`; `close_test.go` (errClosed from the
caller-session methods, concurrent `Close` sharing its result, errors from
sessions returned during `Close`, `moduleID` matching, and `ExportKey` with a
`Close` injected through the `exportKeyAdmitted` hook; symlinked module sharing
on SoftHSM). `TestLifecycle_BareNameAlias` re-executes a child with
`LD_LIBRARY_PATH`/`DYLD_LIBRARY_PATH` so a bare name and a path share a module. `lifecycle_test.go` covers shared-module
refs, closing with live and active sessions (SoftHSM handle probes via
`GetSessionInfo`), Init failure unwinding, and re-executes the test binary
(`XPKI_CRYPTO11_CHILD`) to prove `C_Finalize` ran (a fresh `C_Initialize`
succeeds) after failed Inits and the last Close, and that an externally
initialized module is not finalized. `sessions_bench_test.go` holds the
session/lifecycle benchmarks (`BenchmarkSession_Saturation` with
`-benchtime=1x`). No `testdata/`. Keys generated by tests persist in the
token unless the test destroys them. `mldsa_test.go`: fixture-free tests of
the parameter-set codec, public key decoding and `Sign` option validation;
`TestMLDSAOnSoftHSM` (gated by `requireP11`) runs `testMLDSAKeyFlow` on the
fixture, with labels unique to the run, asserts that a destroyed pair leaves
no object, and that a key object that is not on the token gives a
`pkcs11.Error`; `TestMLDSAOnPKCS11v32Token` runs the same flow on another
token and is opt-in through `XPKI_PKCS11_V32_CONFIG` (skips otherwise,
whatever `XPKI_INTEGRATION` says, since CI provisions SoftHSM only). Every test file above
has the package constraint (`cgo && !xpki_without_pkcs11`). The stub has its
own: `excluded_test.go` (`TestExcluded`: the registered name, the exact
error from `LoadProvider`, `cryptoprov.LoadProvider`, `Load` and
`ListModuleTokens`, the manufacturer of a config when the loader is
registered for another name, and `ExcludedReason`), with the expected reason
in `excluded_tag_test.go` and `excluded_nocgo_test.go`; `make test-tags`
runs it in both builds. `included_test.go` checks that a full build has an
empty `ExcludedReason`. `protection_test.go` (`TestKeyProtectionMeta`,
SoftHSM) checks the four protection entries of `KeyInfo.Meta` for generated
RSA and ECDSA keys and for an extractable key made with a raw
`GenerateKeyPair`, and that a listing without `KeyFieldMetadata` has none.
`Test_ListModuleTokens` (`util_test.go`) compares `ListModuleTokens` with
`ListTokens` and checks that it leaves the module refcount unchanged;
`TestLifecycle_ListModuleTokens` runs it in a fresh process before any
`Init`, so it loads and finalizes the module, and while a lib is open.

## Packages cryptoprov/awskmscrypto, gcpkmscrypto, inmemcrypto, testprov

| Package        | Manufacturer | `Type`, `Region` | Key material                                        | `ExportKey` returns                | Config `Attributes`                                                                  |
| -------------- | ------------ | ------------------------------ | --------------------------------------------------- | ---------------------------------- | ------------------------------------------------------------------------------------ |
| `awskmscrypto` | `AWSKMS`     | `aws`, the AWS Region of the client | KMS RSA 2048/3072/4096, P-256/384/521 and ML-DSA-44/65/87 sign keys | `pkcs11:` URI (serial = ARN)       | `Endpoint=<url>,Region=<r>`, the listing settings, `AliasPrefix=<p>`, `RequiredTags=<n>=<v>;...` (all optional) |
| `gcpkmscrypto` | `GCPKMS`     | `gcp`, the location of the key ring | Cloud KMS HSM-level RSA 2048/3072/4096, P-256/384 and ML-DSA-44/65/87 (`PQ_SIGN_ML_DSA_*[_EXTERNAL_MU]`) signing keys | `pkcs11:` URI (`id` = `K/cryptoKeyVersions/N`, serial = 1) | `Keyring=projects/P/locations/L/keyRings/R` (required), `Endpoint=host:port` (optional) |
| `inmemcrypto`  | `inmem`      | `inmem`, `local` | In-process RSA/ECDSA/ML-DSA                         | PKCS#1 / SEC1 / PKCS#8 PEM bytes   | none                                                                                 |
| `testprov`     | `testprov`   | `inmem`, `local` | In-process RSA/ECDSA/ML-DSA, implements `crypto.Decrypter` | `pkcs11:` URI with `token=<label>` | none                                                                                 |

Builds: `awskmscrypto` and `gcpkmscrypto` are stubs with `xpki_without_aws`
and `xpki_without_gcp` ([Providers of a build](#providers-of-a-build)).
In each, `name.go` (`ProviderName`, and for AWS `ErrKeyOutOfScope` and the
errors of `CheckRoleExternalID`) and `doc.go` are compiled in every
build, `excluded.go` is the stub (`init()` registration, a `KmsLoader` and a
`KmsCredentialsLoader`, and for AWS a `CheckRoleExternalID`, that return
`cryptoprov.ErrProviderExcluded`), and `excluded_test.go`
(`TestExcluded`, run by `make test-tags`) asserts the registered name and
the exact error from `KmsLoader`, `cryptoprov.LoadProvider` and `Load`.
Every other file, tests included, has the opposite constraint.

Invariants: the KMS providers pass the caller's `ctx` to every SDK request of
`GenerateKey`, `GetKey`, `ExportKey`, `ListKeys`, `KeyInfo` and `DestroyKey`
(v2) and check it before the first one; `Signer.SignContext` checks it after
the options are validated and before the request, passes it to the request,
and marks a failure of a request whose context ended with `ctx.Err()`
(`ctxError`, through `cryptoprov.MarkError`, since gRPC returns a status
error); `Signer.Sign` is `SignContext` with `context.Background()`. Both are `cryptoprov.KeyManager`s
of one store (the AWS account and Region, the GCP key ring) and no
`TokenManager`. An encryption usage is `ErrNotSupported` (roadmap item 2).
`KmsClientFactory` package vars are the test seams (the GCP one takes the
`Endpoint` attribute, applied with `option.WithEndpoint`, XPKI-021); GCP
`Close` must be called to release gRPC.
Credentials (v2.1, `credentials.go` of each package,
[design/credentials.md](./design/credentials.md)): `InitWithCredentials` does not
use the identity of the process, except to assume a role or impersonate an
account when there is no key. AWS requires the `Region` attribute; the KMS and
the tagging client share the credentials; `assumeRole` (session name `xpki`)
runs at the first key operation, and `boundedRole` ends one renewal after
`roleTimeout`, since the SDK cache drops the context of the operation; for the
same reason `loadConfig` gives the SDK clients that get the identity of the process
the API option `boundedOperations`, and not the KMS client;
`withoutMetadata` stops the EC2 metadata request that the SDK makes at load with
`AWS_DEFAULTS_MODE=auto`. `CheckRoleExternalID` (`rolecheck.go`) assumes a role
with its external ID, without one and with a random one, all with one resolved
identity of the process; only the STS code `AccessDenied` is a denial
(`isRoleDenied`), and an answer without every field of the credentials
(`isComplete`) is no pass for the right ID and an open role for the other two
(XPKI-141, fixed). AWS `Close` (`lifecycle.go`) refuses new operations of the
provider and of its signers with `ErrClosed` and waits for those in flight: each
method that calls KMS, `ExportKey` included, calls `lifecycle.enter` once (not
nested) after its validation; a signer of `NewSigner` has no lifecycle. GCP does not call `KmsClientFactory`: it
accepts a `service_account` key with Google's token server and universe only
(`parseServiceAccountKey`), and `withTokens` sends the tokens as per-RPC
credentials (`tokenCredentials`: operations share one token request and stop
waiting when their context ends; `tokenRenewal` creates the token sources, the
default credentials included, for each renewal and not at load, and
`boundTransport` ends all its requests at `tokenTimeout`) with the SDK
authentication off, because the SDK would add the `GOOGLE_CLOUD_QUOTA_PROJECT`
of the process.
Without them, AWS credentials, the default region and retries come from the SDK default
chain (`config.LoadDefaultConfig`), which reads `AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` before the shared config;
`Init` no longer copies them into a static provider (XPKI-034: it was
redundant, and static environment credentials are not refreshable either
way). The `Region` attribute overrides the SDK region; `Endpoint` sets
`BaseEndpoint`. AWS keys are signing keys only: `GenerateKey` rejects
`KeyUsageEncrypt` and a size KMS does not offer (RSA other than
2048/3072/4096) with `ErrNotSupported` before any RPC, and
`GetKey` returns an error for a key whose usage is not `SIGN_VERIFY` or
that is `PendingDeletion` (XPKI-031; a `Disabled` key gets a signer, since
it can be enabled again); a label becomes the key description and,
sanitized to `[a-zA-Z0-9/_-]` with `aws/` stripped, its alias (an alias
failure is logged, not returned). A created key whose public key can not
be fetched or parsed is scheduled for deletion (`discardKey`, best effort,
logged) before the error is returned. `NewSigner` needs the algorithms
KMS reports for the key; with none, every `Sign` fails. AWS `Signer.Sign` (XPKI-025) requires non-nil opts:
the hash selects the KMS algorithm (`RSASSA_PKCS1_V1_5_*`, `RSASSA_PSS_*`
with `*rsa.PSSOptions`, `ECDSA_*`), which must be in the `SigningAlgorithms`
KMS reported for the key (an ECDSA key has only its curve's), the digest
must have the hash length, PSS options are rejected for an ECDSA key and
the PSS salt must be `PSSSaltLengthEqualsHash` or the hash size (KMS signs
with the hash-length salt; local-kms uses a maximal salt); all checked
before any RPC, and a nil or empty response is an `empty response` error.
AWS ML-DSA (v1.1): `GenerateKey` creates `ML_DSA_44/65/87` keys
(`keySpecs`, the table of key spec to `cryptoprov` type and size); a signer whose public key is `*mldsa.PublicKey` follows
the ML-DSA contract (`cryptoprov.MLDSASignerOptions`), computes μ locally
(`cryptoprov.MLDSAMu`, or takes the given 64-byte μ) and calls `Sign` with
`MessageType` `EXTERNAL_MU` and `ML_DSA_SHAKE_256`, which the key must
report; the message itself is never sent. `KeyInfo`/`ListKeys` set
`Type` and `Size` from `keySpecs` (`RSA`, `ECDSA` on the NIST curves,
`ML-DSA`; any other spec, such as symmetric, HMAC or secp256k1, has an empty
`Type` and its spec in `Meta["spec"]`), `Usage` from the key usage, `State`
from the key state (`Updating` is enabled) and, for ML-DSA,
`Meta["parameter_set"]`. `KeyInfo(ctx, id, fields)` is one `DescribeKey`
(`ID` is the key id whatever name was given, `Name` the ARN), plus
`ListResourceTags` for `KeyFieldTags` and `GetPublicKey` for
`KeyFieldPublicKey`. A `NotFoundException` is marked
`cryptoprov.ErrKeyNotFound` (`kmsError`).
AWS `ListKeys` (`listkeys.go`, design in
[design/keymanager.md](./design/keymanager.md); XPKI-032, XPKI-033): KMS has
no search, so `Provider.sources` picks the candidate source of a call and
the page token names it. `tags`: `GetResources` of the Resource Groups
Tagging API for `kms:key` with the tag filter, 100 a page, when the
`TagSearch` attribute is on. `alias`: `DescribeKey` on `aliasFromLabel` of an
exact label. `aliases`: a `ListAliases` sweep (100 a page) for a label
prefix. `labeltags`: after an alias source with `TagSearch`, the keys the
`xpki-label` tag names, minus the one the alias of their label points at
(the alias source returned it). `keys`: `ListKeys`, 1000 ids a page (the
caller's page size when there is no filter), for everything else and for
label filters with `LabelSearch=scan`. The label is the description
(decision K4): every label candidate is confirmed against a fresh
`DescribeKey`, and an alias-sweep candidate is listed only through the alias
its label gives it, so a key with several matching aliases is listed once
and a key with only a matching description is found with `LabelSearch=scan`
only. `listing.evaluate` then drops candidates on what is known (tags,
cached metadata) and works through the rest in chunks, so a page that fills
early costs nothing for the candidates after it: when the filter reads usage
or type, the keys of a chunk whose spec is not known are described once
(`filterBySpec`), and the survivors are resolved in order, never more of
them than keys still wanted, at most `DescribeConcurrency` requests at a time
(`Provider.forEach`; the first failure cancels the rest). A call examines
one page of its source: a page can be short or empty with a
`NextPageToken`, which holds the source, its marker and the offset in the
page. Immutable metadata (spec, usage, creation date, origin, manager, ARN)
is kept per key id in `metadataCache` (`metacache.go`, RWMutex, bounded by
`MetadataCacheSize`, default 50000, an arbitrary entry evicted when full,
0 disables); description, state and tags are never cached. `GenerateKey`
passes `req.Tags` to `CreateKey` (the `xpki-` prefix is reserved) and, with
`TagSearch`, writes `xpki-label` (when the label is a valid tag value),
`xpki-type`, `xpki-size` and `xpki-usage`; a candidate from the tagging API
that has them needs no `DescribeKey` for `KeyFieldMetadata` (its creation
time is then set only when the key is in the cache). Tags a source did not
return cost one `ListResourceTags` per key. A key the caller may not
describe (`AccessDeniedException`) or that is gone
is left out and logged at WARNING; any other `ListKeys` or `DescribeKey`
failure cancels the calls in flight and is returned wrapped (`errors.As`
finds the `smithy.APIError`), and a truncated page without a marker is
also an error; there is no partial result.
AWS scope (v2.1, roadmap item 18, `confine.go`,
[design/credentials.md](./design/credentials.md)): `AliasPrefix` and
`RequiredTags` confine a provider (`Provider.scope`, nil for the whole account).
`GetKey`, `KeyInfo`, `ExportKey` and `DestroyKey` go through `scopedKey`:
`DescribeKey` of the name, `checkScope` of the ARN it returned (`ListAliases`
of the key, `ListResourceTags`; an ARN, because a multi-Region key of another
account can share its key id), and the next request and the URI name the key id,
never the alias of the caller; a new operation on a key must do the same. A signer of the
provider runs `checkScope` before each `Sign` (`Signer.check`). Nothing is
cached, a failed check is an error, and a key outside is `ErrKeyOutOfScope`, not
`ErrKeyNotFound`. `aliasOf` is the alias of a label, below the prefix when there is one, and every
use of the alias of a label goes through it. With a prefix `GenerateKey` needs a label,
creates the alias after the public key is read, and discards the key when that
fails; `settle` waits for KMS to show the alias and the tags. `ListKeys` has the
source `scope` (a `ListAliases` sweep for the prefix), and `listing.resolve`
checks each candidate. `parseScope` refuses an unknown attribute when there is a
condition. An alias target is a key id in KMS and an ARN in local-kms
(`aliasTargetID`).
GCP key identity (XPKI-020): a key ID is `K` or `K/cryptoKeyVersions/N`;
`GetKey`, `KeyInfo` and `DestroyKey` use the named version. A bare
`K` is resolved at each call from `ListCryptoKeyVersions`: `GetKey` signs
with the newest `ENABLED` version (none is an error); `KeyInfo` describes
the newest `ENABLED`, else the newest not `DESTROYED`, else the key alone
without version fields (`KeyFieldPublicKey` is then an error, XPKI-117);
`DestroyKey` schedules every `ENABLED` or `DISABLED` version,
newest first, stopping at the first error (none is an error, XPKI-116), and
an explicit version is destroyed with one RPC. Signers from `GenerateKey`
and `GetKey` carry `K/cryptoKeyVersions/N` as their key ID
and resolve their version resource name once in `NewSigner`, so
`ExportKey`'s URI pins the version; `ExportKey` makes no RPC and copies the
id as given (`serial` is always `1`). A gRPC `NOT_FOUND` is marked
`cryptoprov.ErrKeyNotFound` (`kmsError`).
GCP `KeyInfo(ctx, id, fields)` (v2): one `GetCryptoKey` supplies the Metadata
and Tags groups (`Label` is the `label` label, `Tags` all labels, `Usage`
from the purpose, `Type`/`Size` from the algorithm: RSA, ECDSA on P-256/P-384
and ML-DSA, empty for symmetric, MAC, secp256k1 and Ed25519). A version is
read only when the ID names one (`GetCryptoKeyVersion`; `ID` then keeps the
version) or the mask has `KeyFieldState` or `KeyFieldPublicKey` (a version
listing for a bare ID, `describedVersion`); it supplies `State`,
`CurrentVersionID`, the algorithm and the public key. A key whose versions
are all destroyed is `destroyed`, one without versions `unavailable`.
GCP `ListKeys` (v2, fixes XPKI-129): one `ListCryptoKeys` request for a full
page through the SDK pager (`iterator.NewPager`), with the caller's page
size (default `cryptoprov.DefaultPageSize`) and the KMS page token inside
the `cryptoprov` one. The label conditions match the `label` label and are
sanitized as `KeyLabelAndID` does (`sanitizedFilter`). `pushdownFilter`
sends the documented filter forms only (decision K11): `labels.label=v`,
`labels.label:v` for a prefix (a substring match, rechecked as a prefix) and
`labels.k=v` for tags, joined with ` AND `, and only for values that are
plain label tokens (`isLabelToken`); every condition is checked again on the
returned keys, and usage and type are read from the listed key. The state of
an asymmetric key costs a `ListCryptoKeyVersions` per key
(`listedStates`, 8 at a time): it is read only for `KeyFieldState` or a
`States` filter; a key with a primary version (symmetric) has its state for
free. The service accepted the pushed-down forms on 2026-11-12
(`TestLiveKMSListKeys`, `us-central1`); `fakeKMSServer.matchListFilter`
implements the documented forms and rejects any other.
GCP keys are signing keys
only (XPKI-019): `GenerateKey` rejects `KeyUsageEncrypt`, a size KMS does not
offer (RSA other than 2048/3072/4096, P-521) with `ErrNotSupported`, and the
reserved tag name `label`, before any RPC; it creates HSM keys only, and an
algorithm KMS refuses at that protection level (`createKeyError`:
`INVALID_ARGUMENT` with the reason
`ALGORITHM_NOT_SUPPORTED_FOR_PROTECTION_LEVEL`) is `ErrNotSupported` too, with
the KMS status kept: on 2026-11-12 that was every ML-DSA algorithm, which
Cloud KMS lists for software keys only; no usage is a signing key, like
the other providers (XPKI-118); `req.Tags` become labels beside `label`; the
algorithm is PKCS#1 v1.5 SHA-256 (2048/3072) or SHA-512 (4096), P-256/SHA-256,
P-384/SHA-384. `Signer.SignatureAlgorithm()` implements
`csr.SignatureAlgorithmer` from the KMS algorithm (`x509SignatureAlgorithms`:
PKCS#1 → `SHAnWithRSA`, PSS → `SHAnWithRSAPSS`, EC → `ECDSAWithSHA256/384`,
others `Unknown`), so `csr.DefaultSigAlgo` signs CSRs and certificates with
the hash and padding the key version accepts (SHA-256 for 3072-bit and
4096-SHA256 keys, PSS for PSS keys; XPKI-114); `sigalgo_test.go` signs CSRs
for every algorithm on the fake gRPC KMS. `GetKey`
rejects a version that is not `ENABLED` or whose algorithm is not in
`signSchemes` (PKCS#1/PSS RSA and P-256/P-384 digest signing; secp256k1 is
excluded because `crypto/x509` cannot parse its key, XPKI-119). `Init`
requires the `Keyring` attribute (XPKI-120). `KeyLabelAndID`
(XPKI-022) lower-cases the name, maps characters outside `[a-z0-9_-]` to `-`,
cuts the label to 63 and the id to 54 characters plus `-` and 8 `crypto/rand`
characters; `genKey` retries a new id up to 3 times on `ALREADY_EXISTS`. Key
generation (XPKI-024) polls `GetCryptoKeyVersion` (state, not error text) at
most 60 times, 1 s apart, stops at once on an RPC error or a state other than
`PENDING_GENERATION`, and the wait between polls ends on `Close` (`ErrClosed`)
or context cancellation; the interval, attempt count and wait are unexported
fields set by `export_test.go`. A key that exists but whose signer cannot be
returned is scheduled for destruction (`discardVersion`, best effort, as
`awskmscrypto`'s `discardKey`): its context is detached from the caller's with a
30 s deadline, a failure is logged with the version name, KMS refuses a version
still `PENDING_GENERATION`, and a `GENERATION_FAILED` version has no key material
and is left alone.
GCP lifecycle (XPKI-018): every client-using `Provider` method and
`Signer.Sign` registers with `enter`/`exit` (not nested); `Close` (once, via
`sync.Once`) rejects new calls with wrapped `ErrClosed`, ends the wait for key
generation, waits for in-flight ones, then closes the client and returns its
error; concurrent/later `Close` wait and return nil. The `KmsClient` field is
never cleared; calling its methods directly bypasses the guard. GCP
`Signer.Sign` (XPKI-025, XPKI-019) requires non-nil opts whose hash is the
key algorithm's, a digest of that hash's length, and `*rsa.PSSOptions` (salt
`PSSSaltLengthEqualsHash` or the hash size; `PSSSaltLengthAuto` is rejected
because KMS cannot produce a maximal salt, XPKI-124) exactly for PSS algorithms,
checked before any RPC; (XPKI-023) it accepts a response only with
`VerifiedDigestCrc32C` and a present, matching `SignatureCrc32C`. Nil KMS
responses are `empty response` errors; missing optional metadata
(`VersionTemplate`, `CreateTime`) is omitted from `KeyInfo` (no `Type`,
`Size` or `protection`/`algo` Meta, nil `CreationTime`), and the selected
version supplies `CurrentVersionID`, `State`, `state` and, when set,
`algo`/`protection`.
GCP ML-DSA (v1.1): `mldsaSchemes` lists `PQ_SIGN_ML_DSA_44/65/87` and the
`_EXTERNAL_MU` variants (parameter set, whether KMS takes μ or the message);
`supportsAlgorithm` (digest or ML-DSA scheme) gates `GetKey` and
`signerForVersion`. `GenerateKey` asks for the `_EXTERNAL_MU` variant
(`mldsaAlgorithms`) as an HSM key, which Cloud KMS refused on 2026-11-12
(`ErrNotSupported`, see above), so an ML-DSA key has to exist already.
`Signer.Sign` on an ML-DSA algorithm validates the options with
`cryptoprov.MLDSASignerOptions`, checks the public key type and parameter
set against the algorithm, sends `data` (μ computed locally or given, or
the message for a plain `PQ_SIGN_ML_DSA_*` key, which accepts neither μ nor
a context) with `data_crc32c`, and accepts the response only with
`verified_data_crc32c` and a matching `signature_crc32c`.
`Signer.SignatureAlgorithm` maps the six algorithms to `x509.MLDSA44/65/87`.
`publicKey` asks for an ML-DSA version in the `NIST_PQC` format (KMS
returns no PEM for PQ versions) and decodes `public_key.data` only with a
matching `crc32c_checksum` (`mldsaPublicKey`); `KeyInfo(..., true)`
re-encodes it as PEM (`publicKeyPEM`), while classical versions keep the
PEM KMS returns.
`keyInfo`/`setVersionInfo` set `Type` (`RSA`, `ECDSA`, `ML-DSA`) and
`Meta["parameter_set"]` through `setAlgorithmInfo`. `inmemcrypto.NewProvider()` is
used at runtime by `authority/ocsp.go` for delegated responder keys. Both
`inmemcrypto` and `testprov` registries use an RWMutex for map publication
and lookup (XPKI-017, Fixed by IM1 and TP1). Key generation, signing,
decryption, and export serialization/formatting run outside the map lock.
Lookups retain signer identity. `inmemcrypto` exports caller-owned PKCS#1
(RSA), SEC1 (ECDSA) or PKCS#8 seed-form (ML-DSA) PEM bytes with an empty
URI, and returns an error for a key type no generator produces (it used to
panic); `testprov` exports a PKCS#11 URI with nil key bytes. Both generate
through `GenerateKey`, with `rsaKeyGenerator`, `ecdsaKeyGenerator` and
`mldsaKeyGenerator` seams, and are `cryptoprov.KeyManager`s (v2) over their
key map: keys are listed in the order they were generated
(`inMemProv.order`) by `cryptoprov.PageKeys` with an offset token, every
field group is always filled (usage, tags and creation time are recorded at
generation and not enforced), `DestroyKey` forgets the key (handles returned
earlier keep working), and a missing key is `cryptoprov.ErrKeyNotFound` with
the v1 message. `inmemcrypto`'s handle implements `crypto.Decrypter` too
since v2. They are the reference implementation of the conformance suite;
their `Sign` defaults nil options to SHA-256 for RSA/ECDSA keys only and
applies the ML-DSA contract (`cryptoprov.MLDSASignerOptions`) for ML-DSA
keys. Token configuration passed to `Loader` must
remain unchanged during use. Metrics: `metricskey.PerfCryptoOperation`.

Tests: AWS `awskmsprov_test.go` (`Test_KmsProvider`) needs `local-kms` on
`:14556` (`make start-local-kms`, dummy `AWS_*` env) and is gated with
`testenv.RequireTCP` (XPKI-100); it verifies every signature locally and
lists the keys of its run by a unique prefix. The other AWS tests use
`fake_test.go`'s `fakeKMS`, an in-memory `KmsClient` with real local key
pairs (one cached per spec), KMS-shaped errors (`types.*Exception`,
`smithy.GenericAPIError`), paging, call counts, per-method overrides and
`DescribeKey` latency/failure hooks with peak-concurrency tracking;
`fakeKMS` also has aliases and tags (`ListAliases`, `ListResourceTags`), and
`fakeTagging` is a `TaggingClient` over its tagged keys that records its
requests; `export_test.go` has `NewTestProvider`, `NewTaggingTestProvider`,
`SetDescribeConcurrency` and `MetadataCacheLen`.
`signer_test.go` covers local option rejection without RPC and signature
verification per algorithm; `mldsa_test.go` the ML-DSA specs (`fake_test.go`
holds real ML-DSA keys and signs RAW or EXTERNAL_MU messages): generation,
`KeyInfo`/`ListKeys` type, size and parameter set, the EXTERNAL_MU request shape
for every option form with local verification, local rejection, KMS
failures, a CSR and certificate through `csr.Provider`, and
`TestKmsProviderMLDSA`, gated on local-kms, which has the ML-DSA key specs
since 4.0: it runs `mldsaKeyFlow` there (for each parameter set a key, a
message, a μ and a message with a context signed through EXTERNAL_MU and
verified locally, a CSR and a certificate, the key read back, `KeyInfo`, the
key scheduled for deletion) and lists an ML-DSA key by its type;
`mldsa_live_test.go` has `mldsaKeyFlow`, and its
`TestLiveKMSMLDSA` runs the flow against the real service when
`XPKI_LIVE_AWS_KMS_REGION` is set (billable keys, opt-in; passed on 2026-11-09), and
`TestLiveKMSFlowOnFake` runs its signer flow and the whole key flow on the fake; `generate_test.go` purpose/size rejection,
aliases, `GetKey` usage and empty responses, `KeyInfo` fields, states and
tags; `listkeys_test.go` the listing: ids without `DescribeKey`
(`TestListKeysIDsOnly`), the request counts PLAN.md gave as acceptance on
5000 keys (`TestListKeysRequestCounts`), the filters on a scan
(`TestListKeysScan`, the v1 listing as a filter), the alias index and its
K4 semantics (`TestListKeysLabelIndex`), the tagging API, the xpki tags and
the label tag index (`TestListKeysTagSearch`, on `fakeTagging`), page tokens
that resume inside a page or name another source, failures at every
position with no partial page and kept error identity, bounded concurrency,
`TestMetadataCache` (bound, disabled, and concurrent listings that share
and evict it: run with `-race`) and `TestConformance` (index, `TagSearch`
and scan modes); `listkeys_live_test.go` `TestLiveKMSListKeys` runs
`liveListFlow` against the real service when `XPKI_LIVE_AWS_KMS_REGION` is
set (ids, exact label, label prefix, usage, `KeyInfo` with tags, pending
deletion; billable keys, opt-in; passed in `us-west-1` on 2026-11-12) and its
tag search part with `XPKI_LIVE_AWS_KMS_TAGSEARCH=true` (the Resource Groups
Tagging API, not yet run on the service; the tag of its keys is
`liveTagName`, which must not use the reserved `xpki-` prefix), and
`TestLiveKMSListKeysOnFake` runs the same flow with tag search on the fakes;
`listkeys_bench_test.go`
`BenchmarkListKeys` (calls, listed keys and peak concurrency per listing, for
ids, the usage filter, the alias index, one label and a scan);
`samples_test.go` loads each sample of `testdata/` (`aws-credentials-*.yaml` here,
`gcp-kms.{json,yaml,toml}` and `gcp-credentials-*.yaml` in `gcpkmscrypto`; the
secrets are placeholders and a sample without a test fails it);
`credentials_test.go` the credentials of a customer while the process has its
own, on local STS and KMS servers that read the signer of each request (not
parallel: it sets the environment); `credentials_live_test.go`
`TestLiveKMSCredentials` the credentials of a file on the real service, with
`CheckRoleExternalID` and confined providers (`liveCredentialsFlow`; one billable
key, opt-in; passed in `sa-east-1` on 2026-12-31) and
`TestLiveKMSCredentialsOnFake` the same flow on the fake; `rolecheck_test.go` `CheckRoleExternalID`
for each answer of STS and a refused web identity (not parallel);
`lifecycle_test.go` `Close` with a signature and a key generation in flight, and
every operation after it;
`init_test.go` the SDK credential chain, region/endpoint attributes, the
listing attributes with `TaggingClientFactory`, and `Init` errors (it swaps the global factory and the environment, so it is not
parallel). GCP tests need no fixture and no
testify mock. `gcpkmscrypto/kmsserver_test.go` is an in-process gRPC KMS
(`fakeKMSServer`: keys and versions with real local keys, id/label/state/digest
checks, paged version listing, injectable pending polls and creation errors)
reached through the real SDK client (`grpcProvider`, `export_test.go`
`NewKmsClient`); `gcpkmsprov_test.go` loads it through `KmsLoader` and the
`Endpoint` attribute end to end. `credentials_test.go` has `fakeGoogle` (token server, IAM Credentials API, KMS
over TLS; `InitWithTestCredentials`) and checks the identity and the quota
project of each request. `credentials_live_test.go` `TestLiveKMSCredentials` runs the
credentials of a file on the real service (`liveCredentialsFlow`; one billable HSM
key, opt-in; passed in `us-central1` on 2026-12-31) and
`TestLiveKMSCredentialsOnFake` the same flow on the fake. `fake_test.go` has `fakeKMS` (func-field
client that records calls; unexpected calls return an error; its listing
methods return nil) and `newProvider`, built on `NewTestProvider`, so tests
need not swap the global factory and can run in parallel. `versions_test.go`
covers version selection, rotation, pinned/legacy URIs, disabled/missing
versions, paging, KeyInfo and destruction; `signer_test.go` option/padding
rejection without RPC, request digests, response integrity and local
verification of every algorithm; `generate_test.go` label/id rules, discarding an
incomplete key (`TestGenerateKeyDiscard`), purpose
rejection, `ALREADY_EXISTS` retries, poll/wait counts, exhaustion, permanent
states and cancellation by `Close`/context; `mldsa_test.go` the six ML-DSA algorithms
(`kmsserver_test.go` signs `data` with real ML-DSA keys: μ for EXTERNAL_MU,
the message otherwise, checksum and digest rejection): X.509 mapping, local
rejection, the `data`/`data_crc32c` request shape and response integrity
(`dataSignResponse`), signatures verified locally, CSRs, `KeyInfo` and
`GenerateKey`; `listkeys_test.go` the listing on `fakeKMSServer`
(`TestListKeysPages`: ⌈n/p⌉ `ListCryptoKeys` and nothing else, `KeyInfo`
with the Metadata group without a version listing, a foreign page token;
`TestListKeysFilters`: every condition, the filter sent to KMS and whether
versions are read; `TestConformance`; `TestGenerateKeyAlgorithmNotOffered`:
the refusal of an algorithm at the HSM level is `ErrNotSupported`, another
`INVALID_ARGUMENT` is not); `mldsa_live_test.go` `TestLiveKMSMLDSA` the flow against the
real service when `XPKI_LIVE_GCP_KMS_KEYRING` is set (billable keys, opt-in; it
skips while Cloud KMS refuses ML-DSA for HSM keys, as on 2026-11-12, ROADMAP
3.2), and `TestLiveKMSFlowOnFake` its signer flow on the fake;
`listkeys_live_test.go` `TestLiveKMSListKeys` the listing, its filters and
`KeyInfo` on the service (`liveListFlow`; passed in `us-central1` on
2026-11-12) and `TestLiveKMSListKeysOnFake` the same flow on the fake;
`sign_live_test.go` `TestLiveKMSSign` the RSA and ECDSA key flow on the
service (`liveSignFlow`: generation of every size `GenerateKey` creates,
signatures, loading by version, bare id and URI, `KeyInfo`, a CSR and a
certificate, the listing, destruction; five billable HSM keys, not yet run
on the service) and `TestLiveKMSSignOnFake` the same flow on the fake;
`gen_bench_test.go` the wait and
Close-latency benchmarks; `endpoint_test.go` `Init`-to-factory endpoint wiring
and the SDK path against the local server; `coverage_test.go` real SDK
pagination (`listingKMSServer`) and failure propagation; `lifecycle_test.go`
overlaps blocked signs with concurrent `Close`; `metadata_test.go` missing
metadata and nil responses.
`inmemcrypto`, `testprov` are pure.
`inmemcrypto/concurrency_test.go` and `testprov/concurrency_test.go` overlap
generation with lookup/export on one provider and check generated key
identity, missing-key behavior, and signatures. The former also verifies
PKCS#1/SEC1/PKCS#8 parsing (one worker generates ML-DSA-44 keys), signing
with exported keys, and independent PEM buffers;
the latter verifies URI-only export and RSA decryption. Each package's
`mldsa_test.go` covers ML-DSA generation, export and the signer contract
(message, μ, context, digest rejection) for every parameter set, and a
failing generator (a FIPS 140-3 module build). Each package's
`BenchmarkGetKey` measures serial hits/misses with key generation outside
the timed loop.

## Package csr

Request types shared by the CA and tooling, key generation through a
`cryptoprov.Provider`, PEM CSR creation and parsing into an `x509.Certificate`
template, subject merging, SAN classification, CRL-DP encoding, JSON/YAML
`OID`/`Duration`.

### Files

| File         | Role                                                                                                                                                                                |
| ------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `csr.go`     | `CertificateRequest`, `SignRequest`, `X509Subject/Name/Extension`, `AllowedFields`, `Parse`/`ParsePEM` (verifies CSR signature), `PopulateName`, `Encode/DecodeCDP*`, `GeneralName` |
| `san.go`     | `SAN`, `ParseSAN`, `ApplySAN`; DNS and IDNA validation                                                                                                                              |
| `csrprov.go` | `Provider` over one `cryptoprov.Provider`: `GenerateKeyAndRequest`, `CreateRequestAndExportKey`, `SignRequest`, `DefaultSigAlgo`, `SignatureAlgorithmer`                            |
| `keyreq.go`  | `KeyRequest` (RSA 2048–4096, ECDSA 256/384/521, ML-DSA 44/65/87, `KeyPurpose`), `Generate`, `SigAlgo`, `NewKeyRequest`, `AlgoRSA/ECDSA/MLDSA`, `IsPostQuantumAlgo`                  |
| `errors.go`  | `ErrInvalidRequest`: the identity of an error the content of a request causes (`invalidRequest`) |
| `extension.go` | Typed `X509Extension.Content`: `UnmarshalJSON` (`unmarshalJSON`, strict for `DecodeProfile`), `UnmarshalYAML` (two passes, by the type registered for `id`; strict under `KnownFields`), `checkContent`, `NewExtension`, `resolveOID` |
| `profile.go`   | `ExpandProfile` (variables, `configfile.Expand`); `DecodeProfile`: a CSR profile file into a `CertificateRequest` through `configfile.UnmarshalStrict` (`.json`, `.toml` or YAML; JSON extensions by `strictJSONExtensions`); empty input, a second YAML document that is not empty and data after the JSON object are errors; fields not in the file keep the values of the request, and `null` clears one (JSON `extensions` is a `json.RawMessage` to tell omitted from `null`) |
| `types.go`   | `OID` (dotted decimals or a registered name; written as dotted decimals), `Duration` (JSON number = seconds, string = Go duration; YAML string only), `BasicConstraints`, policy qualifier constants                                                   |

### Invariants

- SAN handling (XPKI-059): `ParseSAN` trims each name, classifies it
  (contains `://` → URI, `net.ParseIP` → IP kept in 4-byte form for IPv4,
  `mail.ParseAddress` → email, else DNS), validates and dedupes (first
  occurrence wins; DNS and email case-insensitively, IP by value, URI by
  `String()`). URIs and emails must serialize to ASCII. DNS: a non-ASCII
  name becomes A-labels (`x/net/idna` with `StrictDomainName(false)`, so
  underscores and `*` pass; this lowercases it), an ASCII name keeps its
  case; at most 253 characters, labels of 1–63 `[A-Za-z0-9_-]` not starting
  or ending with a hyphen, a wildcard only as the whole first label of a
  name with two or more labels, no trailing dot; `localhost` is valid. Every
  invalid name is reported, joined as `invalid SAN "x": reason`.
  `ApplySAN(t, nil)` keeps the template (CSR names survive);
  `ApplySAN(t, []string{})` clears; a non-nil list replaces the four name
  lists (nil when empty) and removes every raw SAN extension from a clone of
  `ExtraExtensions`, order kept; on error the template is unchanged.
  `ApplySAN(nil, …)` is an error; the lenient `SetSAN` was removed in v2.
  `SAN.Validate` applies the rules and deduplication to already
  classified names in place (unchanged on error); an email must be a bare
  address `mail.ParseAddress` accepts, since a CSR can carry any IA5 string
  there. A URI given as a string must contain `://` (`urn:` values are
  rejected as DNS names).
  `Provider.SignRequest` fails on an invalid SAN, and `authority.Issuer.Sign`
  validates both `SignRequest.SAN` (`ApplySAN`) and the names copied from
  the CSR (`SAN.Validate`, error `CSR: invalid SAN ...`) instead of issuing
  them.
- `Parse` keeps every CSR extension except BasicConstraints in
  `ExtraExtensions`; `authority.Issuer.Sign` decides what to keep (XPKI-049,
  fixed: deny-by-default for CSR extensions).
- `ErrInvalidRequest` (`errors.go`) is the identity of the errors that the
  content of a request causes: `Parse`, `ParsePEM`, `ParseSAN`, `ApplySAN`,
  `SAN.Validate`, `CertificateRequest.Validate`, `KeyRequest.Validate` and the
  same checks in `GenerateKeyAndRequest` and `SignRequest`. An error of the key
  or of the provider never has it (`encodes` tells a template without a DER
  encoding from a key that does not sign), and neither does
  `X509Extension.GetValue`, since the extension may be the one of a profile.
- `KeyRequest.prov` is unexported; `GenerateKeyAndRequest` injects the
  provider for requests decoded from JSON/YAML.
- `Provider.SignRequest(ctx, priv, req)` (v2, roadmap item 1) signs the CSR
  with `cryptoprov.BindContext(ctx, priv)`; `DefaultSigAlgo` reads the
  unbound key, so a `SignatureAlgorithmer` still picks the algorithm.
  `GenerateKeyAndRequest` and `CreateRequestAndExportKey` pass their `ctx`.
- `X509Name` YAML/JSON keys are lowercase (`c`, `st`, `l`, `o`, `ou`, `email`);
  uppercase keys are silently ignored by the YAML decoder.
- `SigAlgo`/`DefaultSigAlgo`: RSA 2048 and 3072 bits → SHA-256 (XPKI-114:
  NIST SP 800-57 rates RSA-3072 at 128 bits and GCP KMS signs 3072-bit keys
  only with SHA-256), 4096 and above → SHA-512; ECDSA by curve. They never
  return SHA-1: RSA below 2048 and unknown ECDSA curves fall back to SHA-256
  (key size validation rejects them anyway). `DefaultSigAlgo` first honours
  a signer implementing `SignatureAlgorithmer` (`gcpkmscrypto.Signer`) when
  it returns a known algorithm. ML-DSA (v1.1): `SigAlgo("ML-DSA", 44|65|87)`
  and an `*mldsa.PublicKey` give `x509.MLDSA44/65/87` (the parameter set
  fixes the algorithm; any other size is `UnknownSignatureAlgorithm`).
  Algorithm names are matched by `normalizeAlgo`: case-insensitive, trimmed,
  `MLDSA` folds to `ML-DSA`; there is no `DILITHIUM` alias (D2).
  `KeyRequest.Generate(ctx)` calls `Validate` (the parameter set through
  `cryptoprov.MLDSAParameters`; the purpose must be `Undefined`, `SigningKey`
  or `EncryptionKey`, and `EncryptionKey` is RSA only) and then
  `Provider.GenerateKey` once: the normalized algorithm name is the
  `cryptoprov` key type, the size is passed as is, and `keyUsage` maps the
  purpose explicitly (`Undefined`/`SigningKey` → `KeyUsageSign`,
  `EncryptionKey` → `KeyUsageEncrypt`); a purpose value is never cast to a
  `KeyUsage` bitmask. `KeyRequest.Validate` makes its checks
  without a provider or a key.
- `ParseObjectIdentifier` requires the whole string to be dotted decimals
  (`^\d+(\.\d+)*$`). `OID.UnmarshalJSON`/`UnmarshalYAML` (`resolveOID`) also
  take a name registered in `oid` (`subject alt name`, `tnAuthList`);
  `MarshalJSON`/`MarshalYAML` write dotted decimals.
- `X509Extension` has a raw `Value` (`hex:`, `base64:` or bare) or a typed
  `Content` (`oid.ExtensionValue`), never both; `GetValue` returns the DER of
  either and rejects both set, and content whose Go type is not the one
  registered for the identifier or is a nil pointer (`checkContent`; an
  identifier without a registered type takes any `ExtensionValue` in code),
  and an extension with neither (an empty extnValue is not DER). Decoding `content`
  needs a registered type ("content needs a registered extension type, use
  value"); `content: null` is no content. `UnmarshalYAML` is the
  `func(any) error` form, so `csr` imports no YAML package and works under
  `go.yaml.in/yaml/v3`, `gopkg.in/yaml.v3` and `yaml.v2`; it decodes twice
  (identifier and presence, then the content into its type) and both shadow
  structs list every key, so a strict decoder still rejects unknown keys.
  JSON content is decoded with `DisallowUnknownFields`. A failed decode
  leaves the extension unchanged. `Value` is `omitempty` in JSON and YAML.
  Design: [extensions](./design/extensions.md).
- `Signer` and `KeyRequestGen` interfaces are unused.

Tests: only `csrprov_pkcs11_test.go` (`TestGenerateKeyAndRequest`,
`TestCreateRequestAndExportKey`) needs SoftHSM, gated by
`testenv.RequireSoftHSM` in `loadProvider` (XPKI-100); the file has the
`crypto11` constraint (`cgo && !xpki_without_pkcs11`). `csrprov_test.go`
(`TestSignRequestCancelled`), `TestCSR` and every other
test use `inmemcrypto`. `san_test.go` and `sigalgo_test.go` table the SAN
rules and the hash defaults (including stub signers advertising an
algorithm, and ML-DSA keys). `mldsa_test.go` is the PQ1 end-to-end check:
key, CSR (parsed and verified), exported PKCS#8 key loaded back, a
certificate signed with it, and digest rejection, per parameter set.
No `testdata/`.

`csr/parsing_coverage_test.go` covers signed CSR BasicConstraints, tampered
signatures, GeneralName ASN.1 variants, invalid provider requests, and YAML
conversion errors with generated keys.
`csr/errors_test.go` tables which errors are `ErrInvalidRequest`.
`csr/extension_test.go` tables the profile syntax of an extension in YAML
(strict and not) and JSON with the DER each gives, the rejected forms,
`NewExtension`, names as `OID`, and builds a request from
`authority/testdata/csrprofiles/shaken_sp.yaml` with `inmemcrypto`.
`csr/profile_test.go` decodes the same profile from YAML, JSON and TOML, tables
the exact errors of `DecodeProfile` (unknown key at the top, in a name and
in an extension; a second document; trailing JSON; empty input) and decodes
every file of `authority/testdata/csrprofiles` strictly; a `.toml` one must be
the `.yaml` one of its name.
`TestDecodeProfile_ExtensionDefaults` checks that an omitted `extensions`
keeps the caller's extensions and that `null` and `[]` clear them.

## Package authority

In-process CA. Config → `Authority` → `Issuer` → `Sign`.

### Files

| File            | Role                                                                                                                                             |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `authority.go`  | `Authority` registry (by label, profile, SKID, key hash, name hash), `NewAuthority`                                                              |
| `config.go`     | `Config`, `CAConfig`, `IssuerConfig`, `AIAConfig`, `CertProfile`, `CAConstraint`, `LoadConfig`, `ParseConfig`, `ExpandConfig`, `Validate`, role/extension allow-lists, `Usages` |
| `issuer.go`     | `Issuer` construction, `Sign` pipeline, `fillTemplate`, serial generation (20 random bytes, top bit cleared), `SignProof`/`VerifyProof`          |
| `ocsp.go`       | `SignOCSP`, `CreateDelegatedOCSPSigner`, `OCSPResponder`, delegated responder issuance/renewal (`delegatedResponder`), reason/status maps        |
| `extensions.go` | Certificate Policies ASN.1, SKI, CT OIDs, effective OCSP-signing EKU (`ekuHasOCSPSigning`, `isOCSPSigningTemplate`), ML-DSA key usage rule (`parseKeyUsage`, `checkMLDSATemplate`) |
| `prepare.go`    | `Issuer.Prepare`, `PreparedCertificate` (`Certificate`, `Sign`): a template that is built once, shown unsigned and signed once                           |
| `preview.go`    | `Issuer.Preview`, `PreviewRoot`: what `Sign`/`NewRoot` would sign, unsigned (`tbsRecorder`, `unsignedCertificate`, `placeholderKey`)                   |
| `request_error.go` | Marks the errors a request causes as `csr.ErrInvalidRequest` (`refused`), and takes the mark from those of the issuer's own requests (`notRequested`) |
| `root.go`       | `NewRoot`: key + CSR + self-signed root                                                                                                          |
| `util.go`       | `Issuer.GenCert`: key, CSR, sign, write files (existing files renamed `.bak`)                                                                    |
| `README.md`     | Configuration and signing flow diagrams, per-extension source table (profile / SignRequest / CSR), validity envelope                            |

### Config

See README for a sample. Key rules: profile name = `SignRequest.Profile`
(`default` if empty); `issuer_label: "*"` profiles are wildcard. A populated
issuer `allowed_profiles` restricts the issuer to the listed profiles, named and
wildcard alike; empty keeps named profiles and no wildcard ones; a populated
list must include the issuer's `delegated_ocsp_profile` (`issuerHasProfile`,
XPKI-057). `expiry`/`backdate` are `csr.Duration`; `usages` names come
from `oid.KeyUsage`/`oid.ExtKeyUsage`; `allowed_extensions` lists what a
`SignRequest` and a CSR may supply, empty allows none and an unlisted one fails
the request (`IsAllowedExtention`, XPKI-049); `min_expiry`, optional, is the
shortest validity (`Validate`: 0 ≤ `min_expiry` ≤ `expiry`, refused in a
`delegated_ocsp_profile`); `allowed_fields` nil means copy the subject and
all SAN fields from the CSR (never its extensions); an `extensions` entry has a
raw `value` (`hex:`, `base64:` or bare) or typed `content`, and its `id` (as
every `allowed_extensions` entry) is dotted decimals or a name registered in
`oid`; `Validate` rejects repeated OIDs, OIDs that
collide with `policies`/`ocsp_no_check` (XPKI-050), and an extension whose
`GetValue` fails (a value that does not decode, content that does not
encode), so `LoadConfig` fails on it. `allowed_key_algorithms`
(`rsa`, `ecdsa`, `ed25519`, `ml-dsa`, case-insensitive, `mldsa` accepted)
restricts the CSR public key algorithm; empty keeps every key x509 can
certify, and `Validate` rejects unknown names (v1.1, D7). `IssuerConfig.Type` is the
`type` key in YAML and JSON (XPKI-058). AIA `crl_expiry`, `ocsp_expiry`, `crl_renewal` are
`time.Duration` with defaults applied through the `Get*` accessors; in JSON a
string (`"72h"`) or nanoseconds (`AIAConfig.UnmarshalJSON`).
`LoadConfig` reads the file and calls `ParseConfig(name, data, expander)`,
which decodes content (JSON, YAML or TOML by the extension of `name`, unknown
keys ignored) and expands it with the `configloader.Expander`: nil expands
nothing, so the configuration depends on the content only; `LoadConfig`
expands everything. `${ISSUER_ID}` is kept as `:ISSUER_ID` (`withIssuerID`)
unless the expander or the environment has a value for it. `ExpandConfig`
returns the content with its `${NAME}` replaced (`configfile.Expand`), with a
variable that is not set as an error. A null profile is
the error `empty profile: <name>` there and in `Config.Validate`.
`delegated_ocsp_key_algo` and `delegated_ocsp_key_size` select the delegated
responder key (`DelegatedOCSPKey`: ECDSA P-256 when no algorithm is set); both
are explicit, a size needs an algorithm, either needs `delegated_ocsp_profile`,
and `CreateIssuer` validates them (`validateDelegatedOCSPKey`).

### Field ownership in `Issuer.Sign`

- Profile: key usages, CA constraints, SKI, AIA/OCSP/CRL URLs (`${ISSUER_ID}`
  or `:ISSUER_ID` → issuer SKID), policies, OCSP no-check, `extensions`,
  expiry and backdate (NotBefore = now rounded to a minute minus backdate,
  default 5m; NotAfter = NotBefore + expiry, capped at the issuer NotAfter;
  `validityWindow`). `parentOf` caps it and refuses one that is over or
  shorter than `min_expiry`. Either is the request's error only when
  the request has a time (`asksValidity`) and the issuer lasts long enough for
  another one (`hasValidity`).
- `SignRequest` (trusted RA): `Subject` merge, `SAN` (non-nil replaces CSR
  SANs), `Extensions` (only those in `allowed_extensions`, others are rejected;
  a listed one may be profile-owned, such as a critical EKU),
  `NotBefore`/`NotAfter` (bounded: NotBefore ≥ now − backdate, NotAfter >
  NotBefore and now, min_expiry ≤ lifetime ≤ expiry; rejected otherwise, XPKI-054), `Profile`.
- CSR (untrusted): subject/SANs per `allowed_fields`, public key, and only
  extensions listed in `allowed_extensions` (empty = none; others are
  rejected). `csrDeniedExtensions` (SKI, KU, SAN,
  BasicConstraints, AKI, EKU, OCSP no-check) are always dropped; a listed AIA or
  CRL DP is dropped when the issuer generates one (XPKI-049).
- One extension per OID (XPKI-050). Raw extensions are kept in the order
  profile `extensions` > `SignRequest` > CSR (first per OID wins); a repeated
  profile OID fails `Sign`. Profile `policies`/`ocsp_no_check` then replace
  any raw copy (`setExtension`). For KU, EKU, basic constraints, SKI/AKI, SAN,
  AIA and CRL DP, a kept raw profile or `SignRequest` extension overrides the
  template-built value in `x509.CreateCertificate`; the CSR cannot supply
  these, except an AIA/CRL DP the issuer does not generate.

### Invariants

- Preview: `Issuer.Preview(req)` and `PreviewRoot(profile, cfg, req)` share
  every step with `Sign` and `NewRoot` (`requestProfile`, `certTemplate`,
  `parentOf`, `rootIssuer`, `rootRequest`), so a rule added to one is in
  both; keep new issuance rules in `certTemplate` or `parentOf`, not in `sign`.
  The CA key only gives its public key: `x509.CreateCertificate` signs with a
  `tbsRecorder`, a `crypto.MessageSigner` that keeps the TBSCertificate and
  fails. The serial number and validity differ from those of `Sign`, the
  signature is empty, and `PreviewRoot` has a placeholder public key (an RSA
  modulus that is not a product of two primes, so none is searched for).
- Prepared certificate: `Issuer.Prepare(req)` keeps the template and nothing of
  the request (extension identifiers and values are cloned, so a new field of a
  template that shares memory with the request needs a copy there); `Preview` is
  `Prepare` without the signature. `PreparedCertificate.Sign` signs that
  template under a one-token channel, which a waiting caller leaves with its
  context: one success closes the channel, then `ErrPreparedSigned`, also for a
  copy of the value; a failed signature gives the token back and may be
  repeated; `ErrPreparedExpired` after `MaxPreparedAge` (1 minute) or the
  NotAfter, by the same clock reading that `parentOf` gets. `parentOf` runs on
  the template in both steps, so it must stay idempotent.
- Errors of a request: `errors.Is(err, csr.ErrInvalidRequest)` is true for every
  refusal the request causes (`Sign`, `Prepare`, `Preview`, `PreviewRoot`,
  `NewRoot`, `GenCert`) and false for the signer, the provider, an expired CA and an invalid
  profile. A new refusal in `certTemplate`, `fillTemplate` or `parentOf` needs
  `refused(err)` when the request causes it, and a case in
  `request_error_test.go`. A check of a raw extension uses `extensionError`,
  since a profile extension wins over the one of the request (`ownsExtension`).
  `createError` finds whose value `crypto/x509` could not encode or parse, with
  two dry runs of `unsigned` (with and without the values of the request); an
  issuer or a profile at fault as well wins over the request. The errors of
  `parentOf` do not go through it. The
  requests the issuer makes itself (`newDelegatedResponder`,
  `validateDelegatedOCSPKey`) go through `notRequested`. The messages have
  `CertProfile.DisplayName`, set in code only, else the registered name; logs and
  the errors of a configuration (`Config.Validate`, `delegated_ocsp_profile`)
  keep the registered name.
- `Issuer.lock` guards `cfg.Profiles` only; `Issuer.Profiles` returns a
  copy. `Authority` keeps its issuer and profile maps in an immutable
  `registry` snapshot (`atomic.Pointer`); `AddIssuer` and `AddProfile`
  copy-on-write under `mu`, and a rejected `AddIssuer` (duplicate label,
  profile served by another issuer, nil profile) publishes nothing.
  Lookups are lock-free; `Profiles` and `Issuers` (sorted by label) return
  copies. A registered `*CertProfile` is shared with every reader and must
  not be modified; register a `Copy` instead (XPKI-055). OCSP responders (XPKI-051/052/053): `caResponder` is immutable
  after `CreateIssuer`; the delegated responder is an `atomic.Pointer`
  snapshot issued by `renewDelegated` in the renewal call `renewing` (an
  `atomic.Pointer[ocspRenewCall]` set by `startRenewal` with a CAS: one
  renewal at a time; callers that wait share its `done` channel and outcome,
  and a caller that does not wait registers nothing). A renewal started by a
  caller that read the `renewal` state before another renewal ended takes
  that renewal's outcome, a failure or a short-lived responder, instead of
  signing again within the retry interval.
  The renewal runs apart from its callers: under
  `context.WithoutCancel(ctx)` (the values of the starting caller's context,
  not its cancellation) and `ocspRenewTimeout` (1 minute), so a caller that
  leaves never fails it for the others, and a hung CA signer fails it and
  starts the retry interval. No lock is held around it, so the
  `renewLock` → `lock` order of XPKI-051 is gone. Renewal starts when the
  responder expires within `ocsp_expiry`. A `SignOCSP` caller with a
  still-valid responder never waits: within the retry window
  (`renewal.retryAt`, an atomic snapshot) it starts nothing, otherwise it
  starts or joins the renewal and signs with the cached responder. A caller
  without a valid responder (or `CreateDelegatedOCSPSigner`) waits for the
  renewal no longer than its context, and a caller whose context has already
  ended starts none. On renewal failure `SignOCSP` keeps the still-valid
  cached responder (retry after `ocspRenewRetryInterval`, 1 minute) and
  otherwise returns an error, never the CA key; `renewDelegated` rechecks the
  state the starting caller read, so a caller that read it before a failed
  attempt shares that failure. `CreateDelegatedOCSPSigner` returns the last
  error while renewal is overdue.
  `CreateIssuer`, and each issuance on the exact profile snapshot it signs
  with (`signWithProfile`), rejects a missing or CA delegated profile, one
  whose effective EKU lacks OCSP signing (a raw profile EKU extension is
  decoded and overrides `usages`), or one whose expiry does not exceed
  `ocsp_expiry` + `effectiveBackdate` + `delegatedValidityMargin` (1m)
  (`validateDelegatedOCSPProfile`). After a failed attempt the cached
  responder's validity and the retry interval are measured from when the
  attempt ended, not when it started. `fillTemplate` detects a
  responder from the effective EKU too (`isOCSPSigningTemplate`), so raw-EKU
  responders get no OCSP/CRL URLs. `renewWaitHook` is a test-only seam.
  Delegated responses cap `NextUpdate` at the responder's `NotAfter`.
- ML-DSA issuers (v1.1): `CreateIssuer` accepts an ML-DSA signer
  (`certutil.NewKeyInfo`: type `ML-DSA`, `KeySize` 44/65/87, `Hash` 0) and
  `sigAlgo` is `x509.MLDSA44/65/87`; certificates and CRLs are signed by
  `crypto/x509` with the whole TBS. `SignProof` signs the data itself with
  an ML-DSA key (nil options) and `VerifyProof` switches on the public key
  type (`mldsa.Verify`; an unknown type is an error, not a panic).
  OCSP (D5): `SignOCSP` signs with any responder key through
  `certutil.CreateOCSPResponse`, so an ML-DSA CA key signs when no delegated
  profile is set. The delegated responder key is in-memory and of the
  configured algorithm, P-256 by default, whatever the CA key is.
  `signWithProfile` rejects a
  CSR whose public key algorithm the profile's `allowed_key_algorithms`
  does not list (`public key algorithm X is not allowed by profile P`), and
  `validateDelegatedOCSPProfile` applies that to the responder key, in
  `CreateIssuer` and before each issuance. Both also reject an ML-DSA certificate
  with a key usage RFC 9881 forbids (`mldsaForbiddenKeyUsage` in `extensions.go`:
  `profile P: key usage not allowed for an ML-DSA key: ...`), rejected and not
  adjusted. `checkMLDSATemplate` reads the final template, so a raw key usage
  extension from the profile or the `SignRequest` counts and replaces `usages`.
- Context (v2): `NewAuthority`, `NewIssuer`, `NewIssuerWithBundles`, `NewRoot`
  and `Issuer.GenCert` take `ctx` for the provider that loads, generates or
  exports the key. `Issuer.Sign`, `SignProof`, `SignOCSP` and
  `CreateDelegatedOCSPSigner` take `ctx` for the CA signature (roadmap item
  1): `sign` binds it to the CA key for `x509.CreateCertificate`
  (`cryptoprov.BindContext`), `SignProof` uses `cryptoprov.SignContext`, and
  `SignOCSP` passes it to `certutil.CreateOCSPResponse`; it bounds the wait
  for a delegated responder renewal, not the renewal (see above).
- `AllowedNames` is matched against every common name of the final subject, after
  `csr.PopulateName` (`subjectCommonNames`): `pkix.Name.CommonName` has only the
  last one, and all of `Subject.Names` is signed. One that is not a string is
  refused; a subject without a common name passes.
- Profiles must be `Validate()`d before use (compiles regexes; `LoadConfig` does).
- `Copy()` methods are shallow for `*CertProfile`.
- Metrics: `metricskey.PerfCAOperation`, `PerfCASignRequest`.

Tests: `authority_test.go` (suite) generates a 3-level chain with `testca`
into `/tmp/xpki/certs/*` referenced by `testdata/ca-config.dev.yaml`; its
providers are in memory (`cryptoprov.New(inmemcrypto.NewProvider(), nil)`),
since the suite loads its keys from PEM. Only `TestNewRoot`
(`root_kms_test.go`, `!xpki_without_aws`) generates its root keys in
local-kms, an ECDSA and an ML-DSA one: it
loads the AWS KMS provider itself and is gated by `testenv.RequireTCP`;
`TestShakenRoot`/`TestIssuerSign` use `inmemcrypto`, so the rest of the
package runs without fixtures and in every build (XPKI-100). SoftHSM is not
used.
`testdata/invalid_*.json` drive validation errors; `testdata/csrprofiles/*.yaml`
are used by `cmd/hsm-tool` tests (lowercase `names` keys, see csr invariants);
`csrprofiles/mldsa_server.yaml` is the ML-DSA request sample (`algo: ML-DSA`,
`size: 65`); `csrprofiles/shaken_sp.yaml` has a typed `tn auth list`
extension. `testdata/ca-config.extensions.yaml` and `.json` are the profile
sample with typed extensions (and `.toml`); `extensions_typed_test.go` loads them, issues
with the profile, checks load-time rejection of invalid extensions, and
decodes the policies the issuer writes with `oid.CertificatePolicies`.
`ocsp_coverage_test.go` verifies direct responses and cached delegated responders
with fresh `testca` certificates. `ocsp_responder_test.go` covers fresh
delegated creation (with a deadline), renewal, renewal failure with and without
a valid cache (a failing or gated `countingSigner`), the retry interval,
waiters sharing a failure, a CA expiring within `ocsp_expiry`, profile
validation, `NextUpdate` capping, and synchronized concurrent cold
start/renewal; `issuer_test.go`
`TestNewIssuerDelegatedOCSP` builds one from files. `mldsa_test.go` covers
ML-DSA roots (`NewRoot`) and issuers for every parameter set: ML-DSA and
ECDSA leaves verified with `x509.Verify`, proofs, CRLs, a classical issuer
certifying an ML-DSA key, OCSP on an ML-DSA issuer (`TestMLDSAIssuerOCSP`: the CA
key, a default P-256 responder read by `ocsp.ParseResponse`, an ML-DSA responder of
every parameter set, read by `certutil.ParseOCSPResponse`), a classical CA with an
ML-DSA responder, the responder key settings (`TestDelegatedOCSPKeyConfig`), the
RFC 9881 key usage rule (`TestMLDSAKeyUsage`), and `allowed_key_algorithms`. `ocsp_bench_test.go` has
`BenchmarkSignOCSP` (warm sign/lookup), `BenchmarkDelegatedOCSPRetryWindow`
and `BenchmarkDelegatedOCSPCreate`. `issuer_coverage_test.go` exercises proof signatures, extension
policies, and internal template validation. `issuer_policy_test.go` covers the
AU1 issuance policy with hostile signed CSRs (profile-owned OIDs, SAN bypass,
allow-list/omit matrix, issuer-generated CRL DP), extension precedence, and
`validityWindow` against a fixed clock. `config_test.go` has the
`allowed_profiles` named/wildcard × nil/empty/populated matrix.
`config_formats_test.go` loads one configuration as JSON, YAML and TOML, checks
the `.toml` fixtures against the `.yaml` ones, and covers `ParseConfig` with and
without an expander. `allowed_names_test.go` has subjects with several common
names, for `Sign`, `Preview` and `Prepare`. `preview_test.go` compares previews with what `Sign` and
`NewRoot` issue, with a signer that fails the test when it signs.
`prepare_test.go` compares the bytes that are signed with those that were
prepared, with a changed request, simultaneous calls, a failed signature, and
`testing/synctest` for the age and for waiting callers; it has
`BenchmarkIssuerSign` (`Sign`, `PreviewSign`, `PrepareSign`), and
`prepare_internal_test.go` the self-signed issuer of a root.
`request_error_test.go` has each refusal of a request and each failure of the
issuer that reads like one, for `Sign`, `Preview`, `PreviewRoot` and `NewRoot`.
`sign_context_test.go` covers the context of the signing path: `Sign`,
`SignProof` and `SignOCSP` with a cancelled context never reach the CA key
and start no renewal, a renewal outlives a caller cancelled inside the CA
signature (`TestDelegatedOCSPRenewalOutlivesCaller`), a caller queued behind
a blocked renewal leaves at its deadline (`TestDelegatedOCSPWaiterDeadline`),
and requests with deadlines shorter than a renewal keep signing with the
cached responder while one renewal runs
(`TestDelegatedOCSPSlowRenewalShortDeadlines`). `countingSigner`
(`ocsp_responder_test.go`) is a `ContextSigner` whose gate also opens when
the context ends; `renewedFrom` waits for a background renewal to publish
its outcome.

## Package certutil

Certificate, PEM, key and chain helpers plus a CFSSL-derived bundler.

### Files

| File            | Role                                                                                                                                                            |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pem.go`        | Parse/encode certificates, public and private keys (PKCS#8 → PKCS#1 → SEC1; RSA/ECDSA/Ed25519/ML-DSA parse, RSA/ECDSA/ML-DSA encode, ML-DSA as PKCS#8 seed form; legacy `Proc-Type: 4,ENCRYPTED` decrypt) |
| `pkcs8.go`      | `decryptPKCS8`: `ENCRYPTED PRIVATE KEY` with PBES2 + PBKDF2 (HMAC-SHA1/224/256/384/512) + AES-128/192/256-CBC, used by `GetKeyDERFromPEM`                        |
| `bundler.go`    | `Bundler`, options (`WithKeyUsages`, `WithBundleFlavor`, `WithAIA`, `WithHTTPClient`, `WithSystemRoots`), `Chain`, `Bundle`/`BundleContext`, `ChainFromPEM[Context]`, AIA fetch, expiry checks, `IntermediateStash` |
| `bundle.go`     | `Bundle`/`BundleStatus`, `VerifyBundleFromPEM`, `LoadAndVerifyBundleFromPEM`, `BuildBundle`, `FindIssuer`, `SortBundlesByExpiration`                            |
| `hash.go`       | Hash name maps, `Digest`, `SHA1*`, `SHA256*`, `HashToHex/Base64URL`, `ParseHexDigestWithPrefix`                                                                 |
| `cert_id.go`    | `GetThumbprintStr` (SHA-1 of DER), `GetSubjectKeyID`, `GetAuthorityKeyID`, `GetSubjectID`, `GetIssuerID`                                                        |
| `keyinfo.go`    | `KeyInfo`, `NewKeyInfo` (RSA/ECDSA/ML-DSA from signer, decrypter or JWK; ML-DSA: `Type` `ML-DSA`, `KeySize` 44/65/87, `Hash` 0), `KeyTypeRSA/ECDSA/MLDSA`       |
| `pqc.go`        | `IsPostQuantumKey` (key, signer, decrypter; nil-safe), `IsPostQuantumSignatureAlgorithm`, `IsPostQuantumCertificate` (key or signature algorithm)                 |
| `name.go`       | `NameToString` (OpenSSL-style DN)                                                                                                                               |
| `ocsp.go`       | `CreateOCSPRequest` (nil certificate/issuer or unavailable hash is an error; the issuer must carry crt's issuer name and its key must verify crt's signature, SHA-1 allowed, XPKI-121; CertID with both issuer hashes, XPKI-131); `CreateOCSPResponse`, `ParseOCSPResponse[ForCert]` (ML-DSA, see invariants); `VerifyOCSPResponder` (responder authorization and CertID, see invariants) |
| `revocation.go` | `CheckOCSP` (POST, SHA-256 CertID, `VerifyOCSPResponder`, `NextUpdate`), `CheckCRL` (`checkIssuer` before the request; CRL issuer name, signature, `NextUpdate`, `checkCRLScope` and `checkIssuingDistributionPoint`: no delta or indirect CRL, IDP scope, no unknown critical CRL or entry extension; then the serial), `FetchCRL`, `fetchHTTP` (status 200, `DefaultRevocationTimeout`, `MaxOCSPResponseSize`, `MaxCRLSize`) |
| `extensions.go` | `FindExtension*`, `IsOCSPSigner`, `HasOCSPNoCheck`                                                                                                              |
| `random.go`     | `RandReader`, `Random`, `RandomString` (panic on RNG failure)                                                                                                   |

### Invariants

- OCSP responses: `golang.org/x/crypto/ocsp` neither signs with nor
  verifies ML-DSA, so `CreateOCSPResponse` gives a classical key to
  `ocsp.CreateResponse` unchanged, and for an ML-DSA key lets it encode the
  response with `unsignedOCSPSigner` (an ECDSA placeholder, empty signature),
  signs the `tbsResponseData` as the message with nil options (the provider
  contract) and sets the `id-ml-dsa-*` algorithm with no parameters.
  `ParseOCSPResponseForCert` sends everything that is not an ML-DSA basic
  response to x/crypto, malformed input and trailing data included. For ML-DSA
  it rejects algorithm parameters (RFC 9881), lets x/crypto read the fields of a
  copy without certificates and with no issuer, then verifies by its rules: an
  embedded certificate (the first) must verify the response and, when `issuer`
  is set, be signed by it; otherwise `issuer` verifies the response when set. A
  failed check is an `ocsp.ParseError`, as in x/crypto. The parsers do not
  check the EKU and validity of a responder or the issuer hashes of the
  CertID, also as in x/crypto.
- OCSP responder authorization (roadmap item 11, RFC 6960 §4.2.2.2): the
  opt-in `VerifyOCSPResponder(res, issuer)` checks a parsed response,
  classical or ML-DSA, from either parser. With no embedded certificate, or
  one with the issuer's SPKI, the issuer's key verifies the response. Any
  other embedded certificate is a delegated responder
  (`checkDelegatedOCSPResponder`): its issuer name is the issuer's subject, it
  has `id-kp-OCSPSigning` (`IsOCSPSigner`; `anyExtendedKeyUsage` does not
  count), it is valid at `time.Now()` (deliberately not at `ThisUpdate`, so
  an expired responder's key cannot backdate a response), the issuer's key
  verifies it (`CheckSignature`, SHA-1 accepted) and its key verifies the
  response. The signatures are verified again, so a response parsed without
  an issuer is covered. `checkOCSPCertID` decodes `res.TBSResponseData` (the
  signed bytes) into `ocspResponseData` and takes the first response for
  `res.SerialNumber`, the one both parsers report. Its CertID hash must be
  SHA-1/256/384/512 (`ocspHashes`), and its name and key hashes must equal
  `ocspIssuerHashes(issuer)`, compared in constant time. The function does
  not check the ResponderID, the issuer's own chain or validity, the
  freshness of `ThisUpdate`/`NextUpdate`, or a locally trusted responder.
  `CreateOCSPRequest` shares `ocspIssuerHashes` and sends `issuerNameHash`,
  which was empty up to v2.0.324 (XPKI-131), so its request is byte for byte
  that of `ocsp.CreateRequest`.
- `CreateOCSPResponse` returns an error for a nil or typed
  nil signer and an uninitialized ML-DSA key. It takes `ctx` (v2): a classical
  key signs through `ocsp.CreateResponse` with `signctx.Bind`, an ML-DSA key
  through `signctx.Sign`, so an ended context fails either way before the key
  is used.
- Chain building: `certs[0]` is the leaf; `Force` only checks each cert is
  signed by the next; `Optimal` runs `x509.Verify` against the root and
  intermediate pools, fetches AIA intermediates on unknown authority when
  `WithAIA(true)`, ranks chains shortest-then-longest-expiring, and strips the
  root unless the leaf has OCSP servers and the chain is ≤ 2. "Expiring" is
  less than 720h left.
- Trust roots (XPKI-041): the flavor defaults to `Optimal` with trust roots
  (explicit roots or `WithSystemRoots(true)`) and `Force` without them; the
  last `WithBundleFlavor` wins. `NewBundler` rejects `Optimal` without trust
  roots and unknown flavors. System roots are trusted only through
  `WithSystemRoots`, which adds explicit roots to `x509.SystemCertPool()`.
  `VerifyOptions().Roots` is never nil, and an `Optimal` `Bundle` without a
  root pool fails, so no path verifies against ambient system trust.
- AIA fetch (XPKI-037, XPKI-039): each request uses `NewRequestWithContext`
  with the `BundleContext` context and a deadline of the client `Timeout`, or
  3s when it is zero. Only a 200 response of at most 1 MiB is parsed, and the
  body is never logged. Each URL is requested at most once per `Bundle` call,
  including failures; the next call retries. A done context stops the
  traversal and the returned error matches `ctx.Err()`.
- Concurrency (XPKI-035): a `Bundler` is safe for concurrent `Bundle`,
  `ChainFromPEM` and `VerifyOptions` calls. `mu` (RWMutex) guards the root
  pool, the intermediate pool and the known issuers. Each call reads a
  `snapshot` and verifies without the lock. `verifyChain` adds intermediates it
  verified to a private clone and publishes them once with `learn`, which
  copies the map and installs the clone, or merges into a copy of the current
  pool when another call published first. A pool or map once read is never
  modified, so `VerifyOptions` returns a snapshot. The pools are unexported
  since v2: `RootPool()` and `IntermediatePool()` return copies of the
  current ones and `IsKnownIssuer(cert)` reads the known issuers. Learning costs one pool clone per newly learned
  intermediate (O(pool)); warm calls take only the read lock. Concurrent
  misses on one issuer each fetch its URL, at most once per call, with no
  cross-call coalescing. RSA, ECDSA and ML-DSA leaf keys are accepted
  (`isSupportedLeafKeyAlgorithm`; anything else is `unsupported key`), and a
  given key must `Equal` the leaf's public key (`key mismatch`).
- Input (XPKI-036, XPKI-042): `Bundle`/`BundleContext` of a nil or empty list
  returns an error matching `ErrNoCertificates`, and a nil entry is an error.
  `BuildBundle` rejects a nil `Chain` or `Cert` (the latter wraps
  `ErrNoCertificates`), treats a nil `Status` as empty, and accepts a rootless
  `Force` chain (empty `RootCert`/`RootCertPEM`).
- `SortBundlesByExpiration` (XPKI-038) returns a new slice, stably sorted by
  `Expires` descending with nil bundles last; the input slice is not
  reordered and the bundles are shared. `ExpiresInHours` truncates toward
  zero (XPKI-045).
- Encrypted keys (XPKI-043): `GetKeyDERFromPEM` decrypts legacy RFC 1423 PEM
  and PKCS#8 PBES2 with PBKDF2 (HMAC-SHA1 default, SHA-224/256/384/512, at
  most 10,000,000 iterations, `keyLength` must match) and AES-CBC. PBES1,
  PKCS#12 PBE, scrypt, DES/3DES and other ciphers return
  `unsupported PKCS#8 encryption: …`. A nil password fails with `encrypted
  private key`; a wrong password (bad padding, or plaintext that is not one
  RFC 5958 `PrivateKeyInfo` structure, XPKI-115) matches
  `x509.IncorrectPasswordError`; the key inside is parsed afterwards by
  `ParsePrivateKeyDER`.
- Process-global: `IntermediateStash` (fetched intermediates written `0644`),
  `RandReader`. The `HTTPClient` variable, never read since XPKI-044, was
  removed in v2; use `WithHTTPClient`. Default AIA client timeout 3s.
- `ParseChainFromPEM` returns the parsed prefix and an error on trailing garbage.

Tests: `testdata/` holds a Mozilla root bundle, 229 intermediates, test server
chain and hash fixtures; `testdata/pkcs8/` holds OpenSSL-generated
plain and encrypted (password `xpki-test`) RSA/EC/Ed25519 PKCS#8 keys,
including unsupported des3/scrypt/PKCS#12 samples. `pkcs8_test.go` also
builds PBES2 structures in Go for the PRF × AES matrix, malformed
parameters and DER plaintexts that are not a `PrivateKeyInfo`. `testdata/pqc/`
holds OpenSSL 3.5.5 ML-DSA interoperability vectors (seed-form PKCS#8 keys,
SPKIs, CSRs, self-signed certificates, OCSP responses and one seed-and-expanded
key Go rejects; its README has the commands), checked by `pqc_test.go` together
with the detection helpers and mixed classical/ML-DSA chains from `testca`, and
by `ocsp_mldsa_test.go`, which also round-trips responses for every parameter set
and status, records what x/crypto cannot do, and rejects hostile responses.
`ocsp_responder_test.go` runs every `VerifyOCSPResponder` rule for ECDSA and
ML-DSA keys on responses the parsers accept (a client certificate, any or no
EKU, an expired or future responder, a responder of another CA or of the CA
name with another key, CertIDs naming another name or key, every CertID
hash), plus the input errors on re-signed response data; the OpenSSL vectors
and the `authority` OCSP tests (`parseDelegated`, `mldsa_test.go`,
`ocsp_coverage_test.go`) pass it too.
`TestKeyInfoKMS` (`keyinfo_kms_test.go`, `!xpki_without_aws`) is the only
fixture test: it is gated with
`testenv.RequireTCP` on local-kms `:14556`, where it reads an ECDSA and an
ML-DSA key; `TestKeyInfoOpaqueKeys` covers
opaque signers without KMS. `bundle_input_test.go` covers the nil/empty
input contracts of `Bundle`, `BuildBundle`, `SortBundlesByExpiration` and
`CreateOCSPRequest`.
`bundler_coverage_test.go` uses fresh `testca` chains, temporary files and local
HTTP servers for AIA fetching, caching, validation, and expiry behavior; it
restores `IntermediateStash` and runs serially. `bundler_aia_test.go` uses a
per-path counting AIA server for response limits, stalls, cancellation,
per-traversal request counts (`BenchmarkBundlerAIAFailingURL`) and log
content; `export_test.go` exposes the body limit and `learn` (`Learn`).
`bundler_concurrency_test.go` shares one Bundler across goroutines released
together (warm hits plus two AIA chains, run with `-race`), covers `learn`
merging with a stale snapshot and nil set-up fields, and holds
`BenchmarkBundle` (warm serial/parallel and learning cost at pool sizes
0/100/1000). Its tests leave `IntermediateStash` empty and run in parallel. `bundler_roots_test.go`
covers flavor/root resolution and re-runs itself in a subprocess with
`SSL_CERT_FILE`/`SSL_CERT_DIR` set to a generated root to test system trust
(skipped on darwin/windows). `bundler_ranking_test.go` tests
internal chain selection. `pem_coverage_test.go` covers malformed encodings
and file errors without adding private-key fixtures.

## Package jwt

Self-contained JWS/JWT: HS256/384/512, RS256/384/512, ES256/384/512,
ML-DSA-44/65/87 (RFC 9964).

### Files

| File        | Role                                                                                                                                                                                    |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `token.go`  | `Token`, `VerifyConfig`, `ValidClaims`, `DecodeSegment`/`EncodeSegment`                                                                                                                 |
| `jwt.go`    | Interfaces, `ProviderConfig`, `LoadProvider`, `NewProvider`, `MustNewProvider`, `NewProviderFromCryptoSigner`, `NewProviderWithSymmetricKey`, `WithHeaders`, `provider.Sign/ParseToken` |
| `sign.go`   | `SignerInfo`, alg selection from key, HMAC signer (constant-time verify), `VerifySignature`                                                                                             |
| `parser.go` | `TokenParser` (`Parse`, `ParseWithClaims`, `ParseUnverified`), `ParserConfig`, `RemoteKeySetConfig` (`jwks_client`), `NewParser` (JWKS-backed)                                          |
| `claims.go` | `Claims`, `MapClaims` getters/validation, `NumericDate`, `Audience`, `CreateClaims`, `TimeNowFn`, `DefaultTimeSkew`                                                                     |
| `jwks.go`   | `KeySet`, `AlgorithmKeySet`, `StaticKeySet`, `RemoteKeySet` (lazy fetch, cache lifetime, background refresh, stale keys on error, inflight coalescing, refresh cooldown), `RemoteKeySetOption`s, `ErrKeyNotFound`, `ErrAmbiguousKey` |
| `httpcache.go` | `cacheLifetime`: the freshness lifetime that JWKS response headers state for a private cache (RFC 9111)                                                                                 |

### Invariants

- Alg from key: RSA ≥4096 → RS512, ≥3072 → RS384, else RS256; P-521 → ES512,
  P-384 → ES384, else ES256; ML-DSA → the algorithm named after its parameter
  set. HS256 key ring: seeds are SHA-256'd, `kid` header
  set; `NewProvider` errors if `kid` is not in `keys`.
- Context: `Signer.Sign(ctx, claims)` reaches the key through
  `signJWT(ctx, …)` and `SignerInfo.sign(ctx, …)`, which call
  `cryptoprov.SignContext` (v2, roadmap item 1).
- ML-DSA: `sign` passes the JWS signing input itself with nil options (the
  provider contract), and `VerifySignature` calls `mldsa.Verify` with an empty
  context; there is no hash. `mldsaKeyFits` requires an initialized
  `*mldsa.PublicKey` of the algorithm's parameter set, so an uninitialized key,
  on which `crypto/mldsa` panics, is an error; `NewSignerInfo`, for the private
  key too, `publicKeysToJWK` and `dpop.Thumbprint` check that as well. `jose`
  marshals the `jwk` header as `AKP` with `alg` from the parameter set.
- Default expiry 60m, `DefaultNotBefore` −2m, `DefaultTimeSkew` 5m on
  `iat`/`nbf` only. `ExpectedAudience` means all listed values present.
  Issuer/subject compared case-insensitively.
- Every provider's `ParseToken` accepts only tokens whose `alg` is its own
  signing algorithm (`ValidMethods`, XPKI-112): the HS256 key ring rejects
  HS384/HS512 tokens signed with a ring key, and an RS256 provider rejects
  RS384/RS512 tokens signed with its private key. `provider.ParseToken`
  requires `kid` for HS tokens, except for
  `NewProviderWithSymmetricKey` (XPKI-066): it signs without a `kid` unless
  `WithHeaders` sets a nonempty string one, and verifies with its single key
  only tokens with no `kid` or that `kid`
  (`allowNoKid`); any other `kid`, including an empty or non-string one, is
  `unexpected kid`. `parser.ParseToken` refuses HS. `alg: none` is rejected.
  Numeric `kid` headers are stringified.
- The protected header is `typ`, `alg` and the `WithHeaders` entries (`kid`
  for the key ring, `jwk` for asymmetric keys); no header `jti` is generated
  (XPKI-073). A token identifier is the payload `jti` claim, set by the
  caller (`CreateClaims` takes it); `Sign` never adds one, so identical
  claims sign to identical HS/RS tokens.
- `Sign` writes `exp`, `iat` and `nbf` as NumericDate whatever their Go
  type (`time.Time`, `*time.Time`, `NumericDate`, RFC 3339 or numeric
  strings, numbers) with `MapClaims.NormalizeTimeClaims` on a copy of the
  claims (`accesstoken.Sign` uses the same method); a value `MapClaims.Time`
  cannot parse, or a zero time, is a `Sign` error that leaves the map
  unchanged. `MapClaims.Time` reads
  NumericDate, `time.Time`, `*time.Time`, `NumericDate`/`*NumericDate`,
  numeric strings, RFC 3339 strings (what `json.Marshal` writes for a
  `time.Time`) and the legacy `2006-01-02T15:04:05.000-0700` layout, so a
  string time claim is validated rather than skipped (XPKI-109). A `uint64`
  above `MaxInt64`, a float outside int64, or a numeric string or
  `json.Number` outside int64 is nil (DEBUG log), never a wrapped negative
  time, so `NormalizeTimeClaims` rejects it too. The unexported `timeClaim`
  distinguishes an absent claim from a present one that is not a time;
  `VerifyExpiresAt`/`VerifyIssuedAt`/`VerifyNotBefore`, and so `Valid`,
  reject the latter (`invalid exp claim: ...`) instead of skipping the check
  (XPKI-125).
- Headers (XPKI-104): every constructor creates `headers` before applying
  options, and `validateHeaders` runs after them. An `alg` header other than
  the signing algorithm is a constructor error. With HS keys (`NewProvider`
  key ring, `NewProviderWithSymmetricKey`) a `kid` header must be the signing
  key's ID. Asymmetric providers accept any `kid`, and `typ`, `jwk` and other
  headers stay overridable (dpop sets `typ`). `NewProviderWithSymmetricKey`
  rejects an empty key and copies it.
- Key selection (XPKI-071/072, `selectKey`): a key is eligible when its JWK
  `use` is empty or `sig` and, when the alg is known, its type/curve and JWK
  `alg` fit it (RS* → RSA, ES256/384/512 → P-256/384/521; other algs have no
  eligible key; ML-DSA-* → an initialized ML-DSA key of that parameter set). A
  `kid` selects `KeySet` entries with that `KeyID`, else
  `StaticKeySet.PublicKeys` by RFC 7638 SHA-256 thumbprint (base64url); an
  empty `kid` considers all entries of both lists. Exactly one eligible key
  must remain, otherwise `ErrKeyNotFound` / `ErrAmbiguousKey` (wrapped).
  `PublicKeys` accepts only `*rsa.PublicKey`, `*ecdsa.PublicKey` and an
  initialized `*mldsa.PublicKey`; anything
  else fails every lookup. `parser.ParseToken` passes the token alg through
  `AlgorithmKeySet.GetKeyForAlgorithm`; plain `GetKey` checks only `use`.
- `RemoteKeySet` cache lifetime (roadmap item 5): a successful fetch caches
  the keys for the lifetime its response states to a private cache
  (`cacheLifetime`: `max-age`, else `Expires` minus `Date`, less the
  response age, `responseAge`: the greater of `Age` and now minus `Date`,
  RFC 9111 §4.2.3, so a response that is already stale when it arrives gets
  the minimum; `no-cache`, `no-store` and invalid values state zero; `s-maxage` and other
  directives are ignored), bounded by `WithMinCacheTTL` (default 5m) and
  `WithMaxCacheTTL` (default 1h, also the lifetime when none is stated), and
  never shorter than the cooldown, so the expiry never finds the refresh
  throttled. State under `mu`: `expiresAt`, `refreshAt` (expiry minus a
  quarter of the lifetime) and `serveUntil` (`expiresAt`, or `expiresAt` +
  `WithStaleIfError`, default 24h, after a fetch that failed at or after
  `refreshAt`; an earlier, miss-driven failure grants no grace, so a lookup
  after the expiry still waits for a fetch). A lookup before
  `serveUntil` uses the cache without waiting; at or after `refreshAt` it
  also starts a background fetch (`refreshAhead`) when none is in flight and
  the cooldown has passed, so a failing endpoint is retried once per
  cooldown while the keys are served. A lookup at or after `serveUntil`
  waits for a fetch. `outcomeLocked` is what a lookup that cannot wait for
  another fetch gets: the cached keys with the last fetch error, if any,
  while they may be served, else no keys and `JWKS keys expired at <time>:
  <fetch error>`. `GetKeyForAlgorithm` returns the fetch error only when no
  returned key fits. The background fetch is the same `refresh` goroutine as
  a miss-driven one, bounded by the fetch timeout; there is no ticker, so an
  unused set starts no goroutine. A failed fetch with cached keys logs a
  WARNING (`reason=jwks_refresh`).
- `RemoteKeySet` (XPKI-070) refetches when no usable cached key fits the
  lookup, at most once per `WithRefreshCooldown` (default 10s, measured from
  the end of the previous fetch, successful or not; 0 disables). Inside the
  cooldown a miss fails from the cache, or with `JWKS refresh throttled after
  failure: <outcome error>`. Each fetch is bounded by `WithFetchTimeout` (default 10s, applied
  as a context deadline even with an injected `WithHTTPClient`) and
  `WithMaxResponseSize` (default 1 MiB, larger bodies rejected); response
  bodies are never echoed in errors. The shared fetch runs on the set's
  lifetime context, so cancelling one waiter does not cancel it. `refresh`
  publishes cache/`lastFetch`, bumps the `fetches` counter and clears
  `inflight` before waking waiters. A lookup whose cache snapshot predates a
  completed fetch (`keysFromCache` returns the counter) shares that fetch's
  result instead of starting another, so coalescing holds with cooldown 0.
  The read limit is `maxResponseSize+1` except at `math.MaxInt64`.
  `NewParser` passes `ParserConfig.JWKSClient.Options()` (nil: the defaults);
  in `RemoteKeySetConfig` a zero field keeps the option's default, so the two
  options for which zero means something, `refresh_cooldown` and
  `stale_if_error`, are pointers (`"0s"` disables throttling or the grace
  period). Durations are `csr.Duration` (JSON numbers are seconds).
  `ParseWithClaims` verifies the signature before
  validating claims. `MapClaims.Int/Int64/UInt64` return 0 (DEBUG log) on
  overflow, negative-to-unsigned, or parse failure. `NumericDate` and
  `MapClaims.Time` accept fractional seconds and truncate to whole seconds
  with exact arithmetic (`parseNumericDate`), so a fractional `exp` is
  still validated.
- `MustNewProvider` panics; `TimeNowFn` is a mutable global used by tests.
- `NewProvider`, `LoadProvider` and `MustNewProvider` take `ctx` (v2) for
  `Crypto.NewSignerFromPEM`, which resolves a `pkcs11:` URI in
  `ProviderConfig.PrivateKey`; the context is not kept.
- go-jose v4 is used only for `JSONWebKey`/`JSONWebKeySet` types.

Tests: `testdata/jwtprov*`, `oidc_parser*` (Google/Cognito JWKS snapshots),
embedded real ID tokens; `Test_SignPrivateKMS` (`jwt_kms_test.go`,
`!xpki_without_aws`) needs local-kms on `:14555`
(`kmsConfig`, `localKMSAddr`) and is gated by `testenv.RequireTCP`: it signs
with an ECDSA key (`ES256`) and an ML-DSA key (`ML-DSA-65`) of the emulator; every
other jwt test is fixture-free. `parser_coverage_test.go` covers
configuration files, malformed tokens, real symmetric/asymmetric signing, the
standalone symmetric provider (round trip, wrong key, tampering, kid policy,
header options), key-ID types, and claim conversions.
`TestProviderHeaderValidation` (`jwt_test.go`) covers the header checks of the
config and crypto-signer constructors. `sign_policy_test.go` covers the
header without `jti`, the algorithm pin of every constructor (hand-signed
HS384/HS512 and RS384/RS512 tokens with the provider's own key) and time
claim normalization; `TestValid_RFC3339TimeClaims` (`claims_test.go`) covers
string time claims in `Valid`.
`mldsa_test.go` covers ML-DSA through a contract-enforcing provider key: provider
and parser round trips in both directions with go-jose as the independent RFC 9964
implementation, `AKP` JWKS (static and over HTTP), key selection, the algorithm pin,
and verification failures. `jwks_test.go` has table tests for key selection, parser round trips with
kid-less tokens and `PublicKeys`, and `RemoteKeySet` behavior against a
local `httptest` JWKS server (`jwksServer`: mutable body/status, a request
gate for stalled fetches, response headers, and `maxActive`, the peak of
requests answered at once). `jwks_cache_test.go` covers
the cache lifetime: header-derived lifetimes and their bounds, the background
refresh ahead (not before the last quarter, it does not wait, picks up an
added key, drops a removed one), the wait after expiry, an early miss-driven
failure that grants no grace, the stale-if-error grace period and its end,
and a concurrent run across expiries that checks fetches never overlap; it
drives a manual
`testClock` through `export_test.go` (`SetClock`, `Fetches`, `CacheTTL`,
`Inflight`), and pins the response `Date` to the clock where a test sends
cache headers. `httpcache_test.go` is the `cacheLifetime` header table.
`jwks_internal_test.go` drives the cooldown with
the unexported `RemoteKeySet.now` clock, calls `keysFromRemote` with a stale
snapshot count, and checks the option defaults and `ParserConfig.JWKSClient`
(`testdata/oidc_parser_jwks_client.yaml`, JSON, absent and negative values).
`jwks_bench_test.go`
(`BenchmarkRemoteKeySet`) reports `fetches/op` for known, repeated-unknown
and parallel unique-unknown kids.

## Packages jwt/dpop, jwt/accesstoken, jwt/oauth2client, dataprotection

- **dpop**: `dpop.go` constants (`HTTPHeader`, `DefaultExpiration` 10m,
  `CnfThumbprint`, `ClaimAccessTokenHash`) and `AccessTokenHash` (ath =
  base64url SHA-256), `keys.go` P-256 JWK generate/load/save
  (`<folder>/<thumbprint>.jwk`, 0600), `signer.go` proof signer (`typ:
  dpop+jwt`, `jwk` header, 22-character jti, htu keeps `RawPath`),
  `verify.go` rules in order: compact proofs decode the protected header
  first with go-jose's case-sensitive `json` fork (so a private `jwk` or
  HMAC `alg` is a DPoP error, not a go-jose parse error, and `TYP` is not
  `typ`); JSON JWS is parsed so more than one signature is `token
  contains multiple headers`; then `typ`, public `jwk`, alg in the
  asymmetric allow-list (RS\*, PS\*, ES\*, EdDSA, ML-DSA-\*); the signature is verified
  by go-jose with the embedded JWK **before** any claim is read (go-jose
  rejects a key type/curve that does not fit the alg), and claims are
  decoded case-sensitively like `GetTokenInfo`; then
  `jti`/`htm`/`htu`/`iat` present, `htu` equal after `htu.go`
  normalization, `iat` within 10m, exp/nbf, optional iss/sub/aud, the
  nonce (`NonceSource`, or the caller's `ExpectedNonce`; never both),
  `ath` when `VerifyConfig.AccessToken` is set (which requires
  `ExpectedThumbprint`: `ath` alone is computable by a token thief), proof
  thumbprint equal to `ExpectedThumbprint` (constant time), and last `ReplayCache.Add`, so only a
  fully valid proof consumes its jti. `ReplayCache` is opt-in (nil = no
  replay detection). The key is base64url SHA-256 of thumbprint + jti
  (fixed 43 bytes), retained through `iat + DefaultExpiration` or `exp` if
  earlier, inclusive. `replay.go` `MemoryReplayCache`: one mutex, map plus
  expiry min-heap, evicts entries whose expiry is before now on every `Add`, fails closed with
  `ErrReplayCacheFull` at capacity (default 100000), clock `TimeNowFn`.
  `SharedReplayCache` (v2.0, roadmap 4.1): one `ReplayStore.SetIfAbsent`
  (Redis `SET NX PX`; go-redis fits `ReplayStoreFunc`) per `Add`, key
  `KeyPrefix` (default `dpop:jti:`) + the replay key, relative TTL =
  expiresAt − now + `ClockSkew` (default 1m, the clock difference allowed
  between instances) + 1 ns, because the deadline is inclusive and a store
  may drop a key at the instant its TTL ends; saturated instead of wrapping,
  rounded up to the millisecond and at least 1 ms; `false` is `ErrReplay`, a store error
  rejects the proof (fail closed). The store must keep a key for its whole
  TTL (Redis `maxmemory-policy noeviction` or a dedicated instance). No Redis
  dependency in the module: the store adapter is the caller's. A zero-value
  or nil cache, and a nil `ReplayStoreFunc`, are errors, not panics.
  `nonce.go` (v2.0, roadmap 4.2): `NonceSource` (`Nonce`, `VerifyNonce`);
  every nonce rejection, and an `ExpectedNonce` mismatch, is an error that
  `errors.Is` (stdlib and cockroachdb) matches to `ErrUseDPoPNonce` with the
  reason as its message (`nonceError`). `HMACNonceSource` is stateless:
  nonce = base64url(version 1 ‖ window uint64 ‖ HMAC-SHA256(secret,
  `xpki/dpop/nonce/v1` ‖ 0 ‖ `Label` ‖ 0 ‖ rotation ns uint64 ‖ window)[:16]),
  34 characters, all numbers big-endian, window = now / `Rotation` (default
  5m, 1s to 1h; every instance uses the same secrets, label and rotation);
  accepted for its window
  and the next, and for the window after the current one (an instance whose
  clock runs ahead); the first secret issues, every secret verifies, and the
  whole string is compared in constant time, so only the exact encoding
  passes. `Label` keeps an authorization server and a resource server apart
  (RFC 9449 §9). The nonce is checked where `ExpectedNonce` was, before
  `ath`, the thumbprint and the replay cache, so a rejected proof never
  consumes its jti; `iat` and `exp` are still checked. A source error that
  is not a nonce rejection is wrapped `dpop: unable to verify nonce`; a
  zero-value or nil `HMACNonceSource` returns an error.
  `htu.go`: `VerifyRequestClaims` builds the request URI from
  `ExternalURL` (trusted `scheme://host[:port]`, validated per call), else
  URL scheme/host, then `req.Host`, with https for an empty scheme; query and
  fragment dropped. `normalizeHTU` lowercases scheme and host, drops the
  default port, decodes unreserved escapes, uppercases other escapes, keeps
  path case and dot segments (a router may dispatch `/admin/../x` elsewhere);
  `htm` must equal the request method exactly, since HTTP methods are
  case-sensitive (RFC 9110 §9.1, XPKI-108). Binding to the access token:
  `ExpectedThumbprint`, or compare `Result.Thumbprint` with the `cnf.jkt`
  claim.
- **accesstoken**: `pat.<base64url(AES-GCM(json claims))>`; non-`pat.` tokens
  delegate to the inner `jwt.Provider`. `Sign` copies the claims (the caller
  map is never modified), keeps caller `exp`/`iat`/`nbf` normalized to
  NumericDate (rejecting unparsable ones), and without `exp` adds `exp` =
  now + `TokenExpiry()` plus `iat`/`nbf` when absent, using `jwt.TimeNowFn`.
  `TokenExpiry()` = `WithTokenExpiry` if non-zero (negative → 0), else the
  inner provider's, else 0; a non-positive value makes `Sign` fail.
  `ParseToken` requires `exp` unless `WithAllowNoExpiry` (legacy migration;
  an unparsable `exp` is always rejected, and an RFC 3339 one from an old
  `time.Time` is parsed and checked) (XPKI-078, 109). A nil `dp` is allowed:
  `PublicKey` returns nil and `pat.` `Sign`/`ParseToken` return an error
  (XPKI-079). `SetRevocation` is forwarded to the inner provider. Tests that
  pin `jwt.TimeNowFn` (`setClock`) must not call `t.Parallel`.
- **oauth2client**: `config.go` `Config`/`ClientConfig` (`env://` values via
  `x/configloader`), `client.go` `Client`, `CreateTokenRequest[WithContext]`,
  `provider.go` registry lookups by provider id, email, domain
  (`ClientForEmail` returns nil unless the value is `local@domain`).
  `ClientConfig.AuthStyle` (`auth_style`: `header`, `params` or empty) is
  checked by `New`, and `Client.Endpoint()` returns it with the URLs as an
  `oauth2.Endpoint`. Empty is `oauth2.AuthStyleAutoDetect`, with which
  `x/oauth2` sends a failed exchange twice; `CreateTokenRequest` takes the
  style from its caller and does not read the setting. A
  `Client` owns a deep copy of its `ClientConfig` (`clone`): `Config()`
  returns a copy, `SetClientSecret`/`SetPubKey` are the only mutations, under
  the client's RWMutex, and `CreateTokenRequestWithContext` snapshots the id,
  secret and URL under it; `PublicKey()` returns the key parsed from `PubKey`
  by `certutil.ParsePublicKeyFromPEM`, a `crypto.PublicKey`, limited by
  `New` to RSA, ECDSA and ML-DSA, the types `jwt` verifies with (`SetPubKey` does
  not check the type)
  (`JwksURL` and `PubKey` are configuration for a caller's verifier, this
  package verifies nothing) (XPKI-080). The `Provider` registry is an
  immutable `registry` snapshot in an `atomic.Pointer`, replaced under a
  writer mutex by `RegisterClient`, so a registration is published to the
  three indexes at once and a rejected one changes nothing; `override`
  removes the previous client of that provider id from every index before
  publishing (XPKI-081). Lookups are lock-free (one atomic load); `Config()`
  costs one deep copy (an allocation for the struct and one per non-nil
  slice and `IDPParam`). `provider_bench_test.go` has the lookup,
  enumeration, token-request and `Config()` benchmarks.
- **dataprotection**: `Provider` interface; `NewSymmetric(secret)` = HKDF-SHA256
  → AES-256-GCM, blob `nonce(12) || ciphertext || tag(16)`
  (`SymmetricNonceSize`, `SymmetricTagSize`, `SymmetricOverhead`), no
  associated data and no key id, so rotation is the caller's: record which
  secret protected a blob, keep the old provider to read, re-protect on read.
  The secret is key material, not a passphrase (`SymmetricMinSecretSize` =
  32 bytes recommended, not enforced); one secret protects at most
  `SymmetricMaxMessagesPerKey` (2^32) messages (NIST SP 800-38D §8.3
  random-IV bound) of less than 2^36−32 bytes each. `doc.go` states the
  limits, `symmetric_limits_test.go` checks the constants against the AEAD
  and `example_test.go` generates the secret with `crypto/rand` (XPKI-083,
  fixed). The KDF and blob format are unchanged since v1.0: the key comes from
  the standard library `crypto/hkdf` (`hkdf.Key`, v2.0, roadmap 8.2), and
  `TestNewSymmetricKnownAnswer` pins it to RFC 5869 A.3 so that older blobs
  stay readable. The provider works under `GODEBUG=fips140=only`
  ([`internal/aesgcm`](#package-internalaesgcm)), where a secret shorter than
  112 bits is an error;
  `TestNewSymmetricFIPS140Only` re-executes the test binary in that mode.

Tests are pure except `keys_test.go` writing under `os.TempDir()`.
`dpop/mldsa_test.go` covers proofs from an ML-DSA provider key with the token
binding and the replay cache, and `AKP` keys through `SaveKey`/`LoadKey`.
`dpop/verify_policy_test.go` covers replay (sequential, 32 simultaneous
duplicates, store error, retention), ath/cnf.jkt binding, server-style
requests for htu, and a real-signature matrix for every allowed alg;
`htu_internal_test.go` tables the normalizer; `example_test.go` compiles the
`doc.go` sample and the nonce challenge and retry (`ExampleHMACNonceSource`);
`verify_bench_test.go` has `BenchmarkVerifyClaims`,
`BenchmarkVerifyClaimsReplayCache` and `BenchmarkMemoryReplayCache`.
`replay_shared_test.go` runs `SharedReplayCache` on `fakeStore` (an
in-process store shared by two caches, as Redis is by two instances, with a
clock of its own; a key is gone at the instant its TTL ends): TTL rounding
and clock skew, prefix, fail closed, a replay across instances, an instance
exactly `ClockSkew` behind at its last accepting instant
(`TestSharedReplayCache_ClockSkewBoundary`) and 32 simultaneous
verifications. `nonce_test.go` covers the nonce format (a
known answer computed independently, `TestHMACNonceSource_KnownAnswer`) and
its rejections (non-canonical base64 included), labels, secret rotation,
windows, uninitialized sources, `VerifyClaims` with nonces, the request
context, and an `httptest` challenge and retry. The non-parallel
`TestMemoryReplayCache_Expiry`, `TestSharedReplayCache_TTL`,
`TestSharedReplayCache_ClockSkewBoundary`, `TestHMACNonceSource_Windows` and
`TestHMACNonceSource_KnownAnswer` replace `dpop.TimeNowFn`.
`oauth2client/request_coverage_test.go` checks token-request authentication,
context cancellation, preservation of caller-owned form values, and registry
conflicts/overrides; it makes no network requests.
`oauth2client/auth_style_test.go` checks the setting, and counts the requests of
a failed exchange on an `httptest` token endpoint.

## Package oid

Names of object identifiers, and Go types for the values of X.509
extensions with their JSON/YAML form. Design:
[extensions](./design/extensions.md). Imports no package of the module.

### Files

| File             | Role |
| ---------------- | ---- |
| `oidinfo.go`     | `KeyUsage`/`KeyUsageName`, `ExtKeyUsage`/`ExtKeyUsageName` maps (the `usages` of a profile), `KeyUsages`, `ExtKeyUsages`, `Strings`, `Extension*`/`Name*` identifier variables, deprecated `DisplayName` |
| `registry.go`    | Registry: `Register`, `RegisterExtension`, `Name`, `Lookup`, `Parse`, `LookupExtension`, `Extensions`, `NewExtensionValue`, `DecodeExtension`; `ExtensionValue`, `ExtensionInfo`, `ID`, `ErrNotRegistered`; `normalizeName`, `parseDotted` |
| `builtin.go`     | More `Extension*` identifier variables; `builtinExtensions` (name, aliases, constructor) and `builtinNames` (key purposes, access methods, qualifiers, QC statements, otherName types, S/MIME algorithms) |
| `der.go`         | `cryptobyte` helpers (`buildDER`, `readSequence`, tags), string types (`decodeString`), `namedBits`, `HexBytes`, `Base64Bytes`, `parseBytes` |
| `generalname.go` | `GeneralName`, `GeneralNames`, `OtherName`, IP addresses and prefixes |
| `dn.go`          | Distinguished names as RFC 4514 strings: `parseDN`, `formatDN`, `dnValueTag`, attribute short names |
| `ext_basic.go`   | `OctetString`, `Integer`, `Null`, `IA5String`, `BMPString` |
| `ext_rfc5280.go` | `KeyUsageBits`, `ExtendedKeyUsage`, `BasicConstraints`, `NameConstraints`, `DistributionPoint`/`CRLDistributionPoints`, `CertificatePolicies`, `PolicyMappings`, `AuthorityKeyID`, `PolicyConstraints`, `InfoAccess`; `QualifierCPS`, `QualifierUserNotice` |
| `ext_pkix.go`    | `TLSFeature(s)`, `QCStatements`, `SMIMECapabilities`, `SCT`, `SCTList`, `SCTAlgorithm` |
| `ext_stir.go`    | `TNAuthList`, `JWTClaimConstraints`, `EnhancedJWTClaimConstraints` |
| `ext_vendor.go`  | `NetscapeCertType`, `MSCertificateTemplate` |

### Invariants

- The `KeyUsage*`/`ExtKeyUsage*` maps are process-global and must not be
  mutated; `KeyUsages` returns canonical names in RFC 5280 bit order, each
  bit once.
- The registry is process-global (`global`), guarded by a `sync.RWMutex`,
  never shrinks, and is filled from the built-in tables when the package is
  initialized (their consistency is a test, `TestBuiltinExtensions`, not a
  panic). Names are one namespace for every kind of identifier and are
  compared by letters and digits, lowercased (`normalizeName`); a name of
  digits and dots only is rejected. An identifier has one display name and
  any number of aliases. Registering the same identifier and name again is
  allowed; a name of another identifier, or another display name for an
  identifier, is an error and adds nothing. `RegisterExtension` with `New`
  sets the type of the identifier, replacing one it had (an application may
  replace a built-in type); without `New` the identifier keeps its type. `Extensions` returns
  copies, sorted by identifier.
- `Parse` reads dotted decimals of at least two arcs, or a name; its error
  wraps `ErrNotRegistered`, as do `NewExtensionValue` and `DecodeExtension`
  for an identifier without a type (`errors.Is`).
- An `ExtensionValue` type has a value-receiver `MarshalDER` and a
  pointer-receiver `UnmarshalDER`; the registry constructor returns a
  pointer that is not nil (`isNilValue`: a constructor that returns nil is
  an error of `RegisterExtension`, and of `NewExtensionValue` and
  `DecodeExtension` when it does so later). Decoders are strict (trailing data, unknown named bits, padding
  bits that are set, wrong tags and forbidden structures are errors), never panic on input, and
  leave the receiver unchanged on error. A decoder ends with `checkEncodes`:
  a value `MarshalDER` rejects is a decoding error too, so what decodes
  always encodes. Encoders write DER and reject a
  value the extension does not allow (empty `SIZE (1..MAX)` lists, text
  that is not IA5, telephone numbers that are not digits, an IP prefix
  outside name constraints or a plain address inside, an IP with a zone);
  a part given as DER must be exactly one element (`isDERElement`). A
  multi-valued RDN is written sorted by encoding (`addRDN`).
- What a type does not model is kept as DER and written back unchanged:
  `GeneralName.Raw` (x400Address, ediPartyName, a form whose value does not
  decode or would not be written from its text, such as an IP range
  outside name constraints), `OtherName.Value` (not a UTF8String), a policy qualifier with
  `Type` in dotted decimals and `Value` in hex (a user notice with a
  `noticeRef`, an unknown qualifier).
- Text forms: `ID` is the registered name or dotted decimals; `HexBytes`
  and `OctetString` are hex, `Base64Bytes` base64 (both read `hex:` and
  `base64:` prefixes); named bit lists are lists of names; a distinguished
  name is an RFC 4514 string, encoded as UTF8String except PrintableString
  for C, SERIALNUMBER and DNQ and IA5String for DC and EMAILADDRESS, with
  `#hex` for a value of another type (reading a name, or the explicit text
  of a user notice, takes any string type, so such a value does not
  re-encode byte for byte; `decodeString` checks the alphabet of
  PrintableString, with `*` and `&` tolerated, NumericString, VisibleString
  and IA5String, and text out of it stays DER); an IP in name constraints is a CIDR prefix. JSON and YAML keys are the same. The package imports no YAML
  package: types use struct tags, `encoding.TextMarshaler`,
  `MarshalYAML() (any, error)` and `UnmarshalYAML(func(any) error)`.
- `SCTList` reads and writes version 1 SCTs only, with a timestamp up to
  the year 9999 (`sctMaxTimestamp`), the range of RFC 3339 text.

### Test layout

No fixtures. `registry_test.go` covers names, registration conflicts, a
constructor that returns nil and
`TestRegisterConcurrent` (registration racing with lookups; run with
`-race`); tests and examples register only under the arcs `1.3.9999` and
`1.3.6.1.4.1.99999` (`testArcs`). `extension_test.go` decodes every
extension of `testdata/openssl_extensions.pem` (issued by OpenSSL 3.5 from
`openssl_extensions.cnf`; `crypto/x509` rejects its relative distribution
point name, so the test reads the extensions with `encoding/asn1`) into
`testdata/openssl_extensions.yaml` and back to the same bytes through DER,
YAML and JSON (`go test ./oid -update` rewrites the golden file), has
vectors for what OpenSSL does not write, compares with what `crypto/x509`
encodes, and `TestExtensionVectorsCoverTypes` fails for a built-in type
without a vector. `extension_errors_test.go` tables rejected values, DER
and text; `generalname_test.go` covers distinguished names, raw name forms,
IP addresses and the authority key identifier serial number;
`example_test.go` compiles the samples of `doc.go`.


## Helper packages

- **armor**: `Decode` only. The CRC24 checksum line is optional (RFC 9580
  §6.1): the last non-empty line before `-----END` is the checksum line when
  it starts with `=` (unless the payload decodes only with that line, which
  is then base64 padding on its own line); a well-formed one sets
  `Block.HasCRC` and `Block.CRC`,
  `Block.CRCValid()` compares it with `CRC24(Bytes)`, and a missing,
  malformed or wrong checksum never rejects a block (XPKI-047, fixed).
  Framing or base64 damage still returns nil and the decoder moves to the
  next block; it never panics. `testdata/` holds GPG keys including a
  `nocrc` variant and the corrupted variants, each classified in
  `Test_ArmorDecode_Corrupted`.
- **oid**: see [Package oid](#package-oid).
- **x/print**: writes to an `io.Writer`, ignores write errors, local time; a zero `NextUpdate` prints `Expires: not set`; `Certificate` and `CertificateRequest` print `Public Key Algorithm:` and `Signature Algorithm:` lines when the algorithms are known (v1.1, so ML-DSA is visible); `JSON` swallows marshal errors by design. `Extensions` (`extensions.go`) prints `[]pkix.Extension` as a YAML list in the syntax of a profile (`id` in dotted decimals with the registered name as a comment, `critical`, then `content` decoded by `oid.DecodeExtension`, or `value: hex:…` for an extension without a type or with a value that does not decode, with the error as a comment (`cannot decode: …`, or `cannot print the content: …` for text YAML cannot hold); content that encodes to other bytes is marked `encodes differently, the value is hex:…`); `Certificate` with `verboseExtensions` and `CertificateRequest` print it under `Extensions:`, CRL and OCSP printing do not. It never fails on a certificate. Uses `go.yaml.in/yaml/v3` (`yaml.Node` for the comments). Tests in `certutil_test.go` load `testdata/*.pem` and append synthetic `*x509.Certificate` values to cover SAN, AIA, CRL, and extension formatting, and print an ML-DSA chain from `testca`; `extensions_test.go` asserts the exact output and that it reads back as `[]csr.X509Extension` with the bytes of the certificate.
- **metricskey**: descriptors only; registered by consumers.
- **internal/version**: `build` is set by the linker (`make build` passes `-X ...internal/version.build=$(GIT_VERSION)`); otherwise `buildVersion` reads the module version from `debug.ReadBuildInfo`, else `devel-<revision>[-dirty]`, else `devel` (XPKI-097). `PopulateFromBuild` strips a leading `v`.
- **internal/testenv**: test-only; imports `testing`. `SoftHSMConfig` is the
  per-user path of the configuration `make hsmconfig` writes, which names a module
  the tests load (XPKI-128). `SoftHSMConf` is the `softhsm2.conf` of that
  fixture, `~/.xpki/softhsm2pqc/softhsm2.conf`, which names its token
  directory. SoftHSM reads `SOFTHSM2_CONF` (`SoftHSMConfEnv`), else
  `~/.config/softhsm2/softhsm2.conf`, which belongs to a SoftHSM the
  distribution installed and its tokens, so `UseSoftHSMConf` sets the variable
  to `SoftHSMConf` before a test process loads the module: a value the
  variable already has is kept, and without the file nothing is set (a token
  configured by hand). It changes the process environment, which a child
  process inherits; a test needs no `SOFTHSM2_CONF` from make or the shell.
  Calls are serialized (`softHSMConfMu`), so parallel tests set the variable
  once, before any of them loads the module.
  `RequireSoftHSM` is `RequireFile` on `SoftHSMConfig` followed by
  `UseSoftHSMConf`, and returns the path. `RequireTCP` dials with a 1s timeout and skips or fails (`XPKI_INTEGRATION=required`) only when the fixture is unreachable; `RequireFile` does the same for a missing fixture file and always fails on other stat errors (XPKI-100). `RequireFIPS140` skips a test that runs its binary again with `GODEBUG=fips140=only` in a build without that mode (BoringCrypto, `purego`, ASAN), whatever `XPKI_INTEGRATION` says.
- **testca**: everything panics on failure (test-only). Defaults RSA-2048
  (`MLDSAKey(params)` generates an ML-DSA key instead; a `PrivateKey` option
  wins), NotBefore = epoch, NotAfter = +10y, subject `[TEST]`. `Chain()` includes
  leaf and root. `ToPKCS8` is stdlib PKCS#8 as a `PRIVATE KEY` PEM block
  (RSA, ECDSA, Ed25519, ML-DSA); `PrivKeyToPEM`/`ToDER` write PKCS#1, SEC1
  or, for ML-DSA, PKCS#8; `GenerateMLDSAKeyInPEM` writes a PKCS#8 key;
  `PFX`/`ToPFX` encode PKCS#12 with go-pkcs12
  `Modern2023` (PBES2 AES-256-CBC, PBKDF2-HMAC-SHA-256, HMAC-SHA-256 MAC) and
  accept any BMP-string password, including an empty one (a non-BMP
  character panics, since PKCS#12 stores the password as UCS-2); no
  `openssl` is needed
  (XPKI-063, fixed). `utils_test.go` decodes both outputs.
  Default common-name allocation uses an atomic counter; a per-entity mutex
  protects `IncrementSN`'s return-and-increment of `NextSN` (XPKI-062, fixed).
  Key generation and signing run outside that mutex. `Issue` copies the
  caller's options before adding its issuer, which retains precedence over
  supplied `Issuer` options (XPKI-107, fixed). Concurrent calls require
  immutable package defaults, entity fields and option data, plus a signer
  that supports concurrent use. Direct `NextSN` access requires no issuance
  or `IncrementSN` calls in flight; do not copy an `Entity` after first use.
  `concurrency_test.go` uses synchronized workers to verify unique default
  names, complete serial sequences from zero and configured starting values,
  signed certificates from a shared issuer, and option-slice preservation.

## CLIs

- **hsm-tool** (`cmd/hsm-tool`): `--cfg` provider config (or `inmem`/`plain`),
  `--crypto` extra providers, `--plain-key`, `-D`, `-l`. The key commands
  are under `hsm key` (`KeysCmd`; v1 had them directly under `hsm`):
  `hsm key list`,
  `hsm key info <id>`, `hsm key generate` (`--algo RSA|ECDSA|ML-DSA`; `--size` is
  the key size in bits or the ML-DSA parameter set 44/65/87, the exported
  ML-DSA key is PKCS#8), `hsm key remove <id>`; then `csr create`,
  `csr gen-cert`, `csr sign <csr>`; and `softhsm install`
  ([SoftHSM setup](#softhsm-setup)), which loads no provider. `--cfg` is not
  required by the parser, but by `CryptoProv()`. `hsm key list/info/remove` select a token by
  `--serial` and `--token` label (`cryptoprov.SelectTokens`; with both, a
  token must have both, v2.1): a provider that is a
  `cryptoprov.TokenManager` lists its tokens and the default is the current
  one; any other provider is one token without serial or label. `info` and
  `remove` fail with `token not found: serial=..., label=...`
  (`cryptoprov.ErrTokenNotFound`) when the selector matches nothing; `list`
  prints nothing. `csr create` and `csr gen-cert` read `--csr-profile` with
  `csr.ExpandProfile` over the environment and `csr.DecodeProfile`
  (`Cli.readCSRProfile`), so an unknown key is an error (`invalid CSR profile:
  ...`, v2.1). `hsm key list` (v2) pages with `cryptoprov.AllKeys` and filters with
  `--prefix`, `--label`, `--usage sign,encrypt`, `--type RSA,ECDSA,ML-DSA`,
  `--tag name=value`, `--state` and `--limit`; without `--type` or `--all` it
  lists the three PKI key types, and without `--state` the enabled and
  disabled keys (`--state all` drops the state filter and the per-key state
  request of the KMS providers). It prints the typed fields (`Size`, `Usage`,
  `State`, `Name`), the tags and the provider details in name order (`printKey`).
  `hsm key info` reads the Metadata and State groups, `--public` the public key
  and `--tags` the tags. Commands use the `Cli.Context()`. Output is JSON on stdout (`print.CertAndKey`);
  `--output PREFIX` writes `.pem/.csr/.key` (`.key` is 0600). Providers are
  blank-imported in `cli/cli.go` and loaded lazily by `CryptoProv()`, whose
  error (empty or bad `--cfg`) fails the command with exit status 1 (XPKI-084).
- **xpki-tool** (`cmd/xpki-tool`): `--timeout` seconds for HTTP. Commands:
  `csr-info`, `cert info`, `cert validate` (`--ca`, `--root`, `--revocation`,
  `--with-aia`), `crl info`, `crl fetch` (needs `--output` or `--print`;
  errors when no selected certificate has a CRL distribution point),
  `ocsp info` (`--issuer` PEM verifies the response signature, ML-DSA included,
  through `certutil.ParseOCSPResponse`; it does not check the responder's
  authorization), `ocsp fetch`
  (error when the certificate has no OCSP URL; every endpoint is tried and
  each failure is printed as `<url> : ERROR: ...`; one valid response is a
  success, and when all fail it returns `no valid OCSP response from N
  endpoint(s)` listing each `<url>: <reason>`, XPKI-102). `cert validate
  --revocation` and `ocsp fetch` read each response with
  `certutil.CheckOCSP`, which requires `certutil.VerifyOCSPResponder` to pass
  (`invalid OCSP response: …`, status unknown) and the response not to be
  past `NextUpdate`; `cert validate --revocation` checks the CRL with
  `certutil.CheckCRL` and `crl fetch` downloads it with `certutil.FetchCRL`.
  Requests take the CLI context and the `--timeout` client; output paths use
  `filepath.Join`.
- Exit codes: kong parse error → 80; `Run` error → 1; panic → 2. `-` as a
  file name reads stdin.
- Tests: `cmd/hsm-tool/cli` uses testify mocks for providers
  (`hsm_test.go`; `TestCsrProfileStrict` runs `csr create` and `csr gen-cert`
  on `inmem` with an unknown key in YAML and JSON), plus `csr_test.go`
  (`TestCsrSuite`) which needs local-kms on `:14555` (the `:14556` provider
  is loaded lazily and never called) and `authority/testdata` and is gated
  by `testenv.RequireTCP` (XPKI-100); the file is `!xpki_without_aws`; its
  `TestMLDSA` creates a request with an ML-DSA key in KMS from
  `csrprofiles/mldsa_server.yaml` and has the ECDSA root sign it, which a
  profile with key encipherment refuses;
  `softhsm_test.go` and `softhsm_linux_amd64_test.go` test `softhsm install`
  without Docker or SoftHSM;
  `hsm_cli_test.go` `TestParse` builds a fresh kong parser and destination
  per case, since a reused parser keeps flags from earlier `Parse` calls
  (XPKI-101). `cmd/xpki-tool/cli` uses `x/print/testdata`,
  `cli/testdata/ocsp1.res` and local HTTP servers, no network.
- Both READMEs are generated from `--help` output; regenerate them when flags change.

## Test layout summary

| Fixture                                                                                          | Provided by                                    | Needed by                                                                                             |
| ------------------------------------------------------------------------------------------------ | ---------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `~/.xpki/softhsm_unittest.json` (`testenv.SoftHSMConfig`) and `~/.xpki/softhsm2pqc/` (SoftHSM 2.7.0 from softhsm2pqc, `softhsm2.conf` at `testenv.SoftHSMConf`, token `xpki_unittest`, `pin.txt`) | `make hsmconfig` (`hsm-tool softhsm install`, the image of the `softhsm` service in `docker-compose.yml`) | `crypto11`, `cryptoprov` (four gated tests), `cryptoprov/loader` (`TestLoad_SoftHSM`, gated), `csr` (`csrprov_pkcs11_test.go`, gated) |
| `local-kms` on `:14555` and `:14556`                                                             | `make start-local-kms` (`docker-compose.yml`)  | `awskmscrypto` (`Test_KmsProvider`, `TestKmsProviderMLDSA` and `TestConfined_LocalKMS`, gated), `authority` (`TestNewRoot` only), `jwt` (`Test_SignPrivateKMS` only), `certutil` (`TestKeyInfoKMS` only, gated), `cmd/hsm-tool/cli` (`TestCsrSuite`, gated), `cryptoprov/loader` (`TestLoad_AWS`: kms1 and kms2, the listing only, gated). Each creates an ML-DSA key too, which needs local-kms 4.0 or newer (3.11.7 refused the key specs) |
| `XPKI_PKCS11_V32_CONFIG=<token config>` and `KRYOPTIC_CONF` of another PKCS#11 v3.2 module with ML-DSA | `make kryoptic-config` (`scripts/config-kryoptic.sh`); opt-in | `crypto11` (`TestMLDSAOnPKCS11v32Token`, skipped unless set; `make test-kryoptic`). The same flow runs on SoftHSM in `TestMLDSAOnSoftHSM` |
| `XPKI_LIVE_AWS_KMS_REGION` (and `XPKI_LIVE_AWS_KMS_TAGSEARCH=true`), `XPKI_LIVE_GCP_KMS_KEYRING`; real credentials, for `TestLiveKMSCredentials` in the file of `XPKI_LIVE_AWS_KMS_CREDENTIALS` or `XPKI_LIVE_GCP_KMS_CREDENTIALS` | the operator; opt-in, billable keys            | `awskmscrypto`, `gcpkmscrypto` (`TestLiveKMSMLDSA`, `TestLiveKMSListKeys`, `TestLiveKMSSign`, `TestLiveKMSCredentials`, skipped unless set) |
| `AWS_ACCESS_KEY_ID` etc. dummy values                                                            | `Makefile` exports                             | AWS SDK                                                                                               |
| `/tmp/xpki/certs/*`                                                                              | `authority_test.go` via `testca`               | `authority/testdata/ca-config.dev.yaml`                                                               |

`internal/testenv.RequireTCP` gates a fixture-dependent test: an unreachable
fixture skips it unless `XPKI_INTEGRATION=required`, which the Makefile
exports (so `make test`/`covtest` and CI fail); a reachable fixture always
runs it. `internal/testenv.RequireFile` does the same for a fixture file,
and `RequireSoftHSM` for the SoftHSM config, which `crypto11`, `cryptoprov`
and `csr` gate on; it also selects the `softhsm2.conf` of the fixture
(`UseSoftHSMConf`). Every
fixture-dependent test in `authority`, `crypto11`, `jwt`, `cryptoprov`,
`cryptoprov/loader`, `certutil`, `csr` and `cmd/hsm-tool/cli` is gated this way; no test fails
hard when a fixture is missing unless `XPKI_INTEGRATION=required`
(XPKI-100, fixed). The exceptions are the opt-in second PKCS#11 v3.2 token
(`XPKI_PKCS11_V32_CONFIG`) and live KMS (`XPKI_LIVE_*`): CI provisions neither, so
`TestMLDSAOnPKCS11v32Token` and the `TestLiveKMS*` tests skip whatever
`XPKI_INTEGRATION` says. Each live flow also runs on the provider's fake
(`TestLiveKMSFlowOnFake` for ML-DSA, `TestLiveKMSListKeysOnFake`,
`TestLiveKMSCredentialsOnFake`, and
`TestLiveKMSSignOnFake` on GCP), so that a mistake in the test shows up
before it creates billable keys.

Reduced builds ([Providers of a build](#providers-of-a-build)): a test that
needs a provider is in a file with that provider's build constraint, so it
is not compiled where the provider is a stub: `*_pkcs11_test.go` and
`cryptoprov/loader_test.go` (`cgo && !xpki_without_pkcs11`),
`*_kms_test.go` and `cmd/hsm-tool/cli/csr_test.go` (`!xpki_without_aws`;
`cryptoprov/provider_kms_test.go` also `!xpki_without_gcp`), and every test
file of the three provider packages. Keep a test that needs no provider out
of these files, or the reduced builds lose it. `make test-tags` runs what is
left, plus the `TestExcluded` stub tests and `cryptoprov/loader`'s
`TestLoad_PKCS11Excluded` and `TestLoad_AWSExcluded`, with `XPKI_INTEGRATION` cleared: it
needs neither SoftHSM nor local-kms, and a fixture test that is still
compiled (a build without cgo keeps the AWS and GCP tests) skips when its
fixture is missing.

`cmd/xpki-tool/cli/coverage_test.go` uses generated certificates and local HTTP
servers to cover certificate filters, trust validation, concurrent revocation
checks, CRL/OCSP fetch and inspection, and input/transport errors. Its OCSP
responder answers per certificate serial, so `TestOCSPFetchEndpointPolicy`
asserts that `ocsp fetch` fails when every endpoint fails and succeeds when
one answers (XPKI-102); `cmd/xpki-tool/main_test.go` checks the exit status
1. The checks of the revocation functions themselves are in
`certutil/revocation_test.go` (`TestCheckRevocation`,
`TestCheckRevocation_Failures`: HTTP status, size limit, CRL issuer,
signature and expiry, a nil certificate or issuer without a request,
XPKI-103), `TestCheckCRL_Scope` (delta and indirect CRLs, each issuing
distribution point limit, unknown critical extensions, an issuer that did
not issue the certificate) and `certutil/revocation_responder_test.go`
(`TestCheckOCSP_Responder`: the CA and an OCSP signing responder are
accepted, a client certificate of the same CA is not).
Fixtures use `t.TempDir()`. In
`cmd/xpki-tool/cli/suite_test.go`, `testSuite.SetupSuite` allocates a unique
directory on the suite's parent test; Go removes it after all suite subtests
finish. Overlapping CLI test processes cannot overwrite or remove one
another's fixtures (XPKI-105, fixed); give each process separate coverage
and log output paths.

## Kryoptic setup script

- `scripts/config-kryoptic.sh` builds Kryoptic at a pinned tag with the `pqc`
  feature (its default features have no ML-DSA; needs Rust, libclang, SQLite and OpenSSL
  3.5 headers), or takes `--module`; writes `token.conf` (sqlite, slot 1) and a
  generated `pin.txt` under `--dir` (default `~/.xpki/kryoptic`, `KRYOPTIC_DIR` in
  the Makefile), and the token JSON (`--out-cfg`, default `DIR/token.json`), mode
  0600, PINs never printed. `--dir` must be a directory this user owns, not a
  symlink, and is set to 0700. `protected_dir` refuses a fixture, configuration or
  module directory with an ancestor another user can replace: each must be owned
  by this user or root and not writable by group or others unless sticky, and the
  physical paths are used from then on (`protected_dir` and the other shared
  functions are in `scripts/fixture-lib.sh`, which the script sources). The files are removed
  and recreated rather than truncated, so an old mode or a symlink cannot expose
  the PIN. The token JSON may go to a sticky directory other users write to, so
  `publish_file` writes it: a file `mktemp` creates in that directory, renamed
  over the name (`mv -T`), which follows no symlink another user put there.
  Paths are made absolute, a clone goes through a temporary name, and it
  replaces the token on each run. Set `KRYOPTIC_CONF` to
  `DIR/token.conf` for whatever loads the module; `make test-kryoptic` does.
- `scripts/p11-init-token.go` (`//go:build ignore`, so not in `./...`, `go run`
  only) does `C_InitToken` and `C_InitPIN`, so the fixture needs no OpenSC; it
  finds the slot again by label, since a module may move an initialized token, as
  SoftHSM does. It was checked against SoftHSM.
- `scripts/config-kryoptic_test.sh` checks the script with stub tools through
  `make test-scripts`, the redirection of the token JSON included (a symlink
  to a file or to a directory, a file others can write, a directory at the
  name). The real `make kryoptic-config test-kryoptic` passed on
  Kryoptic 1.5.4 on 2026-11-09 and on 2026-12-07; CI does neither. Since the SoftHSM fixture
  has ML-DSA, Kryoptic is a second implementation to check against, no longer
  the only v3.2 token.

## SoftHSM setup

- The fixture is [softhsm2pqc](https://github.com/effective-security/softhsm2pqc):
  SoftHSM 2.7.0 from the upstream `main` branch with ML-DSA, ML-KEM and
  SLH-DSA, with OpenSSL linked in, for x86-64 Linux with glibc 2.38 or newer.
  Its version is the image tag of the `softhsm` service in
  `docker-compose.yml`. A PKCS#11 module is loaded into the process that uses
  it, so the container is not a service: the service has a profile, which
  keeps `docker compose up` (`make start-local-kms`) from starting it, and no
  network.
- `hsm-tool softhsm install` (`SoftHSMInstallCmd`, design in
  [softhsm-install.md](design/softhsm-install.md)) installs SoftHSM in `--dir`
  and creates the token `--token`, both required. `docker run` of `--image`
  (default `defaultSoftHSMImage`) streams `bin`, `lib` and
  `share/doc/softhsm2pqc` of the image's `/usr/local` as a tar archive, or
  `--tarball` unpacks a release tarball (`SOFTHSM_TARBALL`, no Docker needed);
  `extractSoftHSM` writes these three only, through `os.Root`, and refuses a
  link or a path outside. `createToken` then writes `softhsm2.conf` (token
  directory `DIR/tokens`) and a generated `pin.txt`, and creates the token with
  the new module and `softhsm2-util`, all in the stage `DIR/install.tmp`;
  `replace` moves them into `DIR`, and `writeConfig` writes the token JSON
  (`--out-cfg`, a `.json` name, default `DIR/token.json`), mode 0600, PINs never
  printed (`softhsm2-util` takes the PIN as an argument).
- A token in `DIR/tokens` and a file at `--out-cfg` are refused without
  `--force`, since an application may keep keys there; `make hsmconfig` passes
  it. `checkExisting` looks at the start and again before `replace`. The token
  is created in the stage before anything is removed, so a run that cannot
  get SoftHSM, or load its module, leaves the earlier token. Then the JSON is
  removed first and written last, so a run that fails leaves no configuration
  of an unfinished installation. `publishFile` writes it: its directory, unlike
  `--dir`, may be a sticky one other users write to, so the text goes to a new
  file there that is renamed over the name with `--force` and hard linked to it
  without, which fails if the name exists; neither follows a symlink.
- The work is in `softhsm_linux_amd64.go`; elsewhere `install` returns an error
  (`softhsm_other.go`). It needs no provider, so every build with a tag or
  without cgo has the command. The error of a command it runs goes through
  `errors.Handled`, since kong exits with the status of an `*exec.ExitError`.
- The fixture is apart from a SoftHSM the distribution installed: its own
  module, `softhsm2.conf` and token directory, and nothing under
  `~/.config/softhsm2` or `~/softhsm2` is read or written. A process that
  loads the module needs `SOFTHSM2_CONF=DIR/softhsm2.conf`; the tests set it
  through `testenv.UseSoftHSMConf`, and `make hsmconfig` sets it for
  `hsm-tool`. Without the variable the module reads
  `~/.config/softhsm2/softhsm2.conf` when that file exists, as every SoftHSM
  does, and so opens the tokens of the distribution's SoftHSM: `hsm-tool`
  then fails with `CKR_PIN_INCORRECT` on the `xpki_unittest` token an earlier
  `make hsmconfig` left there, or finds no token (seen on 2026-12-07).
- One token serves every test process of a run (`crypto11`, `cryptoprov`
  and `csr` run at once, and `crypto11` re-executes itself), and every run of
  this user. SoftHSM shows a process the key objects another one is creating
  or destroying, so a listing without an exact label has keys of others, and
  may miss a key between two pages: a test that needs its own key lists by
  exact label or asks for the key by ID, and `make hsmconfig` during a run
  disturbs it. `listkeys_gone_test.go` destroys and changes keys from a hook on
  `sessionOps.attributes`, the reads of a listing, and `listkeys_login_test.go`
  logs the token out and in between the steps of an operation.
- `--dir` must be empty or hold the `.xpki-softhsm` marker of an earlier run
  (`isInstallation`: a regular file of this user with one link, never written
  to again), with `--force` too, since the command removes `bin`, `lib`, `share` and
  `tokens` there. It must be a directory this user owns, not a symlink, and is
  set to 0700; `protectedDir` refuses an installation or configuration directory
  with an ancestor another user can replace, and the physical paths are used
  from then on. The Kryoptic script has the same checks in
  `scripts/fixture-lib.sh`. The emptiness is checked and the marker written
  before the directory of `--out-cfg` is created, so the configuration may be in
  a directory under `--dir` (`--out-cfg DIR/config/token.json`), and the run
  after one that stopped early takes its directory again.
- `checkConfigPath` refuses an `--out-cfg` that is `DIR`, a parent of it, or at or
  under a name the installation uses there (`bin`, `tokens`, `pin.txt`,
  `install.tmp` and so on). `absolutePath` cleans the paths before the checks, so
  that `link/../d` is one directory for all of them, and `checkDirPath` refuses
  `#` and `=`, where SoftHSM cuts a value of `softhsm2.conf`. `Run` refuses a
  label that ends in a space, which `crypto11` would not find.
- `softhsm_linux_amd64_test.go` runs the command with a stub `docker` on `PATH`
  that serves a stub softhsm2pqc: no Docker, SoftHSM or network. Its cases
  include what is kept without `--force` and after a failure, a file or token
  that appears while the command runs, and the redirection of the token JSON in
  a sticky directory.
- `make hsmconfig` builds `bin/hsm-tool` before changing the fixture, runs
  its `softhsm install --force`, then `hsm key list` with the generated JSON and the
  `softhsm2.conf` of the fixture. This verifies provider loading, PIN login
  and token/key enumeration through our CLI; it requires Go/cgo and Docker
  (or `SOFTHSM_TARBALL`), and no installed SoftHSM or OpenSC.

## Build and CI

- `make tools` installs golangci-lint v2, cov-report, govulncheck and
  gomarkdoc at the versions pinned by the `GOLANGCI_LINT_VERSION`,
  `COV_REPORT_VERSION`, `GOVULNCHECK_VERSION` and `GOMARKDOC_VERSION`
  variables in `Makefile` (overridable on the command line), into `bin/`
  (`GOBIN`), which `.project/gomod-project.mk` puts on `PATH`. Update a pin
  deliberately: bump it, run `make tools lint covtest docs`, and commit any
  `.golangci.yaml` change the release needs (XPKI-096). `make build` →
  `bin/hsm-tool`, `bin/xpki-tool`. `make test`,
  `make testshort`, `make test RACE=true`, `make covtest coverage`
  (per-package `-coverpkg=./...` merged by cov-report; exclusions in
  `.project/gomod-project.mk`). `make fmt` formats (`gofmt -s`); `make
  fmt-check` lists and diffs the files `make fmt` would change and fails
  without writing, and also fails when gofmt cannot parse a file. `make
  lint` =
  `fmt-check` + vet + `vulns` (govulncheck) + `check-provider-deps`
  (`scripts/check-provider-deps.sh`) + `lint-tags` (golangci-lint with
  `--build-tags` and the three `xpki_without_*` tags, for the files only a
  reduced build compiles) + `golangci-lint run`, and
  `covtest`/`testint` depend on `fmt-check`, so none of the CI targets
  modifies the checkout (XPKI-095). `make test-tags` vets and tests the
  reduced builds ([Providers of a build](#providers-of-a-build)); the
  `Makefile` adds these targets and the two `lint` prerequisites,
  `.project/gomod-project.mk` is unchanged.
  `make version` prints `GIT_VERSION`, which `make build` and `make hsmconfig`
  link into the CLIs through `LDFLAGS` (XPKI-097). `make docs` runs gomarkdoc for `crypto11`, `cryptoprov`,
  `testca` into `Documentation/` and dumps `bin/*-tool --help` into
  `Documentation/cli/` (run `make build` first; the `cli/` directory must exist). `make all` = clean, tools, generate, change_log,
  start-local-kms, hsmconfig, covtest.
- `docker-compose.yml` (`make start-local-kms`, project `xpki-kms`) runs two
  `nsmithuk/local-kms:4.0.0-rc.2` containers on the project's default network,
  publishing `:14555` and `:14556`; no static addresses, no `version:` key
  (XPKI-098). The tag is a release candidate: 4.0 is the first local-kms with
  the ML-DSA key specs, which the tests of five packages use. Its third service, `softhsm`
  (`effectivesecurity/softhsm2pqc:0.1.6`), is never started: it has the
  profile `hsmconfig` and its image is run once by `hsm-tool softhsm install`
  ([SoftHSM setup](#softhsm-setup)); bump its tag deliberately too, together
  with `defaultSoftHSMImage` (`TestDefaultSoftHSMImage` compares them), and rerun `make hsmconfig` and the `crypto11`,
  `cryptoprov` and `csr` suites. The emulator keeps its keys in memory, so `--force-recreate`
  starts from an empty key store. Bump the image tag deliberately and rerun
  the KMS-dependent suites (`awskmscrypto`, `authority`, `jwt`, `certutil`,
  `cmd/hsm-tool/cli`).
- `.golangci.yaml`: v2, default linters plus `revive` `exported`; `_test.go`
  excluded. `golangci-lint run` must stay clean (staticcheck SA1019 catches
  deprecated calls).
- CI `.github/workflows/unittest.yml`: on push to `main`/`release-*`/tags and
  PRs. `detect-noop` (`fkirc/skip-duplicate-actions`) sets `should_skip` for
  a PR whose changes all match `paths_ignore` (Markdown, images,
  `Documentation/`) or that duplicates an already successful run; pushes,
  schedules and releases never skip. The `UnitTest` job runs only when
  `should_skip != 'true'` (XPKI-094): `make tools`, `make lint`,
  `make test-tags` (the reduced builds, before any fixture exists),
  `make vars generate hsmconfig start-local-kms` (SoftHSM comes out of the
  softhsm2pqc image, the runner installs none), `make
  covtest`, `git diff --exit-code` (the build must leave the checkout
  unchanged), then the PR status "code cov" (success when total coverage is
  strictly greater than `MIN_TESTCOV=90`). When the job is skipped for a PR,
  the `code-cov-skipped` job posts "code cov" as success with the description
  `skipped: no Go or .VERSION changes`, so a required status never stays
  pending. Lint failures (gofmt, vet, govulncheck, golangci-lint) fail the
  job (XPKI-095). On push to `main`
  with a changed `.VERSION`, a tag `$(cat .VERSION).$(git rev-list --count HEAD)`
  is created (`settag.yml` does the same on demand).
