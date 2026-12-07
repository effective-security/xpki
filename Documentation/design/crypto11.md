# crypto11: design

## Purpose and position

`crypto11` is the PKCS#11 backend of `cryptoprov`: it exposes keys that
live on an HSM, a smart card or SoftHSM as `crypto.Signer` (RSA, ECDSA) and
`crypto.Decrypter` (RSA) values, generates and finds key pairs on a token,
enumerates tokens and keys, and draws randomness from the device. It is a
fork of Thales `crypto11` over `github.com/miekg/pkcs11`, needs cgo, and
`dlopen`s the module named in the token config. It registers itself with
`cryptoprov.Register("SoftHSM", LoadProvider)`; the manufacturer name is
historical and any PKCS#11 v2.x module works.

## Core abstractions

```mermaid
flowchart TD
    cfg["TokenConfig<br/>(path, serial/label, PIN)"] -->|Init / ConfigureFromFile| lib
    subgraph process ["process-wide"]
        modules["module registry<br/>one *pkcs11.Ctx per loaded library file<br/>refcounted; first ref C_Initialize, last Close C_Finalize"]
    end
    lib["PKCS11Lib (one per token config)<br/>login session, per-slot session pools,<br/>re-login state, Close lifecycle"] --> modules
    lib --> pool["sessionPool per slot<br/>bounded (WithMaxSessions), waiters, unusable-session disposal"]
    lib --> keys["key objects<br/>PKCS11PrivateKeyRSA / PKCS11PrivateKeyECDSA<br/>objectRef = class + CKA_ID for handle refresh"]
    keys -->|"Sign / Decrypt via withKey → withSession"| pool
```

| Abstraction       | File(s)                         | Role                                                                                                                                                                                                                                                                                                                                                                                             |
| ----------------- | ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `module`          | `module.go`, `module_dl_*.go`   | Process-wide registry keyed by the dynamic-loader handle (unix) or path identity. Several `PKCS11Lib`s on one library share one `*pkcs11.Ctx`; the module is finalized only by the last `Close`, and never when it was initialized outside this package (XPKI-001/007).                                                                                                                          |
| `PKCS11Lib`       | `crypto11.go`, `config.go`      | The provider instance: selected slot, login session, pools, `Close()`. `Init` selects the token by every configured field (serial and label), logs in once and keeps that session open so pooled sessions inherit the login.                                                                                                                                                                     |
| `sessionPool`     | `sessions.go`                   | Bounded pool per slot; `withSession` borrows, runs a callback, and recovers from stale sessions and logouts (`relogin`, XPKI-110) at most once each per call. Sessions that failed with device or handle errors are discarded, never reused.                                                                                                                                                     |
| Key objects       | `rsa.go`, `ecdsa.go`, `keys.go` | `PKCS11PrivateKeyRSA`/`PKCS11PrivateKeyECDSA` hold the object handle, slot and public key. `withKey` re-finds the object by `CKA_ID` when a handle was invalidated by a logout. `privateKeyGen` wraps a generated key with its id and label so `IdentifyKey` is cheap.                                                                                                                           |
| Attribute codec   | `common.go`                     | `CK_ULONG` encode/decode at the platform width (XPKI-011), key type and class name maps, ECDSA signature DER helpers, label and id generation from token randomness.                                                                                                                                                                                                                             |
| `cryptoprov` glue | `provider.go`                   | `LoadProvider`; the `KeyManager` of the token the library is logged in to (`ListKeys` on its own read-only session with the re-login check, `KeyInfo`, `DestroyKey`) and the `TokenManager` (`ListTokens`, `Token` for another slot). The filter of a listing becomes the search template (`newKeySearch`); the page token is an offset in the search order. See [keymanager.md](keymanager.md). |

## Main flows

Opening a token (`Init`):

1. Resolve the module: look it up in the registry by loader handle or path;
   the first reference runs `C_Initialize`.
2. `selectToken`: list slots with tokens, match every nonempty configured
   field; no selector at all is an error before the module is loaded.
3. Open the login session on the slot and `C_Login` with `Config.Pin()`
   (literal or `file:`). On any failure after the load, release the module
   reference and close what was opened.

An operation on a key (`Sign`, `Decrypt`, `IdentifyKey`):

```mermaid
sequenceDiagram
    participant C as caller
    participant K as PKCS11PrivateKey*
    participant W as withKey / withSession
    participant T as token
    C->>K: Sign(digest, opts)
    K->>W: borrow session on key.Slot
    W->>T: C_SignInit(mechanism) + C_Sign(handle, digest)
    alt CKR_OBJECT_HANDLE_INVALID / CKR_KEY_HANDLE_INVALID
        W->>T: C_FindObjects by class + CKA_ID (exactly one match)
        W->>T: retry once with the new handle
    else CKR_USER_NOT_LOGGED_IN on the login slot, session is public
        W->>T: relogin (serialized, one C_Login for all waiters) then retry once
    else stale session (CKR_SESSION_HANDLE_INVALID / CLOSED)
        W->>W: purge idle sessions of the slot, open a new one, retry once
    end
    W-->>K: signature
    K-->>C: DER (r,s) for ECDSA; PKCS#1 v1.5 or PSS for RSA
```

Key generation (`GenerateKey`, which calls `Generate{RSA,ECDSA,MLDSA}KeyPairWithLabel`): one
`C_GenerateKeyPair` with public and private templates (`CKA_TOKEN`,
`CKA_PRIVATE`, `CKA_SENSITIVE`, `CKA_EXTRACTABLE=false`, usage flags from
the usage, label and id generated from token randomness when empty). An RSA
key gets both permissions explicitly, the one that was not asked for as
false, because a token's defaults would grant it (SoftHSM defaults
`CKA_SIGN` and `CKA_DECRYPT` to true). Once
the pair exists, a failure to read the public key or the id destroys the
pair and is returned wrapped in `noRetry`, so a retry never leaves an
orphan or duplicates a caller-supplied id.

## Design decisions

- **Share the module, not the sessions.** PKCS#11 forbids a second
  `C_Initialize` in a process; the registry makes concurrent `PKCS11Lib`s
  on one library safe and makes `Close` deterministic (finalize only when
  the last user is gone).
- **One login session per `PKCS11Lib`, pooled working sessions.** The
  login state belongs to the token and is inherited by every session on
  the slot; keeping one logged-in session alive avoids repeated
  `C_Login` and keeps SoftHSM, which logs out when the last session
  closes, logged in.
- **Lazy, bounded recovery.** Logouts, token reinsertion and stale
  handles are detected from the error codes of the failing call and
  repaired at most once per failure class per call, so a broken token
  cannot make a `Sign` loop. A PIN failure is sticky to avoid locking the
  token (XPKI-110).
- **Keys remember their identity, not their handle.** Handles die with a
  logout; `CKA_ID` does not. `PKCS11Object.Handle()` returns the current
  handle, which follows a refresh (a field that could be stale in v1).
- **A context bounds the wait, not the call.** PKCS#11 calls cannot be
  cancelled. `withSessionCtx` fails before it borrows when the context is
  done and gives up the wait for a session when it ends; a waiter that gives
  up passes on the wake-up it consumed, so a returned session is not lost.
  The key generation, lookup and management methods use it, and so do
  `SignContext` and `DecryptContext` of the keys (`cryptoprov.ContextSigner`
  and `ContextDecrypter`, v2); `Sign` and `Decrypt` are those with
  `context.Background()`.
- **Digest-in signing.** `Sign` receives a digest and `opts.HashFunc()`:
  RSA PKCS#1 v1.5 wraps the `DigestInfo` itself (`CKM_RSA_PKCS`), PSS and
  OAEP pass parameters (`CKM_RSA_PKCS_PSS`, `CKM_RSA_PKCS_OAEP`), ECDSA
  signs the raw digest (`CKM_ECDSA`) and the `(r, s)` pair is DER-encoded
  to match `crypto/ecdsa`.
- **Public key needs a public object.** A token stores the public half
  as a separate `CKO_PUBLIC_KEY` with the same id/label; export and
  `FindKeyPair` read it from there.
- **Panics only at init.** `mustMarshal` builds the curve OID table;
  everything else returns wrapped errors. `Sign(nil opts)` on RSA panics
  like the standard library.

## Extension points

- **A new key type** needs: a `CKK_*` entry in `KeyTypeNames` and
  `keyTypeAndClass`, a branch in `findKeyPairOnSession`, a key object type
  with `Sign` (and `Decrypt`) built on `withKey`, a generator on
  `PKCS11Lib` with templates and the `CKM_*_KEY_PAIR_GEN` mechanism, public
  key export from the public object's attributes, a case in
  `ConvertToPublic`, `IdentifyKey` and `GenerateKey`, an entry in `keyTypes`
  and a size attribute in `readKeyDetails` for listings, and
  `getPublicKeyPEM` support for `KeyInfo` with `KeyFieldPublicKey`.
- **Mechanism constants** come from `miekg/pkcs11`; constants the binding
  does not define (newer PKCS#11 versions) can be declared locally with the
  values from the specification header.
- **Test seams** are `sessionOps` (open/close/login/state/find) for
  fixture-free pool and re-login tests, and `exportKeyAdmitted` for the
  `Close` race in `ExportKey`.

## Testing

`TestMain` loads `~/.xpki/softhsm_unittest.json` when present (`make
hsmconfig`); SoftHSM tests call `requireP11` (`testenv.RequireSoftHSM`). The
fixture is softhsm2pqc, SoftHSM 2.7.0 with ML-DSA, installed with its own
`softhsm2.conf` under `~/.xpki/softhsm2pqc`, which `testenv.UseSoftHSMConf`
selects before the module is loaded. Pool,
re-login, lifecycle and `Close` semantics are tested without a token
through `sessionOps`; module sharing, finalize and bare-name aliasing
re-execute the test binary as a child process. Keys generated by tests
persist in the token unless destroyed.

## Post-quantum readiness

PKCS#11 v3.2 defines ML-DSA objects and mechanisms (`CKK_ML_DSA`,
`CKA_PARAMETER_SET` with `CKP_ML_DSA_44/65/87`, `CKM_ML_DSA_KEY_PAIR_GEN`,
`CKM_ML_DSA` for pure signing with an optional context and hedge
parameter, `CKM_HASH_ML_DSA` for the pre-hash variant).
`github.com/miekg/pkcs11` v1.1.2 defines none of these constants. SoftHSM
2.6.1, the test fixture before v2.1, does not implement them; SoftHSM 2.7.0
(softhsm2pqc), the fixture since, does.

Implemented in v1.1 (`mldsa.go`), run against a Kryoptic 1.5.4 token, and
since v2.1 tested on the SoftHSM fixture:

- The v3.2 constants are declared locally (unexported), `KeyTypeNames` maps
  `CKK_ML_DSA` to `ML-DSA`, and `findKeyPairOnSession`, `ConvertToPublic`
  and `IdentifyKey` know the new `PKCS11PrivateKeyMLDSA` type. The public
  key is decoded from `CKA_PARAMETER_SET` and `CKA_VALUE`
  (`mldsa.NewPublicKey`).
- `GenerateKey` with the ML-DSA type (`GenerateMLDSAKeyPairOnSlot`) generates the pair with `CKM_ML_DSA_KEY_PAIR_GEN` and
  `CKA_PARAMETER_SET` on the public template, with the same orphan cleanup
  as the ECDSA path.
- `PKCS11PrivateKeyMLDSA.Sign` validates the options with
  `cryptoprov.MLDSASignerOptions`, then signs the **message** with
  `CKM_ML_DSA` and no mechanism parameter (hedged signing, empty context,
  as X.509 needs). A μ (`crypto.MLDSAMu`) and a context string are errors:
  PKCS#11 v3.2 has no external-μ mechanism and this package does not build
  the `CK_SIGN_ADDITIONAL_CONTEXT` parameter. That is a decision, not a
  gap: X.509, OCSP and JOSE need an empty context and hedged signing (D6),
  and the parameter is a C struct holding a pointer, which would need C memory
  to pass through cgo for a feature no caller here uses.
- `ListKeys` and `KeyInfo` report the parameter set in `Size` and
  `Meta[cryptoprov.MetaParameterSet]`, from `CKA_PARAMETER_SET` of the private
  key.

Verification status: the pure helpers (parameter-set mapping, public key
decoding, option validation) are unit-tested without a token. The
generate/find/sign/list/export/destroy path runs on the SoftHSM fixture in
`TestMLDSAOnSoftHSM` for the three parameter sets, and the conformance suite
generates an ML-DSA key there (`provtest.Config.MLDSA`), so CI covers it
since v2.1: `make hsmconfig` installs softhsm2pqc, SoftHSM 2.7.0 with
ML-DSA, from the image `docker-compose.yml` pins. The same flow runs on
another v3.2 module in `TestMLDSAOnPKCS11v32Token`, which needs its token
config in `XPKI_PKCS11_V32_CONFIG` and skips otherwise:
`make kryoptic-config test-kryoptic` provisions Kryoptic 1.5.4 and runs it, which
passed for all three parameter sets on 2026-11-09 and, with the flow that
SoftHSM runs, on 2026-12-07. Kryoptic has no published
container image, and SoftHSM 2.6.1 and the NSS 3.120 softoken have no ML-DSA
mechanisms. Both tokens were driven through `miekg/pkcs11` with the locally
declared constants; no other binding was needed for ML-DSA signing keys.
