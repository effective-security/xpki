# Certificate extensions: design

Cross-cutting: `oid` (the registry and the Go types), `csr` (extensions of a
profile or a request), `authority` (profiles) and `x/print` (printing).

## Purpose and position

An X.509 extension is an object identifier, a critical flag and an
`extnValue`: DER that only the definition of that extension explains. Before
this design a certificate profile could carry an extension only as that DER
in hex, and `print.Certificate` showed it the same way. A CA built on this
module (`trustyca`) needs both directions in a form people read and write:

- a profile says `tn auth list` with `spc: "1234"`, not
  `hex:3008a006160431323334`;
- a printed certificate shows what its extensions say.

`oid` therefore maps an identifier to a name and to a Go type that encodes
and decodes the value. The same type is the JSON and YAML form, so one
definition serves profiles, requests and printing.

```mermaid
flowchart LR
    P["profile / request<br/>(YAML or JSON)"] -- "content" --> T["Go type<br/>oid.ExtensionValue"]
    T -- "MarshalDER" --> D["extnValue (DER)"]
    D -- "UnmarshalDER" --> T
    T -- "YAML" --> O["print.Extensions"]
    R["oid registry<br/>OID ↔ name ↔ type"] -. selects .-> T
```

Dependencies: `oid` imports no package of this module. `csr` and `x/print`
import `oid`; `authority` uses it through `csr`.

## Core abstractions

| Abstraction                    | File                 | Role                                                                                                                                  |
| ------------------------------ | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `oid.ExtensionValue`           | `oid/registry.go`    | `MarshalDER() ([]byte, error)` and `UnmarshalDER([]byte) error`: the typed form of one extension's value.                              |
| `oid.ExtensionInfo`            | `oid/registry.go`    | Identifier, display name and `New`, the constructor of the type; `New` is nil for an extension that has a name only.                    |
| registry                       | `oid/registry.go`    | Process-global, `sync.RWMutex`. `Register`, `RegisterExtension`, `Name`, `Lookup`, `Parse`, `LookupExtension`, `Extensions`, `NewExtensionValue`, `DecodeExtension`. |
| `oid.ID`                       | `oid/registry.go`    | An identifier inside a typed value; its text is the registered name, or dotted decimals.                                                |
| built-in tables                | `oid/builtin.go`     | `builtinExtensions` and `builtinNames`, loaded into the registry when the package is initialized.                                       |
| `oid.GeneralName`              | `oid/generalname.go` | One name of a GeneralNames value; distinguished names are RFC 4514 strings (`oid/dn.go`).                                                |
| `csr.X509Extension`            | `csr/csr.go`, `csr/extension.go` | `id`, `critical` and either `value` (DER in hex or base64) or `content` (the typed value).                                   |
| `print.Extensions`             | `x/print/extensions.go` | Prints `[]pkix.Extension` as a YAML list in the syntax of a profile.                                                                  |

## Names

Every named identifier is in one namespace: extensions, extended key usages,
access methods, policy qualifiers, QC statements, otherName types and S/MIME
algorithms. A name is compared by its letters and digits, lowercased, so
`Subject Alt Name`, `subject_alt_name` and `subjectAltName` are the same
name. An identifier has one display name (what `Name` returns and printing
shows) and any number of aliases; the built-in aliases are the RFC and
OpenSSL spellings (`subjectAltName`, `cRLDistributionPoints`, `tlsfeature`,
`ct_precert_scts`) and the names this module printed before
(`Subject KeyID`, `CRL Distribution Point`).

A name that is all digits and dots is not accepted, so a name can never be
taken for dotted decimals. `oid.Parse` reads either form.

The names of `oid.ExtKeyUsage`, which profiles use in `usages`, are
registered for their key purpose identifiers, so `server auth` means the
same in `usages` and in a typed extended key usage.

## Typed extensions

| Extension                      | Identifier                | Go type                           |
| ------------------------------ | ------------------------- | --------------------------------- |
| Subject Key Identifier         | `2.5.29.14`               | `oid.OctetString`                 |
| Key Usage                      | `2.5.29.15`               | `oid.KeyUsageBits`                |
| Subject Alt Name               | `2.5.29.17`               | `oid.GeneralNames`                |
| Issuer Alt Name                | `2.5.29.18`               | `oid.GeneralNames`                |
| Basic Constraints              | `2.5.29.19`               | `oid.BasicConstraints`            |
| Name Constraints               | `2.5.29.30`               | `oid.NameConstraints`             |
| CRL Distribution Points        | `2.5.29.31`               | `oid.CRLDistributionPoints`       |
| Certificate Policies           | `2.5.29.32`               | `oid.CertificatePolicies`         |
| Policy Mappings                | `2.5.29.33`               | `oid.PolicyMappings`              |
| Authority Key Identifier       | `2.5.29.35`               | `oid.AuthorityKeyID`              |
| Policy Constraints             | `2.5.29.36`               | `oid.PolicyConstraints`           |
| Extended Key Usage             | `2.5.29.37`               | `oid.ExtendedKeyUsage`            |
| Freshest CRL                   | `2.5.29.46`               | `oid.CRLDistributionPoints`       |
| Inhibit Any Policy             | `2.5.29.54`               | `oid.Integer`                     |
| No Revocation Available        | `2.5.29.56`               | `oid.Null`                        |
| Authority Info Access          | `1.3.6.1.5.5.7.1.1`       | `oid.InfoAccess`                  |
| QC Statements                  | `1.3.6.1.5.5.7.1.3`       | `oid.QCStatements`                |
| Subject Info Access            | `1.3.6.1.5.5.7.1.11`      | `oid.InfoAccess`                  |
| TLS Feature                    | `1.3.6.1.5.5.7.1.24`      | `oid.TLSFeatures`                 |
| TN Auth List                   | `1.3.6.1.5.5.7.1.26`      | `oid.TNAuthList`                  |
| JWT Claim Constraints          | `1.3.6.1.5.5.7.1.27`      | `oid.JWTClaimConstraints`         |
| ACME Identifier                | `1.3.6.1.5.5.7.1.31`      | `oid.OctetString`                 |
| Enhanced JWT Claim Constraints | `1.3.6.1.5.5.7.1.33`      | `oid.EnhancedJWTClaimConstraints` |
| OCSP No Check                  | `1.3.6.1.5.5.7.48.1.5`    | `oid.Null`                        |
| SCT List                       | `1.3.6.1.4.1.11129.2.4.2` | `oid.SCTList`                     |
| CT Poison                      | `1.3.6.1.4.1.11129.2.4.3` | `oid.Null`                        |
| S/MIME Capabilities            | `1.2.840.113549.1.9.15`   | `oid.SMIMECapabilities`           |
| MS Certificate Template Name   | `1.3.6.1.4.1.311.20.2`    | `oid.BMPString`                   |
| MS CA Version                  | `1.3.6.1.4.1.311.21.1`    | `oid.Integer`                     |
| MS Certificate Template        | `1.3.6.1.4.1.311.21.7`    | `oid.MSCertificateTemplate`       |
| MS Application Policies        | `1.3.6.1.4.1.311.21.10`   | `oid.CertificatePolicies`         |
| MS NTDS CA Security            | `1.3.6.1.4.1.311.25.2`    | `oid.GeneralNames`                |
| Netscape Cert Type             | `2.16.840.1.113730.1.1`   | `oid.NetscapeCertType`            |
| Netscape Comment               | `2.16.840.1.113730.1.13`  | `oid.IA5String`                   |

Registered with a name only, so they print with the name and take a raw
`value`: Subject Directory Attributes (`2.5.29.9`), Private Key Usage Period
(`2.5.29.16`), Biometric Info, IP Address Blocks and AS Identifiers
(RFC 3779), Logotype, CABF Organization Identifier, and the CRL and CRL entry
extensions CRL Number, CRL Reason, Invalidity Date, Delta CRL Indicator,
Issuing Distribution Point and Certificate Issuer.

`oid.Extensions()` returns the current list, including what the process
registered.

## Text form

The JSON and YAML keys of a type are the same, in `snake_case`. The form of
every type is in `oid/testdata/openssl_extensions.yaml`, which is the
decoded form of a certificate OpenSSL issued with nearly every typed
extension (`oid/testdata/openssl_extensions.cnf`), and in the vectors of
`oid/extension_test.go` for the extensions OpenSSL does not write.

| Value                          | Text                                                                                                             |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------- |
| identifier (`oid.ID`)          | registered name (`server auth`), or dotted decimals                                                              |
| octets (`HexBytes`, `OctetString`) | hex; `hex:` and `base64:` prefixes and `:` separators are read                                               |
| octets (`Base64Bytes`)         | base64; `hex:` and `base64:` prefixes are read. Used where base64 is the custom: SCT log id and signature        |
| named bits                     | list of names: `[cert sign, crl sign]`                                                                           |
| GeneralName                    | a mapping with one key: `dns`, `email`, `uri`, `ip`, `dirname`, `rid`, `other` or `raw`                          |
| `ip`                           | an address; in name constraints, and only there, a CIDR prefix (`10.0.0.0/8`). A zone is an error                |
| `dirname`                      | RFC 4514 string, most significant RDN last: `CN=CRL Issuer,O=Example\, Inc.,C=US`                                |
| `other`                        | `type` (name or dotted) and `utf8` for a UTF8String value, or `value` with the DER of another value in hex       |
| optional INTEGER               | a key that is absent when the field is (`max_path_len: 0` is a value)                                            |
| NULL                           | `{}`                                                                                                             |
| time                           | RFC 3339                                                                                                         |

```yaml
extensions:
  - id: tn auth list # or 1.3.6.1.5.5.7.1.26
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
  - id: basic constraints
    critical: true
    content:
      is_ca: true
      max_path_len: 0
  - id: ocsp no check
    content: {}
  - id: 1.2.3.4.5 # no registered type
    critical: true
    value: hex:0500
```

Quote strings that YAML reads as another type: digit strings (`"0123"`),
`"no"`, `"0x10"`. `authority.LoadConfig` keeps an unquoted `0123` as text,
but a loader that merges YAML documents may rewrite it as the number 83.

### Distinguished names

A name is written as RFC 4514 defines, and encoded with the string types
OpenSSL uses by default: UTF8String, but PrintableString for `C`,
`SERIALNUMBER` and `DNQ`, and IA5String for `DC` and `EMAILADDRESS`. This is
what the STI-PA uses for the CRL issuer of a SHAKEN certificate, so the
typed form of that distribution point gives the bytes that were configured
in hex before (`authority/testdata/ca-config.extensions.yaml`). A value that
needs another type is written as its DER, `CN=#1e020041`. The short names
are CN, SN, SERIALNUMBER, C, L, ST, STREET, O, OU, T, POSTALCODE, GN, DNQ,
ORGANIZATIONIDENTIFIER, UID, DC and EMAILADDRESS; any other attribute type is
dotted decimals.

The attributes of a multi-valued RDN (`CN=a+OU=b`) are written in the order
of their encodings, as DER requires for a SET OF, whatever the order of the
string.

A decoded name prints the text of any string type (T61String as ISO 8859-1,
BMPString, UniversalString), when the text is in the alphabet of its type:
a PrintableString with `@`, a NumericString with a letter or a
VisibleString with a control character is printed as its DER (`CN=#13…`),
which is written back as it came. A PrintableString is read with the `*`
and `&` that certificates have against the rule, as `crypto/x509` reads it. Encoding it again uses the types above, so a
name that came with other types does not round-trip byte for byte. The same
holds for the explicit text of a user notice, which is read from any of its
string types and written as UTF8String. Printing marks such a value, see
below.

## Profiles and requests (`csr`, `authority`)

`csr.X509Extension` has a raw `value` or typed `content`: one of them, never
both. An extension with neither is an error, where it gave an empty value
before.

- `id`, and every `csr.OID` (for example `allowed_extensions` of a profile),
  is dotted decimals or a registered name. `csr.ParseObjectIdentifier` still
  takes dotted decimals only. An `OID` is written as dotted decimals.
- `content` needs a registered type: for another identifier decoding fails
  with "content needs a registered extension type, use value".
- `GetValue` returns the DER: of `value`, or `Content.MarshalDER()`. Content
  whose Go type is not the registered type of the identifier, or that is a
  nil pointer, is an error.
- `csr.NewExtension(id, critical, content)` builds one in code.
- `CertProfile.Validate` (and so `authority.LoadConfig`) calls `GetValue` for
  every extension of a profile: a value that does not decode or content that
  does not encode fails when the configuration is loaded, not at the first
  request. The raw `value` is not parsed: it stays the way to issue bytes
  this package would not write.
- Precedence, allow-lists and the conflict rules of `authority` did not
  change: they work on the identifier and the encoded value
  ([`authority/README.md`](../../authority/README.md)).

### Decoding the content

The Go type of `content` depends on `id`, a sibling key, so
`X509Extension` has its own `UnmarshalJSON` and `UnmarshalYAML`.

- YAML uses the `UnmarshalYAML(unmarshal func(any) error)` form of the
  interface, which `go.yaml.in/yaml/v3`, `gopkg.in/yaml.v3` and
  `gopkg.in/yaml.v2` all call, so `csr` and `oid` import no YAML package and
  work with the loader of the application. It decodes twice: first the
  identifier and whether `content` is present, then `content` into the type.
  Both passes name every key of an extension, so a strict decoder
  (`KnownFields(true)`, `UnmarshalStrict`) still rejects unknown keys of the
  extension and of the content.
- JSON decodes `content` with `DisallowUnknownFields`.
- `content: null`, or `content:` with nothing after it, is no content. An
  extension whose value is NULL is written `content: {}`.

## Printing (`x/print`)

`print.Certificate` with `verboseExtensions` and `print.CertificateRequest`
print the extensions with `print.Extensions`, indented under `Extensions:`:

```yaml
Extensions:
  - id: 1.3.6.1.5.5.7.1.26 # TN Auth List
    critical: false
    content:
      - spc: 969H
  - id: 2.5.29.19 # Basic Constraints
    critical: true
    content: # encodes differently, the value is hex:3003010100
      is_ca: false
  - id: 2.5.29.15 # Key Usage
    critical: true
    content:
      - signing
  - id: 1.3.999.1
    critical: false
    value: hex:0500
```

- The list is the `extensions` of a profile: it can be pasted into one. The
  identifier is dotted decimals, which a reader of any version resolves, and
  the name is a comment.
- An extension without a type, or with a value that does not decode, is
  printed as `value: hex:…`; a decoding error is a comment on that line
  (`cannot decode: …`). So is content YAML cannot hold, a text of several
  lines that starts with a tab (`cannot print the content: …`). Printing
  never fails on a certificate.
- When the decoded content encodes to other bytes than the certificate has,
  the line of `content` has the comment `encodes differently, the value is hex:…`. This
  happens for a value that is BER and not DER (the sample above encodes the
  default `cA FALSE`), for a name or a user notice with other string types,
  and for a multi-valued RDN that is not sorted. A value the extension does
  not allow, such as an empty list, does not decode.

## Design decisions

- **Types in `oid`, not in `csr` or `authority`.** Printing needs them
  without the request vocabulary, and `oid` already was the leaf package of
  names. `oid` has no YAML dependency: types use struct tags,
  `encoding.TextMarshaler`, and the `UnmarshalYAML(func(any) error)` and
  `MarshalYAML() (any, error)` forms.
- **One type per extension value, not per identifier.** Freshest CRL shares
  `CRLDistributionPoints`, Subject Info Access shares `InfoAccess`, and
  extensions that are a bare OCTET STRING, INTEGER, NULL or string use
  `OctetString`, `Integer`, `Null`, `IA5String` and `BMPString`.
- **`cryptobyte` for DER.** The values have CHOICE types, implicit and
  explicit tags and optional fields that `encoding/asn1` struct tags do not
  express well (GeneralName, DistributionPointName, TNEntry). Encoders write
  DER: named bit lists without trailing zero bits, default values left out.
- **Strict decoding.** Trailing data, an unknown named bit, padding bits
  that are set, a wrong tag or a structure the extension does not allow is
  an error, and a decoder never
  panics on input. A decoder ends by encoding what it read (`checkEncodes`),
  so it rejects every value the encoder rejects, a negative path length, a
  TLS feature above 65535, a telephone range of one number, an empty list:
  content that prints from a certificate is content a profile takes. What a
  type does not model, or would not write back from its text (an address
  range outside name constraints, a directory name with a country that is
  not printable), is kept as DER: a GeneralName
  form without text (x400Address, ediPartyName) or with a value that does
  not decode goes to `raw`, an otherName value that is not a UTF8String to
  `value`, a policy qualifier that is not a CPS URI or a plain explicit text
  to `type: <dotted>` with `value: <hex DER>`.
- **Encoders validate.** `MarshalDER` rejects a value the extension does not
  allow (an empty list where the ASN.1 says `SIZE (1..MAX)`, a telephone
  number that is not digits, a name that is not IA5, an address range
  outside name constraints), and a part given as DER (`raw`, an otherName
  `value`, a `#hex` attribute value, a qualifier) must be one element, so a
  profile cannot issue a malformed extension through `content`.
- **The registry is global and nothing is removed from it.** A profile
  names extensions by string, so the mapping has to be the same everywhere
  in the process. Registering the same identifier and name again is
  allowed; a name for another identifier, or another display name for an
  identifier, is an error. `RegisterExtension` with a constructor sets the
  type of the identifier, also when it had one, so an application can give
  a built-in extension its own type; without a constructor the identifier
  keeps the type it has. A constructor that returns nil, or a nil pointer,
  is an error when it is registered, and when a value is asked of it later:
  decoding does not panic on a bad registration. Register at start-up,
  before profiles are read.
- **Compatibility of the verbose print.** The `Extensions:` section changed
  from `oid:`/`value:` lines to the YAML list. It is the output of
  `xpki-tool cert info --extensions` and `xpki-tool csr-info`; see the v2.0
  release notes.

## Extension points

- A new extension: implement `oid.ExtensionValue` with JSON/YAML tags and
  call `oid.RegisterExtension` at start-up; profiles and printing then use
  it. Inside this module, add it to `builtinExtensions`, add a vector to
  `oid/extension_test.go` (`TestExtensionVectorsCoverTypes` fails without
  one) and a row to the table above.
- A name for an identifier (a key purpose, an otherName type):
  `oid.Register`, or `builtinNames`.
- Not built: typed printing of CRL and OCSP extensions, and types for
  RFC 3779 resources, Logotype and Subject Directory Attributes
  ([roadmap](../../ROADMAP.md) item 13).

## Testing approach

- `oid/extension_test.go`: every extension of the OpenSSL 3.5 reference
  certificate decodes to the golden YAML and encodes back to the same bytes,
  directly, through YAML and through JSON (`-update` rewrites the golden
  file); vectors for the STIR/SHAKEN extensions (checked with
  `openssl asn1parse` against the modules of RFC 8226 and RFC 9118), an SCT
  list of a public certificate, and the extensions `crypto/x509` writes.
- `oid/extension_errors_test.go`: tables of values each encoder rejects, DER
  each decoder rejects, and text that names no value.
- `oid/generalname_test.go`: distinguished name string types and escapes,
  the name forms kept as `raw`, IP addresses and prefixes.
- `oid/registry_test.go`: names, registration conflicts, and registration
  racing with lookups (run with `-race`).
- `csr/extension_test.go`: profile syntax in YAML (strict and not) and JSON,
  the errors, and a request built from `csrprofiles/shaken_sp.yaml`.
- `authority/extensions_typed_test.go`: `LoadConfig` of
  `testdata/ca-config.extensions.yaml` and `.json`, the issued certificate,
  load-time rejection, and the policies an issuer writes decoded by
  `oid.CertificatePolicies`.
- `x/print/extensions_test.go`: exact output, and the output read back as a
  profile gives the bytes of the certificate.

## Post-quantum readiness

Extensions do not depend on the key type. The ML-DSA key usage rule
(RFC 9881) stays in `authority` and reads the encoded Key Usage, so it
applies to a typed `key usage` extension of a profile as it does to a raw
one.
