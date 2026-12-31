# Provider credentials

How an application loads an AWS KMS or a Google Cloud KMS provider that
authenticates with credentials that are not those of the process: roadmap item
15, implemented in v2.1. The
package around it is in [cryptoprov.md](cryptoprov.md), and what a client sees in
the [release notes](../RELEASE_NOTES_2.1.md).

## Problem

A KMS provider authenticated as the process: the AWS SDK default chain, or
Google Application Default Credentials. That fits one deployment with one
account. An application with several customers (trustyca, its item RM-013) loads
the KMS account of one of them for that customer only, from a row of its
database, and needs three things the module did not have:

1. credentials next to the configuration, for one provider and not for the
   process;
2. no way back to the identity of the process: a provider of a customer that
   signs with the identity of the pod is a breach, not a fallback;
3. nothing on disk: the row is decrypted in memory.

A PKCS#11 provider has this already: the PIN is part of its configuration.

## Contract

```mermaid
flowchart LR
    row["row of the customer"] -->|"unprotect"| app
    app -->|"ParseTokenConfig"| cfg["TokenConfig"]
    app -->|"json.Unmarshal (strict)"| creds["Credentials"]
    cfg --> load["LoadProviderWithCredentials"]
    creds --> load
    load --> reg{"credentials loader<br/>of the manufacturer"}
    reg -->|"AWSKMS, GCPKMS"| prov["Provider"]
    reg -->|"none"| ns["ErrNotSupported"]
    reg -->|"left out of the build"| ex["ErrProviderExcluded"]
```

| Symbol                        | File             | Role                                                                                                                   |
| ----------------------------- | ---------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `Credentials`                 | `credentials.go` | One of `AWS` (`AWSCredentials`) and `GCP` (`GCPCredentials`); plain data without an SDK type; strict JSON and YAML forms (`credentials_decode.go`) |
| `ErrInvalidCredentials`       | `credentials.go` | Missing or incomplete credentials, or those of another cloud                                                           |
| `LoadProviderWithCredentials` | `loader.go`      | Validates the credentials and calls the credentials loader of the manufacturer                                         |
| `RegisterWithCredentials`     | `loader.go`      | A provider package registers its `CredentialsLoader` after its `ProviderLoader`; without that one, or nil, is an error     |
| `ParseTokenConfig`            | `config.go`      | A token configuration from its content; it reads no file, so a `file:` PIN is an error                                  |
| `InitWithCredentials`         | both KMS packages | The typed constructor, for code that imports the provider                                                              |
| `CheckRoleExternalID`         | `awskmscrypto/rolecheck.go` | Checks that a role that the process assumes requires its external ID; `ErrExternalIDNotRequired`, `ErrRoleDenied` |
| `LoadPrivateKeyFrom`, `NewSignerFrom` | `utils.go`, `signer.go` | Load a key from a given provider; a URI of another one is `ErrProviderMismatch`                              |
| `Crypto.AddWithID`, `ByID`, `IDs`, `Remove` | `provider.go` | Providers that only an ID of the application finds                                                       |

## What each provider accepts

| Credentials                                      | Who asks for the key operations                         | Who asks for the temporary credentials      |
| ------------------------------------------------ | ------------------------------------------------------- | ------------------------------------------- |
| AWS access key, with or without a session token  | The access key                                          | nobody                                      |
| AWS access key and `role_arn`                    | The role                                                | The access key (`sts:AssumeRole`)           |
| AWS `role_arn` and `external_id`                 | The role                                                | The process (`sts:AssumeRole`)              |
| GCP `service_account_key`                        | The service account of the key                          | nobody                                      |
| GCP key and `impersonate_service_account`        | The impersonated account                                | The account of the key                      |
| GCP `impersonate_service_account`, `delegates`   | The impersonated account                                | The process, through the delegates          |

A role and an impersonated account are the better choice: the customer keeps
the trust in its own account and can end it, and the application stores no
long-lived key. An access key and a service account key are for a customer that
can not set up the trust.

## Design decisions

- **Credentials are an argument, not a method of the configuration.** An
  optional `Credentials()` next to `TokenConfig` was rejected: the documented
  way to add a PIN is a type that embeds `TokenConfig`, which would hide the
  method, and the provider would then load with the identity of the process
  and no error. A new method of `TokenConfig` itself breaks every
  implementation. `Attributes` is a comma-separated, non-secret field.
- **A provider opts in.** A `ProviderLoader` can not say that it ignored the
  credentials, so a provider takes them through a second loader, and one
  without it is refused with `ErrNotSupported`.
- **It fails closed.** Nil, empty, incomplete or foreign credentials are an
  error before a loader or a client exists. A role or a token that is refused
  fails the key operation; no other identity is tried.
- **An external ID is required for a role that the process assumes.** The
  identity of the process is trusted by the roles of all customers, so a
  customer that names the role of another would get its keys (the confused
  deputy). The external ID ties the role to one customer, which works only when
  the application chooses it and the trust policy of the role checks it
  (`sts:ExternalId`). STS ignores an external ID that the policy does not ask
  for, so a role without the condition is open to every customer that knows its
  ARN. The provider can not see the policy; the application
  [checks the role](#what-the-application-must-do).
- **The check of a role counts only a denial as one.** `CheckRoleExternalID` asks
  STS with the right external ID first, because a role that does not exist is
  denied in every way, then without one and with a random one. The three requests
  have one identity of the process, which is resolved before them: a pod whose web
  identity is refused gets the same `AccessDenied`, and that says nothing about
  the role. A timeout, a throttled request and an expired identity are errors that
  are neither `ErrRoleDenied` nor `ErrExternalIDNotRequired`. So is an answer to
  the right external ID without complete credentials; the same answer to another ID
  is not a denial, so the role is refused. The check is not a part of loading, which
  makes no request.
- **An ID of a provider is not in its names or its key URIs (roadmap item 16).**
  `Crypto` found a provider by manufacturer and model only, so two customers of
  one cloud had a collision, and a key URI, which a caller can write, selected the
  provider. A provider of `AddWithID` is found by `ByID` alone: a lookup by names,
  `LoadPrivateKey` and `Providers` do not return it, also when it is the only one
  with its names. One instance can not be in a `Crypto` both ways, so a provider
  that can not be compared with itself gets no ID. The ID is no
  method of `Provider` or `TokenConfig`, which would break every implementation.
- **The provider of a key is an argument.** `LoadPrivateKeyFrom` takes the
  provider that the application selected and compares the names in the URI with
  it before any request. The names are a check and not a lookup.
- **Google Cloud has no external ID.** A service account that is impersonated
  with the identity of the process has the same problem. An application either
  checks that the customer owns the account, or creates a service account of its
  own for each customer, which the customer trusts, and names it as the
  delegate.
- **Only a service account key is accepted as JSON.** The other types of Google
  credential files (`external_account` and more) name URLs that the process
  would call, files it would read and commands it would run. The token server
  of a key is not taken from the key either: it is Google's, and a key that
  names another is refused. The email of an account must have the form of
  one, since it becomes part of a URL.
- **AWS needs the `Region` attribute.** Without it the SDK would use the region
  of the process.
- **Google Cloud requests name no quota project.** The SDK adds the
  `GOOGLE_CLOUD_QUOTA_PROJECT` of the process to the requests of any
  credentials it is given, and the account of a customer has no right to that
  project. So the tokens are per-RPC credentials of the connection, and the
  authentication of the SDK is off. gRPC sends such tokens over TLS only.
- **An operation does not wait for a token longer than its context.** The tokens
  of the Google libraries take no context, and the credentials cache of the AWS
  SDK renews without the one of the operation. So the per-RPC credentials for
  Google Cloud are the provider's own: operations share one request for a token
  and stop waiting when their context ends. One renewal of a role, with its
  retries, and one renewal of a Google token, with all its requests, end after 30
  seconds, so that a server that does not answer can not stop a provider for
  good. The token sources of Google keep the context they are created with, so
  each renewal creates its own: a source that lives as long as the provider has
  either no deadline or one that has passed. The exception is the metadata
  server, which the SDK asks without a context and with limits of its own.
- **No request at load.** The metadata server is not asked either:
  the default credentials that impersonate an account are looked for with the
  first token, and a process that has none fails that operation. An
  application that wants to check credentials when they are entered lists one
  key. The AWS SDK asks the metadata server for the Region of the instance when it
  loads a configuration with `AWS_DEFAULTS_MODE=auto`. A provider with
  credentials turns that request off, and the mode is resolved from the
  environment, or is `standard`: it is about timeouts and retries. The identity of
  the process that assumes a role may still come from the metadata server, with
  the first operation.
- **A record is decoded strictly.** `json.Unmarshal` ignores an unknown field,
  and credentials without that field can be valid for another identity: a
  misspelled `service_account_key` next to an account to impersonate would ask for
  the token as the process, and a misspelled `role_arn` next to an access key
  would sign with the key. `Validate` can not tell this from an intention. So the
  JSON and YAML decoders of the types refuse a field that is unknown, repeated,
  empty or null, also for a caller that uses `json.Unmarshal`. A decoder that does
  not call them, such as one of TOML, has to do it itself.
- **No rotation in place.** Load a new provider and replace the old one, and the
  signers taken from it. Credentials of a role and tokens are renewed by the
  provider. A closed provider and its signers return `ErrClosed`, for both clouds.
  `Close` waits for the operations in flight, each as a whole, so that a key
  generation is not stopped between two requests. The deletion of a key whose
  creation did not complete does not end with the caller, so it has 30 seconds of
  its own. A renewal of a role that such an
  operation started may end after it, within its 30 seconds; its credentials are
  not used.
- **Secrets are not printed.** `String` and `Format` redact, so every `fmt`
  verb does, also one that is wrong for the type, such as `%d`. `fmt` calls no
  method for `%p` of a value or for credentials in an unexported field of
  another struct, so do not print those. `xlog` redacts a value that is the
  credentials; it writes a struct or a slice that has them as JSON, with the
  secrets, so do not log one. An error may have a role or an email, and never a
  secret; the `token_uri` of a key that is refused is left out, since a URL can
  have a password. JSON and YAML have the secrets, because the application stores
  them.

## A provider confined to a part of an account

Roadmap item 18, v2.1. An application can keep the keys of several customers in
one account of its own, with an identity for each customer. The policies of the
account keep the customers apart; a provider that refuses the keys of another
customer is a second check, for the day a policy is too wide.

**Google Cloud** has a place for this, the key ring. The `Keyring` attribute is
required, every request names a resource below it, and a key ID can not leave it:
`keyIDVersion` accepts one name and a version number, so an ID with a `/` or a
full resource name is refused. `TestKeyID_StaysInKeyRing` checks the resource name
of every request for IDs that try.

**AWS** has no such place, so `awskmscrypto` takes two attributes
(`confine.go`). A key is in the scope of the provider when KMS says that it has

- an alias that starts with `alias/` and the `AliasPrefix`, and
- every tag of `RequiredTags`, with its value.

| Operation                         | What a confined provider does                                                                 |
| --------------------------------- | --------------------------------------------------------------------------------------------- |
| `GenerateKey`                     | Creates the key with the tags and gives it the alias `alias/<prefix><label>`; the label stays the description |
| `GetKey`, `KeyInfo`, `ExportKey`, `DestroyKey` | `DescribeKey` of the name, then the check of the key id it returned, then the request for that id |
| Each signature                    | The check, then `Sign`                                                                        |
| `ListKeys`                        | The keys that pass the check                                                                  |

- **The key is checked, not its name.** A caller names a key by its id, its ARN or
  an alias. The aliases and the tags are read for the key that `DescribeKey`
  returned, and the request that follows, the signer and the URI of `ExportKey` name
  its key id: an alias can be moved to another key at any time.
- **A key of another account is outside.** `DescribeKey` answers for one whose policy
  allows it. The check names the key by its ARN, since a copy of a multi-Region key
  in this account has the same key id, and KMS lists aliases and tags of the own
  account only.
- **Each operation checks.** Nothing is cached, so a key that loses its alias or a
  tag is refused at the next signature. That costs one `ListAliases` with a
  prefix and one `ListResourceTags` with tags (more for a key with several pages),
  which count against the request quotas of the account. A key that signs often
  needs that rate, or a provider without the attributes behind a check of the
  application.
- **It fails closed.** A request of the check that fails, is denied or is empty
  is an error of the operation; the identity needs `kms:DescribeKey`,
  `kms:ListAliases` and `kms:ListResourceTags`. A listing leaves out a key whose
  aliases or tags it may not read, and logs it.
- **A key outside the scope is `ErrKeyOutOfScope`, not `ErrKeyNotFound`.** Code that
  destroys a key takes "not found" for "already destroyed". The error calls the key
  what the caller called it, and does not say which aliases or tags it has. That the
  key exists is not hidden, and the text of an error of KMS itself may name it.
- **A mistake in the attributes does not widen the scope.** An empty condition is
  an error of `Init`, and with a condition so is an attribute that is unknown,
  repeated or without a value, for one the second tag after a comma instead of a
  semicolon. The
  prefix must end with a separator, since `org-1` would have the keys of `org-10`.
  Letters, digits, `/`, `_` and `-` are all KMS allows in an
  alias. What `Init` can not see is a configuration whose only condition is misspelled:
  unknown attributes were always ignored. An application that writes the
  configuration tests that a key of another customer is refused.
- **An alias is part of a key with a prefix.** Without it the provider would
  refuse its own key, so a label is required and a failed `CreateAlias` discards the
  key. An alias has one key: a second `GenerateKey` with a label, or with one that
  gives the same alias (`a b` and `a_b`), fails. The alias stays with a destroyed
  key until KMS deletes it, after the waiting period. The alias is created after the
  public key is read, so that a failure there does not take the label. An alias that
  is too long for KMS (256 characters with `alias/`) is refused before the key is
  created.
- **KMS is eventually consistent.** `GenerateKey` waits, up to about five seconds,
  until KMS shows the alias and the tags of the new key, so that its first
  signature is not refused. A key that is not seen by then is returned and logged:
  KMS confirmed both, and the signer checks for itself.

The limits:

- The check is made by the process that holds the credentials. It guards against
  a defect, such as a key ID of the wrong customer, and not against whoever has the
  process or its credentials. The rights in the account stay the boundary: give
  each customer a role whose policy names its tags (`aws:ResourceTag`).
- Whoever may create an alias or tag a key can put it in a scope. The identity
  that signs should have neither `kms:CreateAlias`, `kms:UpdateAlias` nor
  `kms:TagResource` for existing keys; let another identity make the keys.
- A key can have an alias of two prefixes, and is then in both scopes. A tag has
  one value, so `RequiredTags` tells two customers apart where a prefix can not.
- A signer of `awskmscrypto.NewSigner` belongs to no provider and is not checked.
- With `TagSearch`, a listing takes the tags from the tagging API, which can be
  behind KMS for a short time. A listed key is checked again when it is used.

## What the application must do

- Protect the stored form of `Credentials`, for example with `dataprotection`.
- Check that a record has a key when the customer has to give one
  (`GCPCredentials.ServiceAccountKey`, `AWSCredentials.HasAccessKey`). A record
  without the field is a valid request to use the identity of the process, and
  only the application knows that it is not meant. A listing that works does not
  show which identity asked for the token.
- Choose the external ID, and the delegate, for each customer.
- Accept a role that the process assumes only when its trust policy requires the
  external ID. Give the customer the policy with the condition below, and when the
  role is entered call `awskmscrypto.CheckRoleExternalID`. Accept the role only
  when it returns nil. Repeat the check from time to time, since the customer can
  change the policy. The check sees the answers of STS only, so:
  - the policies of the process must not have a condition on `sts:ExternalId`,
    which would deny the probes for a role that is open;
  - choose external IDs that are random as a whole: a trust policy that accepts a
    pattern, such as `org-*`, denies the random ID of the check and accepts the
    external IDs of other customers.

  ```json
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::<account of the application>:role/<its role>"},
      "Action": "sts:AssumeRole",
      "Condition": {"StringEquals": {"sts:ExternalId": "<external ID of the customer>"}}
    }]
  }
  ```
- Not take `Endpoint`, `TaggingEndpoint` or the `Path` of a PKCS#11 module from a
  customer: the first two decide where the credentials are sent and which hosts
  the process calls, the last loads a library into the process.
- Keep each provider to its customer. Select the provider from the records of the
  application, after the check that it belongs to the authenticated customer, and
  load the key with `LoadPrivateKeyFrom` or `NewSignerFrom`. Keep the providers in
  a `Crypto` with `AddWithID`, or give each customer a `Crypto` of its own. An ID
  identifies a provider and authorizes nobody: `Crypto` does not know customers.
  Do not use `Add` and `LoadPrivateKey` for the providers of several customers:
  they take the provider from the names in the key URI, so a customer that can
  choose a URI can name the provider of another, and a model for each customer does
  not prevent it. Test that a URI of another customer makes no request to its KMS.
- Retire the old provider when credentials change or a customer leaves: `Remove`
  it, replace the signers that are cached, and `Close` it. `Remove` does not close
  it. The credentials stay valid in the cloud account: revoke them there when they
  must not be used again.

Some settings of the process still apply, since they are about the network and
not about identity: the AWS SDK reads `AWS_ENDPOINT_URL` (and its forms for a
service), retries and proxies from the environment and the shared configuration.

## Permissions that were enough

With these the runs of 2026-12-31 on the real services made a key, signed, listed and
destroyed it. They were enough; a smaller set was not looked for.

**AWS.** Both roles had this policy. The provider was confined with `AliasPrefix` and
`RequiredTags`, and did not use `TagSearch`, which needs `tag:GetResources` too.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "kms:CreateKey", "kms:TagResource", "kms:CreateAlias",
      "kms:DescribeKey", "kms:GetPublicKey", "kms:Sign",
      "kms:ListKeys", "kms:ListAliases", "kms:ListResourceTags",
      "kms:ScheduleKeyDeletion"
    ],
    "Resource": "*",
    "Condition": {"StringEquals": {"aws:RequestedRegion": "<region>"}}
  }]
}
```

It allows every key of the account in the region: a role for one customer of several
needs a condition on its tags, which was not tried. The trust policy was the one
[above](#what-the-application-must-do), and the one of the role that the access key
assumes had no condition. The access key without a role was the one of an
administrator, so that run says nothing about permissions.

**Google Cloud.** The account that uses the keys had, on the key ring only,
`roles/cloudkms.admin` and `roles/cloudkms.signerVerifier`. For impersonation, each
identity had `roles/iam.serviceAccountTokenCreator` on the next account: the process
on the account, or the process on the delegate and the delegate on the account.

A new right took a minute or two to have an effect in Google Cloud. Until then the
operation fails with the error for a missing right.

## Testing

The tests set an identity of the process and check that no request has it.
`awskmscrypto/credentials_test.go` runs the SDK against local STS and KMS
servers and reads the access key ID and the region from the signature of each
request; a local metadata server shows that loading does not ask it.
`awskmscrypto/rolecheck_test.go` gives the check of a role each answer of STS, and
`awskmscrypto/lifecycle_test.go` closes a provider with operations in flight.
`gcpkmscrypto/credentials_test.go` has a token server, the IAM
Credentials API and a KMS over TLS, and reads the token and the quota project of
each request. Both load several customers at once and run with `-race`.

`TestLiveKMSCredentials` of both packages runs one kind of credentials against the
real service. It is opt-in and makes one billable key:

```sh
XPKI_LIVE_AWS_KMS_REGION=<region> XPKI_LIVE_AWS_KMS_CREDENTIALS=<file> \
  go test ./cryptoprov/awskmscrypto/ -run 'TestLiveKMSCredentials$' -count=1 -v
XPKI_LIVE_GCP_KMS_KEYRING=projects/<p>/locations/<l>/keyRings/<r> XPKI_LIVE_GCP_KMS_CREDENTIALS=<file> \
  go test ./cryptoprov/gcpkmscrypto/ -run 'TestLiveKMSCredentials$' -count=1 -v
```

The file has `cryptoprov.Credentials` as JSON, with the secrets: give it the mode
`0600` and delete it after the run. What passed on 2026-12-31, and what was not run, is
in the [release notes](../RELEASE_NOTES_2.1.md#validation).
