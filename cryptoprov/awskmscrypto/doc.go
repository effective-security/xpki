// Package awskmscrypto implements cryptoprov.Provider and cryptoprov.KeyManager
// over AWS KMS asymmetric signing keys (RSA 2048/3072/4096, NIST P-256,
// P-384, P-521 and ML-DSA-44/65/87). It registers itself as manufacturer
// "AWSKMS". Credentials, the default region and retries come from the
// default AWS SDK chain. Keys never leave KMS: ExportKey returns a pkcs11:
// URI and Sign calls kms:Sign with a digest, after checking the options
// against the algorithms KMS reports for the key. Encryption keys
// (cryptoprov.KeyUsageEncrypt, ENCRYPT_DECRYPT) are not supported.
//
// The token config Attributes field carries comma separated "Name=value"
// settings, all optional:
//
//   - Endpoint=<url> and Region=<region> select the KMS endpoint.
//     Provider.Region returns the Region of the client: this attribute, or
//     the one of the SDK chain when it is not set;
//   - TagSearch=true answers a tag filter with the Resource Groups Tagging
//     API and makes GenerateKey write the xpki-label, xpki-type, xpki-size
//     and xpki-usage tags (TaggingEndpoint=<url> is the endpoint of that
//     API). It needs tag:GetResources and kms:TagResource;
//   - LabelSearch=scan makes a label filter describe every key and match
//     its description, instead of looking the label up through its alias;
//   - DescribeConcurrency=<n> is the number of per-key requests a listing
//     has in flight at once (1 to 64, default 8);
//   - MetadataCacheSize=<n> is the number of keys whose immutable metadata
//     the provider remembers (default 50000, 0 disables);
//   - AliasPrefix=<prefix> and RequiredTags=<name>=<value>;<name>=<value>
//     confine the provider to a part of the account, as described below.
//
// ListKeys needs kms:ListKeys, kms:DescribeKey and kms:ListAliases, and
// kms:ListResourceTags when it reads tags without TagSearch. KMS has no
// search: Provider.ListKeys describes how a listing narrows its candidates
// (the alias of a label, the tagging API, cached key metadata) before it
// describes a key, and what each filter costs.
//
//	req := &cryptoprov.ListKeysRequest{
//		Filter: cryptoprov.KeyFilter{
//			LabelPrefix: "issuer-",
//			Usage:       cryptoprov.KeyUsageSign,
//		},
//		Fields: cryptoprov.KeyFieldMetadata,
//	}
//	for key, err := range cryptoprov.AllKeys(ctx, provider, req) {
//		if err != nil {
//			return err
//		}
//		fmt.Println(key.ID, key.Label, key.Type, key.Size)
//	}
//
// # Credentials
//
// InitWithCredentials, and cryptoprov.LoadProviderWithCredentials, load a
// provider that does not authenticate as the process: with an access key, with
// a role (which needs an external ID when the process assumes it), or with a
// role that the access key assumes. The external ID protects only a role whose
// trust policy checks it (sts:ExternalId), which the application has to verify
// with CheckRoleExternalID:
//
//	err := awskmscrypto.CheckRoleExternalID(ctx, cfg, creds.AWS)
//	switch {
//	case errors.Is(err, awskmscrypto.ErrExternalIDNotRequired):
//		// refuse the role: another customer could use it
//	case errors.Is(err, awskmscrypto.ErrRoleDenied):
//		// the customer has to install the trust policy
//	case err != nil:
//		// not checked: try again, and do not accept the role
//	}
//
// The Region attribute is required with credentials. The Endpoint attributes say
// where the credentials are used: do not take them from the owner of the
// credentials.
//
// Provider.Close stops the provider and the signers it returned: they refuse new
// operations with ErrClosed, and do not assume the role again.
//
// # A provider confined to a part of an account
//
// A provider reaches every key that its credentials may use. With AliasPrefix it
// has only the keys with an alias that starts with the prefix, and with
// RequiredTags only those with every one of the tags; with both, a key needs both:
//
//	cfg, err := cryptoprov.ParseTokenConfig("acme.json", []byte(`{
//		"Manufacturer": "AWSKMS",
//		"Model": "acme",
//		"Attributes": "Region=us-west-2,AliasPrefix=acme/,RequiredTags=org=acme;env=prod"
//	}`))
//	if err != nil {
//		return err
//	}
//	provider, err := awskmscrypto.Init(cfg)
//
// GenerateKey sets the alias, "alias/acme/<label>", and the tags. GetKey, KeyInfo,
// ExportKey, DestroyKey and each signature refuse another key of the account with
// ErrKeyOutOfScope, whether it is named by its id, its ARN or an alias, and
// ListKeys does not list it. The provider reads the aliases (kms:ListAliases) and
// the tags (kms:ListResourceTags) of the key from KMS for each of these calls, one
// request for each attribute, and caches neither.
//
// The prefix is given without "alias/" and ends with "/", "_" or "-". An
// empty condition is an error of Init, as is, with a condition, an attribute that
// is not in the list above, is set twice or has no value. A name that is misspelled when it is the only
// condition is ignored, as any unknown attribute of a provider without a
// condition is.
//
// The check guards against a defect of the application, not against someone who
// has its credentials: the policies of the account are the boundary.
//
// # Builds without AWS KMS
//
// The build tag xpki_without_aws replaces the package with a stub that does
// not import the AWS SDK, for a binary that never runs on AWS:
//
//	go build -tags xpki_without_aws ./...
//
// The stub has ProviderName, ExcludedReason, ErrKeyOutOfScope, KmsLoader,
// KmsCredentialsLoader and CheckRoleExternalID with its two errors, and nothing
// else. The loader stays
// registered, so loading an "AWSKMS" token config fails with an error that is
// cryptoprov.ErrProviderExcluded and names the tag, and ExcludedReason returns
// the same reason, which is empty in a build that has the provider. Code that uses any other name of this package does not
// compile with the tag.
package awskmscrypto
