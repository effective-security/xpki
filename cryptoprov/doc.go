// Package cryptoprov provides a unified interface for cryptographic operations
// across different providers and hardware security modules (HSMs).
//
// This package abstracts cryptographic operations to support:
//   - PKCS#11 compatible HSMs via the sibling crypto11 package
//   - AWS KMS for cloud-based key management
//   - Google Cloud KMS for cloud-based key management
//   - In-memory providers for testing and development
//   - Custom providers through the Provider interface
//
// The package handles key generation, signing, encryption, and key management
// operations in a provider-agnostic way, allowing applications to switch
// between different cryptographic backends without code changes. Keys are
// RSA, ECDSA or ML-DSA (FIPS 204, post-quantum); an ML-DSA signer signs
// messages rather than digests, see MLDSASignerOptions.
//
// Configuration is a small JSON, YAML or TOML token config whose Manufacturer field
// selects a loader registered with Register; provider packages register
// themselves in init(), so import them for side effects before calling Load.
// LoadProviderFromConfig loads one provider from a TokenConfig that is not a
// file, such as a configuration read with LoadTokenConfig and wrapped to
// supply a PIN the operator typed.
// LoadProviderWithCredentials loads a KMS provider that authenticates with
// Credentials of its own and not with the identity of the process, such as
// the account of a customer that the application keeps encrypted in a
// database; ParseTokenConfig reads the configuration next to them:
//
//	cfg, err := cryptoprov.ParseTokenConfig("org.json", configJSON)
//	if err != nil {
//		return err
//	}
//	provider, err := cryptoprov.LoadProviderWithCredentials(cfg, &cryptoprov.Credentials{
//		AWS: &cryptoprov.AWSCredentials{
//			RoleARN:    org.RoleARN,
//			ExternalID: org.ExternalID,
//		},
//	})
//
// Such an application knows whose provider it uses. It loads a key from that
// provider with LoadPrivateKeyFrom or NewSignerFrom, which refuse the key URI of
// another provider, and may keep the providers in a Crypto by an ID of its own
// (AddWithID, ByID, Remove), where no key URI finds them:
//
//	if err := providers.AddWithID(org.ProviderID, provider); err != nil {
//		return err
//	}
//	// for a request, after the check that the provider is of the caller's org
//	provider, err = providers.ByID(issuer.ProviderID)
//	if err != nil {
//		return err // errors.Is(err, cryptoprov.ErrProviderNotFound): load it
//	}
//	signer, err := cryptoprov.NewSignerFrom(ctx, provider, issuer.KeyURI)
//
// An application that loads its providers from one configuration file uses
// the cryptoprov/loader package instead, which imports every provider and
// registers the PKCS#11 loader under the vendor names the file lists.
//
// The loaders are in a registry of the process. NewRegistry returns a copy of
// it, for an application or a test that adds names without changing the
// process; its methods are the functions Register, LoadProvider, Load and the
// others.
//
// The build of a binary may leave out a provider that its source imports:
// the tags xpki_without_pkcs11 (crypto11, which a build without cgo leaves
// out too), xpki_without_aws (awskmscrypto) and xpki_without_gcp
// (gcpkmscrypto) replace the package with a stub that links nothing of its
// SDK. The stub keeps the loader registered, so a token config that names
// the provider fails in Load with ErrProviderExcluded and the reason. A
// build with no tag has every imported provider.
//
// A Crypto holds the providers of a process: Load reads them from token
// configs, Default and ByManufacturer return one, and Providers lists them,
// the default first, without those that have an ID. Each provider names the kind of its backend (Type) and,
// for a cloud KMS, where its keys are (Region; RegionLocal for a PKCS#11
// token and for the in-memory providers):
//
//	for _, p := range crypto.Providers() {
//		fmt.Println(p.Manufacturer(), p.Model(), p.Type(), p.Region())
//	}
//
// A Provider creates and loads keys (KeyGenerator). A provider that is also
// a KeyManager lists its keys by page and filter, describes one with the
// fields a mask selects and destroys it; every provider of this module is
// one. A listing never returns a public key: KeyInfo does, on request.
// SelectTokens picks the tokens of a provider by serial number and label,
// as hsm-tool hsm key does, each with the KeyManager of its keys:
//
//	tokens, err := cryptoprov.SelectTokens(ctx, provider, cryptoprov.TokenSelector{Label: "ca"})
//	if err != nil {
//		return err // errors.Is(err, cryptoprov.ErrTokenNotFound) when none matches
//	}
//	for _, token := range tokens {
//		info, err := token.Keys.KeyInfo(ctx, keyID, cryptoprov.KeyFieldMetadata)
//		if err != nil {
//			return err
//		}
//		fmt.Println(token.Info.Serial, info.Label, info.Meta[cryptoprov.MetaExtractable])
//	}
//
// A key of these providers is also a ContextSigner, whose SignContext a KMS
// request or a PKCS#11 session wait honours. SignContext signs with any
// crypto.Signer under a context, and BindContext hands one to an API that
// only calls Sign:
//
//	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, cryptoprov.BindContext(ctx, signer))
//
//	key, err := provider.GenerateKey(ctx, &cryptoprov.GenerateKeyRequest{
//		Label: "issuer-2026",
//		Type:  certutil.KeyTypeECDSA,
//		Size:  384,
//	})
//	if err != nil {
//		return err
//	}
//	keyID, _, err := provider.IdentifyKey(ctx, key)
//	if err != nil {
//		return err
//	}
//	if km, ok := provider.(cryptoprov.KeyManager); ok {
//		info, err := km.KeyInfo(ctx, keyID, cryptoprov.KeyFieldMetadata|cryptoprov.KeyFieldPublicKey)
//		if err != nil {
//			return err
//		}
//		fmt.Println(info.Label, info.Type, info.Size, info.PublicKey)
//	}
package cryptoprov
