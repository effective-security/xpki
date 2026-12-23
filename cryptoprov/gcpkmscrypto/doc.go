// Package gcpkmscrypto implements cryptoprov.Provider and cryptoprov.KeyManager
// over Google Cloud KMS (HSM protection level). It registers itself as
// manufacturer "GCPKMS"; the token config Attributes field must carry
// "Keyring=projects/P/locations/L/keyRings/R" and may carry
// "Endpoint=host:port" for a non-default API endpoint. Authentication uses
// Application Default Credentials. Call Close to release the gRPC client.
// Provider.Region returns the location L of the key ring.
//
// Keys are ASYMMETRIC_SIGN keys. A key ID is a CryptoKey id, "K", or one of
// its versions, "K/cryptoKeyVersions/N". Generated and loaded signers name
// their version, so the URI from ExportKey pins it. A bare id is resolved
// at each call: GetKey uses the newest enabled version, KeyInfo the newest
// enabled or else the newest non-destroyed version, and
// DestroyKey every enabled or disabled version. Sign accepts only
// the hash and padding of the version's KMS algorithm.
//
// GenerateKey creates HSM keys only. An algorithm that Cloud KMS does not
// offer at that protection level fails with an error that is
// cryptoprov.ErrNotSupported and keeps the KMS status: on 2026-11-12 that
// was every ML-DSA algorithm, which Cloud KMS listed for software keys only.
// GetKey does not look at the protection level of the key it loads.
//
// The label of a key is its "label" label and its tags are its labels.
// ListKeys is one ListCryptoKeys request for a full page: label and tag
// conditions are sent to KMS as a filter and every condition is checked
// again on the returned keys. The state of an asymmetric key is the state of
// a version, which costs a request per key, so a listing reads it only for
// cryptoprov.KeyFieldState or a filter on states.
//
// # Credentials
//
// InitWithCredentials, and cryptoprov.LoadProviderWithCredentials, load a
// provider that does not use Application Default Credentials: with a service
// account key, or with a service account that is impersonated by the key or,
// without one, by the process. Only a key of the type "service_account" for
// Google's token server is accepted. Google Cloud has no external ID: when the
// process impersonates the accounts of several customers, check who owns the
// account or use a delegate for each customer. The Endpoint attribute says
// where the tokens are sent: do not take it from the owner of the credentials.
//
// # Builds without Cloud KMS
//
// The build tag xpki_without_gcp replaces the package with a stub that
// imports neither the Cloud KMS client nor gRPC, for a binary that never
// runs on Google Cloud:
//
//	go build -tags xpki_without_gcp ./...
//
// The stub has ProviderName, ExcludedReason, KmsLoader and
// KmsCredentialsLoader and nothing else. The loader stays registered, so loading a "GCPKMS" token config fails with an
// error that is cryptoprov.ErrProviderExcluded and names the tag, and
// ExcludedReason returns the same reason, which is empty in a build that
// has the provider. Code that uses any other name of this package does not
// compile with the tag.
package gcpkmscrypto
