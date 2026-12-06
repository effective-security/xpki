//go:build !xpki_without_gcp

package gcpkmscrypto_test

import (
	"context"
	"sync"
	"testing"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// fakeKMS is a KmsClient whose methods run the matching func field and
// record the call. A method without a func returns errUnexpectedCall, so a
// test sees any RPC it did not expect.
type fakeKMS struct {
	getCryptoKey            func(*kmspb.GetCryptoKeyRequest) (*kmspb.CryptoKey, error)
	getCryptoKeyVersion     func(*kmspb.GetCryptoKeyVersionRequest) (*kmspb.CryptoKeyVersion, error)
	getPublicKey            func(*kmspb.GetPublicKeyRequest) (*kmspb.PublicKey, error)
	destroyCryptoKeyVersion func(*kmspb.DestroyCryptoKeyVersionRequest) (*kmspb.CryptoKeyVersion, error)
	// destroyCtx, when set, sees the context of DestroyCryptoKeyVersion.
	destroyCtx      func(context.Context)
	asymmetricSign  func(*kmspb.AsymmetricSignRequest) (*kmspb.AsymmetricSignResponse, error)
	createCryptoKey func(*kmspb.CreateCryptoKeyRequest) (*kmspb.CryptoKey, error)
	close           func() error

	mu    sync.Mutex
	calls []string
}

var errUnexpectedCall = errors.New("unexpected KMS call")

var _ gcpkmscrypto.KmsClient = (*fakeKMS)(nil)

func (f *fakeKMS) record(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name)
}

// Calls returns the names of the methods called so far.
func (f *fakeKMS) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// CallCount returns how often the method name was called.
func (f *fakeKMS) CallCount(name string) int {
	count := 0
	for _, call := range f.Calls() {
		if call == name {
			count++
		}
	}
	return count
}

// ListCryptoKeys returns nil: an iterator can not be built outside the kms
// package, so listing is tested against a local gRPC server
// (TestListKeysShortPages and fakeKMSServer).
func (f *fakeKMS) ListCryptoKeys(context.Context, *kmspb.ListCryptoKeysRequest, ...gax.CallOption) *kms.CryptoKeyIterator {
	f.record("ListCryptoKeys")
	return nil
}

// ListCryptoKeyVersions returns nil for the same reason as ListCryptoKeys;
// tests with bare key IDs use fakeKMSServer.
func (f *fakeKMS) ListCryptoKeyVersions(context.Context, *kmspb.ListCryptoKeyVersionsRequest, ...gax.CallOption) *kms.CryptoKeyVersionIterator {
	f.record("ListCryptoKeyVersions")
	return nil
}

func (f *fakeKMS) GetCryptoKey(_ context.Context, req *kmspb.GetCryptoKeyRequest, _ ...gax.CallOption) (*kmspb.CryptoKey, error) {
	f.record("GetCryptoKey")
	if f.getCryptoKey == nil {
		return nil, errors.WithStack(errUnexpectedCall)
	}
	return f.getCryptoKey(req)
}

func (f *fakeKMS) GetPublicKey(_ context.Context, req *kmspb.GetPublicKeyRequest, _ ...gax.CallOption) (*kmspb.PublicKey, error) {
	f.record("GetPublicKey")
	if f.getPublicKey == nil {
		return nil, errors.WithStack(errUnexpectedCall)
	}
	return f.getPublicKey(req)
}

func (f *fakeKMS) GetCryptoKeyVersion(_ context.Context, req *kmspb.GetCryptoKeyVersionRequest, _ ...gax.CallOption) (*kmspb.CryptoKeyVersion, error) {
	f.record("GetCryptoKeyVersion")
	if f.getCryptoKeyVersion == nil {
		return nil, errors.WithStack(errUnexpectedCall)
	}
	return f.getCryptoKeyVersion(req)
}

func (f *fakeKMS) DestroyCryptoKeyVersion(ctx context.Context, req *kmspb.DestroyCryptoKeyVersionRequest, _ ...gax.CallOption) (*kmspb.CryptoKeyVersion, error) {
	f.record("DestroyCryptoKeyVersion")
	if f.destroyCtx != nil {
		f.destroyCtx(ctx)
	}
	if f.destroyCryptoKeyVersion == nil {
		return nil, errors.WithStack(errUnexpectedCall)
	}
	return f.destroyCryptoKeyVersion(req)
}

func (f *fakeKMS) AsymmetricSign(_ context.Context, req *kmspb.AsymmetricSignRequest, _ ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error) {
	f.record("AsymmetricSign")
	if f.asymmetricSign == nil {
		return nil, errors.WithStack(errUnexpectedCall)
	}
	return f.asymmetricSign(req)
}

func (f *fakeKMS) CreateCryptoKey(_ context.Context, req *kmspb.CreateCryptoKeyRequest, _ ...gax.CallOption) (*kmspb.CryptoKey, error) {
	f.record("CreateCryptoKey")
	if f.createCryptoKey == nil {
		return nil, errors.WithStack(errUnexpectedCall)
	}
	return f.createCryptoKey(req)
}

func (f *fakeKMS) Close() error {
	f.record("Close")
	if f.close == nil {
		return nil
	}
	return f.close()
}

// signResponse returns a valid response for req with signature sig.
func signResponse(req *kmspb.AsymmetricSignRequest, sig []byte) *kmspb.AsymmetricSignResponse {
	return &kmspb.AsymmetricSignResponse{
		Name:                 req.Name,
		Signature:            sig,
		SignatureCrc32C:      wrapperspb.Int64(int64(gcpkmscrypto.Crc32c(sig))),
		VerifiedDigestCrc32C: true,
	}
}

// dataSignResponse returns a valid response for a request that sent data
// (an ML-DSA key) with signature sig.
func dataSignResponse(req *kmspb.AsymmetricSignRequest, sig []byte) *kmspb.AsymmetricSignResponse {
	return &kmspb.AsymmetricSignResponse{
		Name:               req.Name,
		Signature:          sig,
		SignatureCrc32C:    wrapperspb.Int64(int64(gcpkmscrypto.Crc32c(sig))),
		VerifiedDataCrc32C: true,
	}
}

// enabledVersion returns an ENABLED HSM version of the key in coverageKeyring
// with algorithm.
func enabledVersion(key string, algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) *kmspb.CryptoKeyVersion {
	return &kmspb.CryptoKeyVersion{
		Name:            coverageKeyring + "/cryptoKeys/" + key + "/cryptoKeyVersions/1",
		State:           kmspb.CryptoKeyVersion_ENABLED,
		Algorithm:       algorithm,
		ProtectionLevel: kmspb.ProtectionLevel_HSM,
	}
}

// testTokenCfg is the token config of test providers.
func testTokenCfg(keyring string) *mockTokenCfg {
	return &mockTokenCfg{
		manufacturer: gcpkmscrypto.ProviderName,
		model:        "KMS",
		atts:         "Keyring=" + keyring,
	}
}

// newProvider returns a provider for coverageKeyring that uses client.
func newProvider(t *testing.T, client gcpkmscrypto.KmsClient) *gcpkmscrypto.Provider {
	t.Helper()
	return gcpkmscrypto.NewTestProvider(testTokenCfg(coverageKeyring), client, coverageKeyring)
}

// keyFields are the groups a v1 KeyInfo filled, which for a bare key ID
// costs a version listing, and keyFieldsPublic the same with the public key.
const (
	keyFields       = cryptoprov.KeyFieldMetadata | cryptoprov.KeyFieldState
	keyFieldsPublic = keyFields | cryptoprov.KeyFieldPublicKey
)
