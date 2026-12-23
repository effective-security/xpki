package cryptoprov

import (
	"context"
	"crypto"
	"maps"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/xpki", "cryptoprov")

// ErrInvalidURI is returned if the PKCS #11 URI is invalid.
var ErrInvalidURI = errors.New("invalid URI")

// ErrInvalidPrivateKeyURI is returned if the PKCS #11 URI is invalid for the private key object
var ErrInvalidPrivateKeyURI = errors.New("invalid URI for private key object")

// ErrNilProvider is returned by New and Crypto.Add for a nil provider,
// including a typed nil such as a nil *crypto11.PKCS11Lib.
var ErrNilProvider = errors.New("nil provider")

// ErrDuplicateProvider is returned by Crypto.Add, New and Load when a
// different provider is already registered for the same manufacturer and
// model, by Crypto.AddWithID for an ID that is taken and by both for a provider
// that the other one added, and by Register when a loader is already registered
// for the manufacturer.
var ErrDuplicateProvider = errors.New("duplicate provider")

// ErrProviderNotFound is returned by Crypto.ByID and Crypto.Remove for an ID
// that no provider has.
var ErrProviderNotFound = errors.New("provider not found")

// ErrProviderMismatch is returned by LoadPrivateKeyFrom and NewSignerFrom for a
// key URI with another manufacturer or model than those of the provider.
var ErrProviderMismatch = errors.New("key URI names another provider")

// KeyGenerator creates keys and returns handles to them. A handle is a
// crypto.Signer for a signing key and a crypto.Decrypter for an encryption
// key; an ML-DSA signer follows the contract MLDSASignerOptions describes.
// Every method takes the caller's context: a KMS provider passes it to its
// requests, and crypto11, whose PKCS#11 calls cannot be cancelled, checks it
// before the call and while it waits for a session.
type KeyGenerator interface {
	// GenerateKey creates the key req describes and returns its handle. It
	// calls req.Validate first; a valid request the backend cannot serve
	// (an encryption key on a KMS provider, tags on a PKCS#11 token, a size
	// the backend does not offer) is a wrapped ErrNotSupported.
	GenerateKey(ctx context.Context, req *GenerateKeyRequest) (crypto.PrivateKey, error)
	// GetKey returns the handle of the key keyID, the KeyInfo.ID of a
	// listing or the id attribute of a key URI. A key the provider does not
	// have is a wrapped ErrKeyNotFound.
	GetKey(ctx context.Context, keyID string) (crypto.PrivateKey, error)
	// IdentifyKey returns the ID and the label of a handle this provider
	// returned.
	IdentifyKey(ctx context.Context, key crypto.PrivateKey) (keyID, label string, err error)
	// ExportKey returns what a configuration stores to load the key again:
	// the PEM encoded key from a provider with exportable keys (uri is then
	// empty), otherwise the pkcs11: URI of the key, which
	// Crypto.LoadPrivateKey resolves.
	ExportKey(ctx context.Context, keyID string) (uri string, key []byte, err error)
}

// KeyManager lists, describes and destroys the keys of the provider's store:
// the token it is logged in to, the AWS account and Region, the Google Cloud
// key ring. It is optional: callers type-assert a Provider. The rules of a
// listing are in Documentation/design/keymanager.md.
type KeyManager interface {
	// ListKeys returns one page of the keys that pass req.Filter, with the
	// fields req.Fields selects, and never a public key. A page can hold
	// fewer keys than req.PageSize, or none, and still have a
	// NextPageToken: the listing ends when that is empty (AllKeys hides the
	// loop). A condition the provider cannot evaluate is a wrapped
	// ErrNotSupported and a token of another request a wrapped
	// ErrInvalidPageToken. A failure returns no partial page.
	ListKeys(ctx context.Context, req *ListKeysRequest) (*ListKeysResponse, error)
	// KeyInfo describes the key keyID with the fields the mask selects;
	// KeyFieldPublicKey adds the PEM public key, which no other call
	// returns. A key the provider does not have is a wrapped
	// ErrKeyNotFound.
	KeyInfo(ctx context.Context, keyID string, fields KeyFields) (*KeyInfo, error)
	// DestroyKey destroys the key keyID, or schedules its destruction on a
	// backend that defers it (AWS KMS, Google Cloud KMS).
	DestroyKey(ctx context.Context, keyID string) error
}

// TokenManager is implemented by a provider with several stores, which is
// crypto11 with the slots of its PKCS#11 module. The KeyManager methods of
// the provider itself work on the token it is logged in to.
type TokenManager interface {
	// ListTokens returns the tokens of the provider; TokenInfo.Current
	// marks the one it is logged in to.
	ListTokens(ctx context.Context) ([]TokenInfo, error)
	// Token returns the KeyManager of the token in slot slotID.
	Token(slotID uint) (KeyManager, error)
}

// ProviderType is the kind of backend a Provider keeps its keys in. It tells
// an application what Manufacturer and Model do not: those are names a token
// configuration chooses, and a PKCS#11 token has the names of its vendor.
// The providers of this module have the types below; a provider of another
// module may return a value of its own.
type ProviderType string

const (
	// ProviderTypePKCS11 is a PKCS#11 token, an HSM or a software token:
	// the crypto11 provider.
	ProviderTypePKCS11 ProviderType = "pkcs11"
	// ProviderTypeAWS is AWS KMS: the awskmscrypto provider.
	ProviderTypeAWS ProviderType = "aws"
	// ProviderTypeGCP is Google Cloud KMS: the gcpkmscrypto provider.
	ProviderTypeGCP ProviderType = "gcp"
	// ProviderTypeInMemory is a provider that keeps its keys in the memory
	// of the process: inmemcrypto and testprov.
	ProviderTypeInMemory ProviderType = "inmem"
)

// RegionLocal is the Provider.Region of a provider that is not a regional
// service: a PKCS#11 token, whose module runs in the process, and the
// in-memory providers.
const RegionLocal = "local"

// Provider is a key backend: a PKCS#11 token, a cloud KMS or an in-process
// store. Manufacturer and Model identify it in Crypto and in key URIs; Type
// and Region describe it to an application that lists the providers it has
// (Crypto.Providers). The four methods make no request to the backend and
// return the same values for the life of the provider.
type Provider interface {
	KeyGenerator
	// Manufacturer is the manufacturer name of the token configuration,
	// which selected the loader of the provider.
	Manufacturer() string
	// Model is the model name of the token configuration. With
	// Manufacturer it is the identity of the provider in Crypto.
	Model() string
	// Type is the kind of the backend: ProviderTypePKCS11, ProviderTypeAWS,
	// ProviderTypeGCP or ProviderTypeInMemory for a provider of this
	// module.
	Type() ProviderType
	// Region is where a cloud provider keeps its keys: the AWS Region
	// ("us-west-2") or the Google Cloud location of the key ring
	// ("us-east1", "global"). It is empty when the configuration of a cloud
	// provider names none, and RegionLocal for a provider that is not a
	// regional service.
	Region() string
}

// Crypto exposes instances of Provider, found by manufacturer and model, or by
// an ID that the application chooses (AddWithID). It is safe for concurrent
// use: Add, AddWithID and Remove may run while other goroutines call
// ByManufacturer, ByID, Providers or LoadPrivateKey.
type Crypto struct {
	provider   Provider
	defaultKey providerKey

	// lock serializes Add, AddWithID and Remove. The set is copied on write and
	// never modified once published, so lookups do not lock.
	lock      sync.Mutex
	providers atomic.Pointer[providerSet]
}

// providerSet has the providers added to a Crypto, without the default one.
// A published set is immutable.
type providerSet struct {
	byKey map[providerKey]Provider
	// ordered has the providers of byKey in the order they were added.
	ordered []Provider
	// byID has the providers of AddWithID, which are not in byKey.
	byID map[string]Provider
}

// idOf returns the ID of p, and whether AddWithID added p.
func (s *providerSet) idOf(p Provider) (string, bool) {
	for id, existing := range s.byID {
		if sameProvider(p, existing) {
			return id, true
		}
	}
	return "", false
}

// providerKey identifies a provider in Crypto.
type providerKey struct {
	manufacturer string
	model        string
}

func keyOf(p Provider) providerKey {
	return newProviderKey(p.Manufacturer(), p.Model())
}

// newProviderKey returns the key of the provider with these names. The padding
// that ParsePrivateKeyURI removes from them is not a part of it: the key URI of a
// padded name would find another provider, or none.
func newProviderKey(manufacturer, model string) providerKey {
	return providerKey{
		manufacturer: trimTokenField(manufacturer),
		model:        trimTokenField(model),
	}
}

// New creates an instance of Crypto providers. defaultProvider is required;
// providers are added with Add, so a nil entry or a conflicting duplicate
// fails New.
func New(defaultProvider Provider, providers []Provider) (*Crypto, error) {
	if isNil(defaultProvider) {
		return nil, errors.Wrap(ErrNilProvider, "default provider is required")
	}

	c := &Crypto{
		provider:   defaultProvider,
		defaultKey: keyOf(defaultProvider),
	}

	logger.KV(xlog.NOTICE,
		"manufacturer", c.defaultKey.manufacturer,
		"model", c.defaultKey.model,
	)

	for i, p := range providers {
		if err := c.Add(p); err != nil {
			return nil, errors.WithMessagef(err, "unable to add provider at index %d", i)
		}
	}
	return c, nil
}

// Default returns a default crypto provider
func (c *Crypto) Default() Provider {
	return c.provider
}

// Providers returns the providers of c that ByManufacturer finds: the default
// one first, then the others in the order they were added, which for Load is the
// order of the configurations. Each provider is listed once. Those that have an
// ID are not listed; IDs returns their IDs. The slice is a copy that the caller
// may change. It does not lock and may run concurrently with Add; a provider
// added meanwhile is in this result or in the next one.
func (c *Crypto) Providers() []Provider {
	added := c.registered().ordered
	list := make([]Provider, 0, len(added)+1)
	if c.provider != nil {
		list = append(list, c.provider)
	}
	return append(list, added...)
}

// Add registers p for lookup by its manufacturer and model. Adding the same
// provider again, including the default one, is a no-op when its dynamic
// value is comparable, such as a pointer; the provider types in this module
// are. A provider value that is not comparable (a struct holding a map,
// slice or func) can not be matched, so adding it again returns
// ErrDuplicateProvider. A different provider with the manufacturer and model
// of a registered or the default provider returns ErrDuplicateProvider
// (XPKI-016), as does a provider that AddWithID added, and a nil provider,
// including a typed nil, returns ErrNilProvider. Names that differ only in the
// spaces and NULs around them are the same, as in ByManufacturer.
func (c *Crypto) Add(p Provider) error {
	if isNil(p) {
		return errors.Wrap(ErrNilProvider, "unable to add provider")
	}

	key := keyOf(p)
	if c.provider != nil && key == c.defaultKey {
		// the default provider is found first and is not kept in the set
		if sameProvider(p, c.provider) {
			return nil
		}
		return duplicateProviderError(key)
	}

	c.lock.Lock()
	current := c.registered()
	if existing, ok := current.byKey[key]; ok {
		c.lock.Unlock()
		if sameProvider(p, existing) {
			return nil
		}
		return duplicateProviderError(key)
	}
	if id, ok := current.idOf(p); ok {
		c.lock.Unlock()
		return duplicateIDError(id)
	}
	next := &providerSet{
		byKey:   make(map[providerKey]Provider, len(current.byKey)+1),
		ordered: append(slices.Clip(current.ordered), p),
		byID:    current.byID,
	}
	maps.Copy(next.byKey, current.byKey)
	next.byKey[key] = p
	c.providers.Store(next)
	c.lock.Unlock()

	logger.KV(xlog.NOTICE,
		"manufacturer", key.manufacturer,
		"model", key.model,
	)
	return nil
}

// ByManufacturer returns the default provider or the registered provider for
// manufacturer and model. The spaces and NULs around a name, the padding of a
// PKCS#11 token, are not a difference. It does not lock and may run concurrently
// with Add.
func (c *Crypto) ByManufacturer(manufacturer, model string) (Provider, error) {
	key := newProviderKey(manufacturer, model)
	if c.provider != nil && key == c.defaultKey {
		return c.provider, nil
	}

	p, ok := c.registered().byKey[key]
	if !ok {
		return nil, errors.Errorf("provider for %q and model %q not found", manufacturer, model)
	}
	return p, nil
}

// AddWithID registers p under id, for an application whose providers change
// while it runs, such as the KMS accounts of its customers. Several providers
// may have one manufacturer and model when their IDs differ. Only ByID finds p:
// ByManufacturer, LoadPrivateKey and Providers never return a provider that has
// an ID, so a key URI does not reach it. Load its keys with LoadPrivateKeyFrom.
//
// The ID identifies a provider and authorizes nobody. The application checks
// that the caller owns the provider before it uses the ID, and does not take the
// ID from a request without that check.
//
// p must be comparable: a pointer, as every provider of this module, or a value
// that equals itself. Another one, such as a struct with a slice, is an error,
// since Add could not tell that it has an ID already and would let a key URI
// reach it. A wrapper of p is another provider than p.
//
// An empty id is an error, and a nil p is ErrNilProvider. Adding p again under
// its ID is a no-op, as for Add. An ID that another provider has is
// ErrDuplicateProvider, and so is a p that c has already: under another ID,
// from Add, or as the default provider.
func (c *Crypto) AddWithID(id string, p Provider) error {
	if isNil(p) {
		return errors.Wrap(ErrNilProvider, "unable to add provider")
	}
	if id == "" {
		return errors.New("provider ID is required")
	}
	if !sameProvider(p, p) {
		return errors.Errorf("a provider with an ID must be comparable, register a pointer: %T", p)
	}

	c.lock.Lock()
	defer c.lock.Unlock()

	current := c.registered()
	if existing, ok := current.byID[id]; ok {
		if sameProvider(p, existing) {
			return nil
		}
		return duplicateIDError(id)
	}
	if other, ok := current.idOf(p); ok {
		return duplicateIDError(other)
	}
	key := keyOf(p)
	if existing, ok := current.byKey[key]; ok && sameProvider(p, existing) {
		return duplicateProviderError(key)
	}
	if c.provider != nil && sameProvider(p, c.provider) {
		return duplicateProviderError(key)
	}

	next := current.withIDs(make(map[string]Provider, len(current.byID)+1))
	next.byID[id] = p
	c.providers.Store(next)

	logger.KV(xlog.NOTICE,
		"id", id,
		"manufacturer", key.manufacturer,
		"model", key.model,
	)
	return nil
}

// withIDs returns a copy of s with its providers of AddWithID copied to byID.
func (s *providerSet) withIDs(byID map[string]Provider) *providerSet {
	maps.Copy(byID, s.byID)
	return &providerSet{
		byKey:   s.byKey,
		ordered: s.ordered,
		byID:    byID,
	}
}

// ByID returns the provider that AddWithID registered under id. An ID that no
// provider has is a wrapped ErrProviderNotFound. It does not lock and may run
// concurrently with AddWithID and Remove.
func (c *Crypto) ByID(id string) (Provider, error) {
	p, ok := c.registered().byID[id]
	if !ok {
		return nil, providerNotFoundError(id)
	}
	return p, nil
}

// IDs returns the IDs of the providers that AddWithID registered, sorted.
func (c *Crypto) IDs() []string {
	return slices.Sorted(maps.Keys(c.registered().byID))
}

// Remove removes the provider that AddWithID registered under id and returns
// it. An ID that no provider has is a wrapped ErrProviderNotFound. Remove does
// not close the provider: a caller that ByID returned it to may still use it,
// and so may the owner of a signer. The application closes it when it has to
// stop. A provider without an ID can not be removed.
func (c *Crypto) Remove(id string) (Provider, error) {
	c.lock.Lock()
	defer c.lock.Unlock()

	current := c.registered()
	p, ok := current.byID[id]
	if !ok {
		return nil, providerNotFoundError(id)
	}
	next := current.withIDs(make(map[string]Provider, len(current.byID)))
	delete(next.byID, id)
	c.providers.Store(next)

	logger.KV(xlog.NOTICE,
		"removed", id,
		"manufacturer", p.Manufacturer(),
		"model", p.Model(),
	)
	return p, nil
}

// emptyProviders is the set of a Crypto before the first Add.
var emptyProviders = &providerSet{}

// registered returns the published set of added providers, never nil. The
// caller must not modify it.
func (c *Crypto) registered() *providerSet {
	if set := c.providers.Load(); set != nil {
		return set
	}
	return emptyProviders
}

func duplicateProviderError(key providerKey) error {
	return errors.Wrapf(ErrDuplicateProvider, "manufacturer %q and model %q", key.manufacturer, key.model)
}

func duplicateIDError(id string) error {
	return errors.Wrapf(ErrDuplicateProvider, "ID %q", id)
}

func providerNotFoundError(id string) error {
	return errors.Wrapf(ErrProviderNotFound, "ID %q", id)
}

// isNil reports whether v is nil or holds a nil pointer, map, slice, func,
// channel or interface, on which a method of a Provider or a TokenConfig
// may panic.
func isNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan,
		reflect.Interface, reflect.UnsafePointer:
		return rv.IsNil()
	}
	return false
}

// sameProvider reports whether a and b are the same provider instance. It
// does not panic when the dynamic type is not comparable.
func sameProvider(a, b Provider) bool {
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if va.Type() != vb.Type() || !va.Comparable() || !vb.Comparable() {
		return false
	}
	return va.Equal(vb)
}
