package cryptoprov_test

import (
	"context"
	"crypto"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/testprov"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// orgProvider is a provider with non-exportable keys under its own names that
// counts the lookups of a key.
type orgProvider struct {
	cryptoprov.Provider
	manufacturer string
	model        string
	lookups      atomic.Int32
}

func (p *orgProvider) Manufacturer() string { return p.manufacturer }
func (p *orgProvider) Model() string        { return p.model }

func (p *orgProvider) GetKey(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	p.lookups.Add(1)
	return p.Provider.GetKey(ctx, keyID)
}

// newOrgProvider returns a provider and the URI of a key that it has.
func newOrgProvider(t *testing.T, manufacturer, model string) (*orgProvider, string) {
	t.Helper()
	tp, err := testprov.Init()
	require.NoError(t, err)
	key, err := tp.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
		Label: "org",
		Type:  certutil.KeyTypeECDSA,
		Size:  256,
	})
	require.NoError(t, err)
	keyID, _, err := tp.IdentifyKey(t.Context(), key)
	require.NoError(t, err)
	p := &orgProvider{
		Provider:     tp,
		manufacturer: manufacturer,
		model:        model,
	}
	return p, keyURI(manufacturer, model, keyID)
}

func keyURI(manufacturer, model, keyID string) string {
	return fmt.Sprintf("pkcs11:manufacturer=%s;model=%s;serial=1;id=%s;type=private",
		cryptoprov.EscapeURIValue(manufacturer), cryptoprov.EscapeURIValue(model), keyID)
}

// TestLoadPrivateKeyFrom checks that a key is loaded from the given provider,
// whatever its names are.
func TestLoadPrivateKeyFrom(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		model string
	}{
		{name: "model", model: "kp-1"},
		{name: "escaped", model: "a;b 100%20"},
		// a token pads its names, and ParsePrivateKeyURI trims them
		{name: "padded", model: "SoftHSM v2 \x00"},
		{name: "no model", model: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p, uri := newOrgProvider(t, "AWSKMS", tc.model)
			key, err := cryptoprov.LoadPrivateKeyFrom(t.Context(), p, uri)
			require.NoError(t, err)
			signSHA1(t, key)

			signer, err := cryptoprov.NewSignerFrom(t.Context(), p, " "+uri+"\n")
			require.NoError(t, err)
			assert.Same(t, key, signer)
			assert.EqualValues(t, 2, p.lookups.Load())
		})
	}
}

// TestLoadPrivateKeyFrom_Refused checks that a URI of another provider, and
// what is not a key URI, is an error before the provider is asked for a key.
func TestLoadPrivateKeyFrom_Refused(t *testing.T) {
	t.Parallel()

	p, uri := newOrgProvider(t, "AWSKMS", "kp-1")
	pem, err := testca.GenerateRSAKeyInPEM(nil, 1024)
	require.NoError(t, err)

	for _, tc := range []struct {
		name string
		uri  string
		is   error
		err  string
	}{
		{
			name: "another model",
			uri:  strings.Replace(uri, "kp-1", "kp-2", 1),
			is:   cryptoprov.ErrProviderMismatch,
			err:  `key of manufacturer "AWSKMS" and model "kp-2", provider "AWSKMS" and model "kp-1": key URI names another provider`,
		},
		{
			name: "another manufacturer",
			uri:  strings.Replace(uri, "AWSKMS", "GCPKMS", 1),
			is:   cryptoprov.ErrProviderMismatch,
			err:  `key of manufacturer "GCPKMS" and model "kp-1", provider "AWSKMS" and model "kp-1": key URI names another provider`,
		},
		{
			name: "another case",
			uri:  strings.Replace(uri, "kp-1", "KP-1", 1),
			is:   cryptoprov.ErrProviderMismatch,
		},
		{
			name: "no model",
			uri:  strings.Replace(uri, "model=kp-1;", "", 1),
			is:   cryptoprov.ErrProviderMismatch,
		},
		{name: "public key", uri: strings.Replace(uri, "private", "public", 1), is: cryptoprov.ErrInvalidPrivateKeyURI},
		{name: "empty", uri: "", is: cryptoprov.ErrInvalidURI, err: "not a pkcs11 key URI: invalid URI"},
		{name: "PEM", uri: string(pem), is: cryptoprov.ErrInvalidURI, err: "not a pkcs11 key URI: invalid URI"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := cryptoprov.LoadPrivateKeyFrom(t.Context(), p, tc.uri)
			require.Error(t, err)
			assertIs(t, err, tc.is)
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
			}
			assert.Nil(t, key)
			assert.NotContains(t, fmt.Sprintf("%+v", err), "PRIVATE KEY")

			signer, err := cryptoprov.NewSignerFrom(t.Context(), p, tc.uri)
			assertIs(t, err, tc.is)
			assert.Nil(t, signer)
		})
	}
	assert.Zero(t, p.lookups.Load())

	t.Run("nil provider", func(t *testing.T) {
		var typedNil *orgProvider
		for _, provider := range []cryptoprov.Provider{nil, typedNil} {
			_, err := cryptoprov.LoadPrivateKeyFrom(t.Context(), provider, uri)
			assertIs(t, err, cryptoprov.ErrNilProvider)
		}
	})

	t.Run("missing key", func(t *testing.T) {
		_, err := cryptoprov.LoadPrivateKeyFrom(t.Context(), p, keyURI("AWSKMS", "kp-1", "missing"))
		assertIs(t, err, cryptoprov.ErrKeyNotFound)
		assert.ErrorContains(t, err, "unable to get key: missing")
	})
}

// notSigner is a key that does not sign.
type notSigner struct{}

type encryptionProvider struct{ *orgProvider }

func (p encryptionProvider) GetKey(context.Context, string) (crypto.PrivateKey, error) {
	return notSigner{}, nil
}

func TestNewSignerFrom_NotSigner(t *testing.T) {
	t.Parallel()

	p, uri := newOrgProvider(t, "AWSKMS", "kp-1")
	signer, err := cryptoprov.NewSignerFrom(t.Context(), encryptionProvider{p}, uri)
	require.EqualError(t, err, "loaded key of cryptoprov_test.notSigner type does not support crypto.Signer")
	assert.Nil(t, signer)
}

// TestCryptoWithID adds, finds and removes providers of one manufacturer and
// model by ID, and checks that no lookup by these names returns them.
func TestCryptoWithID(t *testing.T) {
	t.Parallel()

	def := newNamedProvider("inmem", "m")
	shared, sharedURI := newOrgProvider(t, "AWSKMS", "KMS")
	cp, err := cryptoprov.New(def, nil)
	require.NoError(t, err)

	org1, uri1 := newOrgProvider(t, "AWSKMS", "KMS")
	org2, _ := newOrgProvider(t, "AWSKMS", "KMS")
	require.NoError(t, cp.AddWithID("org-1", org1))
	require.NoError(t, cp.AddWithID("org-2", org2))
	require.NoError(t, cp.AddWithID("org-2", org2), "the same provider again")

	for id, want := range map[string]*orgProvider{
		"org-1": org1,
		"org-2": org2,
	} {
		got, err := cp.ByID(id)
		require.NoError(t, err)
		assert.Same(t, want, got)
	}
	assert.Equal(t, []string{"org-1", "org-2"}, cp.IDs())

	// the names do not find a provider that has an ID
	_, err = cp.ByManufacturer("AWSKMS", "KMS")
	require.EqualError(t, err, `provider for "AWSKMS" and model "KMS" not found`)
	_, _, err = cp.LoadPrivateKey(t.Context(), []byte(uri1))
	require.Error(t, err)
	assert.Zero(t, org1.lookups.Load()+org2.lookups.Load())
	assert.Equal(t, []cryptoprov.Provider{def}, cp.Providers())

	// a provider without an ID may have the same names, before or after
	require.NoError(t, cp.Add(shared))
	found, _, err := cp.LoadPrivateKey(t.Context(), []byte(sharedURI))
	require.NoError(t, err)
	assert.Same(t, shared, found)
	assert.Equal(t, []cryptoprov.Provider{def, shared}, cp.Providers())
	org3, _ := newOrgProvider(t, "AWSKMS", "KMS")
	require.NoError(t, cp.AddWithID("org-3", org3))
	require.NoError(t, cp.AddWithID("org-default", newNamedProvider("inmem", "m")))

	removed, err := cp.Remove("org-1")
	require.NoError(t, err)
	assert.Same(t, org1, removed)
	assert.Equal(t, []string{"org-2", "org-3", "org-default"}, cp.IDs())
	_, err = cp.ByID("org-1")
	require.EqualError(t, err, `ID "org-1": provider not found`)
	assertIs(t, err, cryptoprov.ErrProviderNotFound)
	_, err = cp.Remove("org-1")
	assertIs(t, err, cryptoprov.ErrProviderNotFound)
	got, err := cp.ByID("org-2")
	require.NoError(t, err)
	assert.Same(t, org2, got)

	// the ID is free again, for a provider with new credentials
	renewed, _ := newOrgProvider(t, "AWSKMS", "KMS")
	require.NoError(t, cp.AddWithID("org-1", renewed))
	got, err = cp.ByID("org-1")
	require.NoError(t, err)
	assert.Same(t, renewed, got)
}

// TestCryptoWithID_Refused checks the providers and the IDs that can not be
// added or found.
func TestCryptoWithID_Refused(t *testing.T) {
	t.Parallel()

	def := newNamedProvider("inmem", "m")
	shared := newNamedProvider("AWSKMS", "KMS")
	org := newNamedProvider("AWSKMS", "KMS")
	cp, err := cryptoprov.New(def, []cryptoprov.Provider{shared})
	require.NoError(t, err)
	require.NoError(t, cp.AddWithID("org-1", org))

	t.Run("nil", func(t *testing.T) {
		var typedNil *namedProvider
		assertIs(t, cp.AddWithID("nil", nil), cryptoprov.ErrNilProvider)
		assertIs(t, cp.AddWithID("nil", typedNil), cryptoprov.ErrNilProvider)
	})
	t.Run("empty ID", func(t *testing.T) {
		require.EqualError(t, cp.AddWithID("", newNamedProvider("a", "m")), "provider ID is required")
		_, err := cp.ByID("")
		assertIs(t, err, cryptoprov.ErrProviderNotFound)
		_, err = cp.Remove("")
		assertIs(t, err, cryptoprov.ErrProviderNotFound)
	})
	t.Run("taken ID", func(t *testing.T) {
		err := cp.AddWithID("org-1", newNamedProvider("AWSKMS", "KMS"))
		require.EqualError(t, err, `ID "org-1": duplicate provider`)
		assertIs(t, err, cryptoprov.ErrDuplicateProvider)
	})
	// one instance can not have an ID and be found by its names
	t.Run("same provider twice", func(t *testing.T) {
		assertIs(t, cp.AddWithID("org-2", org), cryptoprov.ErrDuplicateProvider)
		assertIs(t, cp.AddWithID("org-2", shared), cryptoprov.ErrDuplicateProvider)
		assertIs(t, cp.AddWithID("org-2", def), cryptoprov.ErrDuplicateProvider)
		other, err := cryptoprov.New(def, nil)
		require.NoError(t, err)
		require.NoError(t, other.AddWithID("org-1", org))
		assertIs(t, other.Add(org), cryptoprov.ErrDuplicateProvider)
		_, err = other.ByManufacturer("AWSKMS", "KMS")
		require.Error(t, err)
	})
	assert.Equal(t, []string{"org-1"}, cp.IDs())
	assert.Equal(t, []cryptoprov.Provider{def, shared}, cp.Providers())

	t.Run("zero value", func(t *testing.T) {
		var zero cryptoprov.Crypto
		assert.Empty(t, zero.IDs())
		require.NoError(t, zero.AddWithID("org-1", org))
		got, err := zero.ByID("org-1")
		require.NoError(t, err)
		assert.Same(t, org, got)
	})
}

// TestCryptoWithID_Concurrent replaces the providers of several IDs while other
// goroutines look them up and add providers without an ID.
func TestCryptoWithID_Concurrent(t *testing.T) {
	t.Parallel()

	const (
		orgs   = 8
		rounds = 100
	)
	cp, err := cryptoprov.New(newNamedProvider("inmem", "m"), nil)
	require.NoError(t, err)

	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range orgs {
		id := fmt.Sprintf("org-%d", i)
		wg.Go(func() {
			<-start
			for range rounds {
				p := newNamedProvider("AWSKMS", id)
				if !assert.NoError(t, cp.AddWithID(id, p)) {
					return
				}
				got, err := cp.ByID(id)
				if assert.NoError(t, err) {
					assert.Same(t, p, got)
				}
				removed, err := cp.Remove(id)
				if assert.NoError(t, err) {
					assert.Same(t, p, removed)
				}
			}
		})
		wg.Go(func() {
			<-start
			assert.NoError(t, cp.Add(newNamedProvider("added", id)))
			for range rounds {
				if p, err := cp.ByID(id); err == nil {
					assert.Equal(t, id, p.Model())
				}
				_, err := cp.ByManufacturer("AWSKMS", id)
				assert.Error(t, err)
				cp.IDs()
			}
		})
	}
	close(start)
	wg.Wait()
	assert.Empty(t, cp.IDs())
	assert.Len(t, cp.Providers(), orgs+1)
}

// valueOrgProvider is a provider passed by value whose dynamic type is not
// comparable, so it can not be recognized when it is added again.
type valueOrgProvider struct {
	*orgProvider
	tags []string
}

// TestCryptoWithID_NotComparable checks that a provider that can not be
// recognized gets no ID, so that one with an ID is never found by a key URI too,
// whatever is added first (XPKI-138).
func TestCryptoWithID_NotComparable(t *testing.T) {
	t.Parallel()

	const refused = "a provider with an ID must be comparable, register a pointer: cryptoprov_test.valueOrgProvider"

	t.Run("ID first", func(t *testing.T) {
		t.Parallel()

		org, uri := newOrgProvider(t, "AWSKMS", "KMS")
		p := valueOrgProvider{orgProvider: org}
		def := newNamedProvider("inmem", "m")
		cp, err := cryptoprov.New(def, nil)
		require.NoError(t, err)

		require.EqualError(t, cp.AddWithID("A", p), refused)
		require.EqualError(t, cp.AddWithID("B", p), refused, "a second ID")
		assert.Empty(t, cp.IDs())
		_, err = cp.ByID("A")
		assertIs(t, err, cryptoprov.ErrProviderNotFound)
		_, _, err = cp.LoadPrivateKey(t.Context(), []byte(uri))
		require.ErrorContains(t, err, "not found")
		assert.Zero(t, org.lookups.Load())
		assertProviders(t, []cryptoprov.Provider{def}, cp.Providers())

		// it can still be used by its names
		require.NoError(t, cp.Add(p))
		_, _, err = cp.LoadPrivateKey(t.Context(), []byte(uri))
		require.NoError(t, err)
	})

	t.Run("name first", func(t *testing.T) {
		t.Parallel()

		org, uri := newOrgProvider(t, "AWSKMS", "KMS")
		p := valueOrgProvider{orgProvider: org}
		cp, err := cryptoprov.New(newNamedProvider("inmem", "m"), []cryptoprov.Provider{p})
		require.NoError(t, err)

		require.EqualError(t, cp.AddWithID("A", p), refused)
		assert.Empty(t, cp.IDs())
		assert.Len(t, cp.Providers(), 2)
		found, _, err := cp.LoadPrivateKey(t.Context(), []byte(uri))
		require.NoError(t, err)
		assert.Equal(t, p, found)
	})

	t.Run("default", func(t *testing.T) {
		t.Parallel()

		org, uri := newOrgProvider(t, "AWSKMS", "KMS")
		p := valueOrgProvider{orgProvider: org}
		cp, err := cryptoprov.New(p, nil)
		require.NoError(t, err)

		require.EqualError(t, cp.AddWithID("A", p), refused)
		assert.Empty(t, cp.IDs())
		found, _, err := cp.LoadPrivateKey(t.Context(), []byte(uri))
		require.NoError(t, err)
		assert.Equal(t, p, found)
	})

	t.Run("comparable value", func(t *testing.T) {
		t.Parallel()

		p := comparableValueProvider{namedProvider: newNamedProvider("AWSKMS", "KMS")}
		cp, err := cryptoprov.New(newNamedProvider("inmem", "m"), nil)
		require.NoError(t, err)
		require.NoError(t, cp.AddWithID("A", p))
		assertIs(t, cp.Add(p), cryptoprov.ErrDuplicateProvider)
		assertIs(t, cp.AddWithID("B", p), cryptoprov.ErrDuplicateProvider)
		_, err = cp.ByManufacturer("AWSKMS", "KMS")
		require.Error(t, err)
	})
}
