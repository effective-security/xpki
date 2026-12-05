package oid_test

import (
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func TestLookup(t *testing.T) {
	t.Parallel()

	tcases := []struct {
		name string
		id   asn1.ObjectIdentifier
	}{
		{"Key Usage", oid.ExtensionKeyUsage},
		{"key usage", oid.ExtensionKeyUsage},
		{"key_usage", oid.ExtensionKeyUsage},
		{"keyUsage", oid.ExtensionKeyUsage},
		{" KEY-USAGE ", oid.ExtensionKeyUsage},
		{"subjectAltName", oid.ExtensionSubjectAltName},
		{"Subject KeyID", oid.ExtensionSubjectKeyID},
		{"subjectKeyIdentifier", oid.ExtensionSubjectKeyID},
		{"cRLDistributionPoints", oid.ExtensionCRLDistributionPoints},
		{"CRL Distribution Point", oid.ExtensionCRLDistributionPoints},
		{"tnAuthList", oid.ExtensionTNAuthList},
		{"TN Authorization List", oid.ExtensionTNAuthList},
		{"tlsfeature", oid.ExtensionTLSFeature},
		{"ct_precert_scts", oid.ExtensionSCTList},
		{"noCheck", oid.OCSPNoCheck},
		{"server auth", asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}},
		{"s/mime", asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4}},
		{"ocsp", oid.AuthorityInfoAccessOcsp},
		{"issuers", oid.AuthorityInfoAccessIssuers},
		{"any policy", asn1.ObjectIdentifier{2, 5, 29, 32, 0}},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			id, ok := oid.Lookup(tc.name)
			require.True(t, ok)
			assert.Equal(t, tc.id, id)

			parsed, err := oid.Parse(tc.name)
			require.NoError(t, err)
			assert.Equal(t, tc.id, parsed)
		})
	}

	_, ok := oid.Lookup("no such name")
	assert.False(t, ok)
	_, ok = oid.Lookup("")
	assert.False(t, ok)
}

func TestName(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "Key Usage", oid.Name(oid.ExtensionKeyUsage))
	assert.Equal(t, "Subject Key Identifier", oid.Name(oid.ExtensionSubjectKeyID))
	assert.Equal(t, "TN Auth List", oid.Name(oid.ExtensionTNAuthList))
	assert.Equal(t, "email protection", oid.Name(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4}))
	assert.Empty(t, oid.Name(asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6}))
	assert.Empty(t, oid.Name(nil))
}

func TestParse(t *testing.T) {
	t.Parallel()

	id, err := oid.Parse(" 1.2.840.113549 ")
	require.NoError(t, err)
	assert.Equal(t, asn1.ObjectIdentifier{1, 2, 840, 113549}, id)

	for _, invalid := range []string{"", "1", "1.", ".1", "1..2", "1.a", "-1.2", "unknown name", "99999999999999999999999.1"} {
		_, err = oid.Parse(invalid)
		require.Error(t, err, invalid)
		assert.ErrorIs(t, err, oid.ErrNotRegistered, invalid)
		assert.Contains(t, err.Error(), fmt.Sprintf("invalid object identifier %q", invalid))
	}
}

// The names of the ExtKeyUsage map resolve to key purposes, so a typed
// extended key usage accepts what a profile's usages accept.
func TestExtKeyUsageNamesAreRegistered(t *testing.T) {
	t.Parallel()

	for name := range oid.ExtKeyUsage {
		_, ok := oid.Lookup(name)
		assert.True(t, ok, name)
	}
}

// The names of the deprecated DisplayName map still resolve.
func TestDisplayNamesAreRegistered(t *testing.T) {
	t.Parallel()

	for dotted, name := range oid.DisplayName {
		id, ok := oid.Lookup(name)
		require.True(t, ok, name)
		assert.Equal(t, dotted, id.String(), name)
		assert.NotEmpty(t, oid.Name(id))
	}
}

func TestBuiltinExtensions(t *testing.T) {
	t.Parallel()

	list := oid.Extensions()
	require.NotEmpty(t, list)
	assert.True(t, slices.IsSortedFunc(list, func(a, b oid.ExtensionInfo) int {
		return slices.Compare(a.ID, b.ID)
	}))

	names := map[string]bool{}
	for _, info := range list {
		if registeredByTests(info.ID) {
			// another test may be giving it a type right now
			continue
		}
		assert.NotEmpty(t, info.Name)
		assert.False(t, names[info.Name], "duplicate name %s", info.Name)
		names[info.Name] = true

		// every extension is found by its name and by its identifier
		id, ok := oid.Lookup(info.Name)
		require.True(t, ok, info.Name)
		assert.Equal(t, info.ID, id)
		assert.Equal(t, info.Name, oid.Name(info.ID))

		found, ok := oid.LookupExtension(info.ID)
		require.True(t, ok)
		assert.Equal(t, info.Name, found.Name)

		value, err := oid.NewExtensionValue(info.ID)
		if info.New == nil {
			require.Error(t, err)
			assert.ErrorIs(t, err, oid.ErrNotRegistered)
			continue
		}
		require.NoError(t, err)
		assert.NotNil(t, value)
		assert.IsType(t, info.New(), value)
	}

	// the returned identifiers are copies
	list[0].ID[0] = 99
	assert.NotEqual(t, list[0].ID, oid.Extensions()[0].ID)

	_, ok := oid.LookupExtension(asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6})
	assert.False(t, ok)

	_, err := oid.DecodeExtension(asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6}, []byte{0x05, 0x00})
	require.Error(t, err)
	assert.ErrorIs(t, err, oid.ErrNotRegistered)
	assert.EqualError(t, err, "extension 1.2.3.4.5.6 has no type: not registered")

	// named, without a type
	_, err = oid.DecodeExtension(oid.ExtensionCRLNumber, []byte{0x02, 0x01, 0x01})
	require.Error(t, err)
	assert.ErrorIs(t, err, oid.ErrNotRegistered)

	_, err = oid.DecodeExtension(oid.ExtensionKeyUsage, []byte{0x05, 0x00})
	require.Error(t, err)
	assert.NotErrorIs(t, err, oid.ErrNotRegistered)
	assert.Contains(t, err.Error(), "extension 2.5.29.15: invalid key usage")
}

// registerRuns counts the runs of TestRegister in this process (-count).
var registerRuns atomic.Int32

// testNote is the value of the extension the registration tests add.
type testNote struct {
	oid.IA5String
}

func TestRegister(t *testing.T) {
	t.Parallel()

	arc := asn1.ObjectIdentifier{1, 3, 9999, 100}
	noteID := append(slices.Clone(arc), 1)
	otherID := append(slices.Clone(arc), 2)

	require.NoError(t, oid.Register(noteID, "Test Note", "test memo"))
	// the same pair again, and one more alias
	require.NoError(t, oid.Register(noteID, "Test Note", "test remark"))

	assert.Equal(t, "Test Note", oid.Name(noteID))
	for _, name := range []string{"test note", "TestNote", "test_memo", "test-remark"} {
		id, ok := oid.Lookup(name)
		require.True(t, ok, name)
		assert.Equal(t, noteID, id)
	}

	err := oid.Register(noteID, "Another Note")
	assert.EqualError(t, err, `1.3.9999.100.1 is already registered as "Test Note"`)

	err = oid.Register(otherID, "test NOTE")
	assert.EqualError(t, err, `name "test NOTE" is already registered for 1.3.9999.100.1`)

	err = oid.Register(otherID, "Other", "Key Usage")
	assert.EqualError(t, err, `name "Key Usage" is already registered for 2.5.29.15`)
	_, ok := oid.Lookup("Other")
	assert.False(t, ok, "a rejected registration adds nothing")

	err = oid.Register(asn1.ObjectIdentifier{1}, "Short")
	assert.EqualError(t, err, `invalid object identifier: "1"`)

	for _, name := range []string{"", " - ", "123", "1.2"} {
		err = oid.Register(otherID, name)
		assert.EqualError(t, err, fmt.Sprintf("invalid name %q for 1.3.9999.100.2", name))
	}

	// an extension: named first, then with a type. The name-only state is
	// checked with an identifier of this run, as the registry keeps the
	// type a run before this one registered.
	run := int(registerRuns.Add(1))
	namedID := append(slices.Clone(arc), 4, run)
	require.NoError(t, oid.RegisterExtension(oid.ExtensionInfo{
		ID:   namedID,
		Name: fmt.Sprintf("Test Named r%d", run),
	}))
	_, err = oid.NewExtensionValue(namedID)
	require.ErrorIs(t, err, oid.ErrNotRegistered)
	info, ok := oid.LookupExtension(namedID)
	require.True(t, ok)
	assert.Nil(t, info.New)

	require.NoError(t, oid.RegisterExtension(oid.ExtensionInfo{
		ID:   noteID,
		Name: "Test Note",
	}))

	require.NoError(t, oid.RegisterExtension(oid.ExtensionInfo{
		ID:   noteID,
		Name: "Test Note",
		New: func() oid.ExtensionValue {
			return new(testNote)
		},
	}))
	value, err := oid.DecodeExtension(noteID, []byte{0x16, 0x02, 'o', 'k'})
	require.NoError(t, err)
	assert.Equal(t, &testNote{IA5String: "ok"}, value)

	// the name alone, again: the type stays
	require.NoError(t, oid.RegisterExtension(oid.ExtensionInfo{
		ID:   noteID,
		Name: "Test Note",
	}))
	value, err = oid.NewExtensionValue(noteID)
	require.NoError(t, err)
	assert.IsType(t, new(testNote), value)

	// another type replaces the first
	replacedID := append(slices.Clone(arc), 3)
	for _, construct := range []func() oid.ExtensionValue{
		func() oid.ExtensionValue { return new(oid.Null) },
		func() oid.ExtensionValue { return new(oid.Integer) },
	} {
		require.NoError(t, oid.RegisterExtension(oid.ExtensionInfo{
			ID:   replacedID,
			Name: "Test Replaced",
			New:  construct,
		}))
		value, err = oid.NewExtensionValue(replacedID)
		require.NoError(t, err)
		assert.IsType(t, construct(), value)
	}

	err = oid.RegisterExtension(oid.ExtensionInfo{
		ID:   otherID,
		Name: "Key Usage",
	})
	require.Error(t, err)
	_, ok = oid.LookupExtension(otherID)
	assert.False(t, ok)
}

// A constructor that gives nothing to decode into is an error, when it is
// registered and when it is used, and not a panic.
func TestRegisterExtensionWithoutValue(t *testing.T) {
	t.Parallel()

	arc := asn1.ObjectIdentifier{1, 3, 9999, 101}
	const noValue = "the constructor of extension %s returns no value"

	tcases := []struct {
		name      string
		construct func() oid.ExtensionValue
	}{
		{
			name: "nil",
			construct: func() oid.ExtensionValue {
				return nil
			},
		},
		{
			name: "a nil pointer",
			construct: func() oid.ExtensionValue {
				return (*oid.TNAuthList)(nil)
			},
		},
	}
	for i, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			id := append(slices.Clone(arc), 1, i)
			err := oid.RegisterExtension(oid.ExtensionInfo{
				ID:   id,
				Name: fmt.Sprintf("Test No Value %d", i),
				New:  tc.construct,
			})
			require.EqualError(t, err, fmt.Sprintf(noValue, id.String()))
			_, ok := oid.LookupExtension(id)
			assert.False(t, ok, "a rejected registration adds nothing")
			assert.Empty(t, oid.Name(id))
		})
	}

	t.Run("a value at first and nil after", func(t *testing.T) {
		t.Parallel()

		id := append(slices.Clone(arc), 2)
		var calls atomic.Int32
		require.NoError(t, oid.RegisterExtension(oid.ExtensionInfo{
			ID:   id,
			Name: "Test Value Once",
			New: func() oid.ExtensionValue {
				if calls.Add(1) == 1 {
					return new(oid.Null)
				}
				return (*oid.Null)(nil)
			},
		}))
		expected := fmt.Sprintf(noValue, id.String())

		value, err := oid.NewExtensionValue(id)
		require.EqualError(t, err, expected)
		assert.NotErrorIs(t, err, oid.ErrNotRegistered)
		assert.Nil(t, value)

		value, err = oid.DecodeExtension(id, []byte{0x05, 0x00})
		require.EqualError(t, err, expected)
		assert.Nil(t, value)
	})
}

// Lookups run while extensions are registered.
func TestRegisterConcurrent(t *testing.T) {
	t.Parallel()

	const (
		workers = 8
		rounds  = 50
	)
	arc := asn1.ObjectIdentifier{1, 3, 9999, 200}

	start := make(chan struct{})
	var wg sync.WaitGroup
	for worker := range workers {
		wg.Go(func() {
			<-start
			for round := range rounds {
				id := append(slices.Clone(arc), worker, round)
				name := fmt.Sprintf("concurrent w%d r%d", worker, round)
				err := oid.RegisterExtension(oid.ExtensionInfo{
					ID:   id,
					Name: name,
					New: func() oid.ExtensionValue {
						return new(oid.Null)
					},
				})
				if !assert.NoError(t, err) {
					return
				}
				found, ok := oid.Lookup(name)
				assert.True(t, ok)
				assert.Equal(t, id, found)
				assert.Equal(t, name, oid.Name(id))

				_, err = oid.DecodeExtension(id, []byte{0x05, 0x00})
				assert.NoError(t, err)
				_, err = oid.DecodeExtension(oid.ExtensionKeyUsage, []byte{0x03, 0x02, 0x07, 0x80})
				assert.NoError(t, err)
				assert.NotEmpty(t, oid.Extensions())
			}
		})
	}
	close(start)
	wg.Wait()

	count := 0
	for _, info := range oid.Extensions() {
		if len(info.ID) > len(arc) && info.ID[:len(arc)].Equal(arc) {
			count++
		}
	}
	assert.Equal(t, workers*rounds, count)
}

func TestIDText(t *testing.T) {
	t.Parallel()

	type holder struct {
		ID  oid.ID   `json:"id" yaml:"id"`
		IDs []oid.ID `json:"ids,omitempty" yaml:"ids,omitempty"`
	}
	value := holder{
		ID: oid.ID{1, 3, 6, 1, 5, 5, 7, 3, 1},
		IDs: []oid.ID{
			{1, 3, 6, 1, 5, 5, 7, 3, 2},
			{1, 2, 3, 4},
		},
	}
	assert.Equal(t, "server auth", value.ID.String())
	assert.Equal(t, "1.2.3.4", value.IDs[1].String())
	assert.Equal(t, asn1.ObjectIdentifier{1, 2, 3, 4}, value.IDs[1].OID())
	assert.True(t, value.ID.Equal(oid.ID{1, 3, 6, 1, 5, 5, 7, 3, 1}))
	assert.False(t, value.ID.Equal(value.IDs[0]))

	js, err := json.Marshal(value)
	require.NoError(t, err)
	assert.JSONEq(t, `{"id":"server auth","ids":["client auth","1.2.3.4"]}`, string(js))

	var fromJSON holder
	require.NoError(t, json.Unmarshal([]byte(`{"id":"1.3.6.1.5.5.7.3.1","ids":["clientAuth","1.2.3.4"]}`), &fromJSON))
	assert.Equal(t, value, fromJSON)

	ym, err := yaml.Marshal(value)
	require.NoError(t, err)
	assert.Equal(t, "id: server auth\nids:\n    - client auth\n    - 1.2.3.4\n", string(ym))

	var fromYAML holder
	require.NoError(t, yaml.Unmarshal(ym, &fromYAML))
	assert.Equal(t, value, fromYAML)

	err = json.Unmarshal([]byte(`{"id":"not a name"}`), &fromJSON)
	require.Error(t, err)
	assert.True(t, errors.Is(err, oid.ErrNotRegistered))

	err = yaml.Unmarshal([]byte("id: not a name"), &fromYAML)
	require.Error(t, err)

	_, err = oid.ID{1}.MarshalText()
	assert.EqualError(t, err, `invalid object identifier: "1"`)
	_, err = json.Marshal(holder{})
	require.Error(t, err)
}
