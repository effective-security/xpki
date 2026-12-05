package oid_test

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// ASN.1 universal tags of the string types of a DirectoryString
	tagUTF8String      = 12
	tagNumericString   = 18
	tagPrintableString = 19
	tagT61String       = 20
	tagIA5String       = 22
	tagVisibleString   = 26
	tagUniversalString = 28
	tagBMPString       = 30
	// tagDirectoryName is the tag of directoryName in GeneralName.
	tagDirectoryName = 4
)

var (
	attrCN    = asn1.ObjectIdentifier{2, 5, 4, 3}
	attrC     = asn1.ObjectIdentifier{2, 5, 4, 6}
	attrO     = asn1.ObjectIdentifier{2, 5, 4, 10}
	attrOU    = asn1.ObjectIdentifier{2, 5, 4, 11}
	attrDC    = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
	attrEmail = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
	attrOther = asn1.ObjectIdentifier{1, 2, 3, 4}
)

// attribute returns an attribute with a value of the given string type.
func attribute(typ asn1.ObjectIdentifier, tag int, value string) pkix.AttributeTypeAndValue {
	return pkix.AttributeTypeAndValue{
		Type: typ,
		Value: asn1.RawValue{
			Tag:   tag,
			Bytes: []byte(value),
		},
	}
}

// generalNames returns the DER of GeneralNames with the elements.
func generalNames(t *testing.T, elements ...[]byte) []byte {
	t.Helper()

	var body []byte
	for _, element := range elements {
		body = append(body, element...)
	}
	der, err := asn1.Marshal(asn1.RawValue{
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      body,
	})
	require.NoError(t, err)
	return der
}

// directoryName returns the DER of a directoryName with the content.
func directoryName(t *testing.T, content []byte) []byte {
	t.Helper()

	der, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        tagDirectoryName,
		IsCompound: true,
		Bytes:      content,
	})
	require.NoError(t, err)
	return der
}

func unhex(t *testing.T, text string) []byte {
	t.Helper()

	raw, err := hex.DecodeString(text)
	require.NoError(t, err)
	return raw
}

// A name of a certificate is printed as RFC 4514 has it, whatever string
// types it uses.
func TestDirNameDecode(t *testing.T) {
	t.Parallel()

	tcases := []struct {
		name     string
		rdns     pkix.RDNSequence
		expected string
	}{
		{
			name: "most significant RDN last",
			rdns: pkix.RDNSequence{
				{attribute(attrC, tagPrintableString, "US")},
				{attribute(attrO, tagUTF8String, "Example, Inc.")},
				{attribute(attrCN, tagUTF8String, "Test CA")},
			},
			expected: `CN=Test CA,O=Example\, Inc.,C=US`,
		},
		{
			name: "multi-valued RDN",
			rdns: pkix.RDNSequence{
				{
					attribute(attrCN, tagUTF8String, "a"),
					attribute(attrOU, tagUTF8String, "b"),
				},
			},
			expected: "CN=a+OU=b",
		},
		{
			// the asterisk and the ampersand are not of a PrintableString,
			// and certificates have them
			name: "PrintableString of a wildcard",
			rdns: pkix.RDNSequence{
				{attribute(attrCN, tagPrintableString, "*.a&b.example")},
			},
			expected: "CN=*.a&b.example",
		},
		{
			name: "PrintableString out of its alphabet is kept as DER",
			rdns: pkix.RDNSequence{
				{attribute(attrCN, tagPrintableString, "a@b")},
			},
			expected: "CN=#1303614062",
		},
		{
			name: "NumericString",
			rdns: pkix.RDNSequence{
				{attribute(attrCN, tagNumericString, "12 3")},
			},
			expected: "CN=12 3",
		},
		{
			name: "NumericString out of its alphabet is kept as DER",
			rdns: pkix.RDNSequence{
				{attribute(attrCN, tagNumericString, "1a")},
			},
			expected: "CN=#12023161",
		},
		{
			name: "VisibleString",
			rdns: pkix.RDNSequence{
				{attribute(attrCN, tagVisibleString, "a ~")},
			},
			expected: "CN=a ~",
		},
		{
			name: "VisibleString out of its alphabet is kept as DER",
			rdns: pkix.RDNSequence{
				{attribute(attrCN, tagVisibleString, "a\x07")},
			},
			expected: "CN=#1a026107",
		},
		{
			name: "T61String as ISO 8859-1",
			rdns: pkix.RDNSequence{
				{attribute(attrCN, tagT61String, "M\xfcller")},
			},
			expected: "CN=Müller",
		},
		{
			name: "BMPString",
			rdns: pkix.RDNSequence{
				{attribute(attrCN, tagBMPString, "\x00A\x04\x16")},
			},
			expected: "CN=AЖ",
		},
		{
			name: "UniversalString",
			rdns: pkix.RDNSequence{
				{attribute(attrCN, tagUniversalString, "\x00\x00\x00A\x00\x01\xf6\x00")},
			},
			expected: "CN=A😀",
		},
		{
			name: "UniversalString of a wrong length",
			rdns: pkix.RDNSequence{
				{attribute(attrCN, tagUniversalString, "\x00\x00A")},
			},
			expected: "CN=#1c03000041",
		},
		{
			name: "UniversalString with an invalid character",
			rdns: pkix.RDNSequence{
				{attribute(attrCN, tagUniversalString, "\x00\x11\x00\x00")},
			},
			expected: "CN=#1c0400110000",
		},
		{
			name: "BMPString of a wrong length",
			rdns: pkix.RDNSequence{
				{attribute(attrCN, tagBMPString, "\x00A\x00")},
			},
			expected: "CN=#1e03004100",
		},
		{
			name: "UTF8String that is not UTF-8",
			rdns: pkix.RDNSequence{
				{attribute(attrCN, tagUTF8String, "\xff")},
			},
			expected: "CN=#0c01ff",
		},
		{
			name: "a value that is not a string",
			rdns: pkix.RDNSequence{
				{attribute(attrCN, asn1.TagInteger, "\x05")},
			},
			expected: "CN=#020105",
		},
		{
			name: "an attribute without a short name",
			rdns: pkix.RDNSequence{
				{attribute(attrOther, tagUTF8String, "x")},
			},
			expected: "1.2.3.4=x",
		},
		{
			name: "escaped characters",
			rdns: pkix.RDNSequence{
				{attribute(attrO, tagUTF8String, ` a,b+c"d\e<f>g;h `)},
				{attribute(attrOU, tagUTF8String, "#1")},
				{attribute(attrCN, tagUTF8String, "a\nb")},
			},
			expected: `CN=a\0ab,OU=\#1,O=\ a\,b\+c\"d\\e\<f\>g\;h\ `,
		},
		{
			name: "domain components and an email address",
			rdns: pkix.RDNSequence{
				{attribute(attrDC, tagIA5String, "com")},
				{attribute(attrDC, tagIA5String, "example")},
				{attribute(attrEmail, tagIA5String, "ca@example.com")},
			},
			expected: "EMAILADDRESS=ca@example.com,DC=example,DC=com",
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			name, err := asn1.Marshal(tc.rdns)
			require.NoError(t, err)
			der := generalNames(t, directoryName(t, name))

			var names oid.GeneralNames
			require.NoError(t, names.UnmarshalDER(der))
			require.Len(t, names, 1)
			assert.Equal(t, oid.GeneralName{DirName: tc.expected}, names[0])

			// the string encodes to a name that prints the same
			encoded, err := names.MarshalDER()
			require.NoError(t, err)
			var again oid.GeneralNames
			require.NoError(t, again.UnmarshalDER(encoded))
			assert.Equal(t, names, again)
		})
	}
}

// rawAttribute and rawRDNSET read a name keeping the type of each value.
type rawAttribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

type rawRDNSET []rawAttribute

// The forms a name may be written in, the string it is printed as, and the
// string type of each value in encoding order.
func TestDirNameEncode(t *testing.T) {
	t.Parallel()

	tcases := []struct {
		text      string
		canonical string
		tags      []int
	}{
		{"CN=Test CA,O=Example,C=US", "", []int{tagPrintableString, tagUTF8String, tagUTF8String}},
		{" cn = Test CA , o=Example ", "CN=Test CA,O=Example", []int{tagUTF8String, tagUTF8String}},
		{"2.5.4.3=a", "CN=a", []int{tagUTF8String}},
		{"1.2.3.4=a", "", []int{tagUTF8String}},
		{"CN=#0c0161", "CN=a", []int{tagUTF8String}},
		{"CN=#1e020041", "CN=A", []int{tagBMPString}},
		{"CN=#020105", "", []int{asn1.TagInteger}},
		{`CN=a\20`, `CN=a\ `, []int{tagUTF8String}},
		{`CN=a\ `, "", []int{tagUTF8String}},
		{`CN=a\\ `, `CN=a\\`, []int{tagUTF8String}},
		{`CN=\c3\a9`, "CN=é", []int{tagUTF8String}},
		{`CN=a\,b\+c`, "", []int{tagUTF8String}},
		{"CN=a+OU=b", "", []int{tagUTF8String, tagUTF8String}},
		// a SET OF is in the order of the encodings
		{"OU=b+CN=a", "CN=a+OU=b", []int{tagUTF8String, tagUTF8String}},
		{"CN=b+CN=a+C=US", "CN=a+CN=b+C=US", []int{tagUTF8String, tagUTF8String, tagPrintableString}},
		{"SERIALNUMBER=12345,DNQ=q1", "", []int{tagPrintableString, tagPrintableString}},
		{"emailAddress=ca@example.com,DC=example,DC=com", "EMAILADDRESS=ca@example.com,DC=example,DC=com", []int{tagIA5String, tagIA5String, tagIA5String}},
		{"UID=u1,T=Dr,GN=Jo,SN=Doe,L=City,ST=WA,STREET=1 Main,POSTALCODE=98000,ORGANIZATIONIDENTIFIER=NTRUS-1", "", nil},
	}
	for _, tc := range tcases {
		t.Run(tc.text, func(t *testing.T) {
			t.Parallel()

			names := oid.GeneralNames{{DirName: tc.text}}
			der, err := names.MarshalDER()
			require.NoError(t, err)

			var decoded oid.GeneralNames
			require.NoError(t, decoded.UnmarshalDER(der))
			require.Len(t, decoded, 1)
			canonical := tc.canonical
			if canonical == "" {
				canonical = tc.text
			}
			assert.Equal(t, canonical, decoded[0].DirName)

			if tc.tags == nil {
				return
			}
			var list []asn1.RawValue
			rest, err := asn1.Unmarshal(der, &list)
			require.NoError(t, err)
			require.Empty(t, rest)
			require.Len(t, list, 1)
			var name []rawRDNSET
			rest, err = asn1.Unmarshal(list[0].Bytes, &name)
			require.NoError(t, err)
			require.Empty(t, rest)
			var tags []int
			for _, rdn := range name {
				for _, attr := range rdn {
					tags = append(tags, attr.Value.Tag)
				}
			}
			assert.Equal(t, tc.tags, tags)
		})
	}
}

// A name this package has no text for is kept as its DER, and is written
// back unchanged.
func TestGeneralNameRaw(t *testing.T) {
	t.Parallel()

	emptySet, err := asn1.Marshal(pkix.RDNSequence{{}})
	require.NoError(t, err)

	tcases := []struct {
		name    string
		element []byte
	}{
		{"x400Address", unhex(t, "a3023000")},
		{"ediPartyName", unhex(t, "a5058103414243")},
		{"an unknown tag", unhex(t, "8900")},
		{"an empty dns name", unhex(t, "8200")},
		{"an 8-bit email", unhex(t, "8101ff")},
		{"an 8-bit uri", unhex(t, "8601ff")},
		{"an address of 5 bytes", unhex(t, "87050a00000001")},
		{"an address of 3 bytes", unhex(t, "87030a0000")},
		{"a range, which is for name constraints", unhex(t, "87080a000000ff000000")},
		{"a range with a mask with a gap", unhex(t, "87080a000000ff00ff00")},
		{"a range with bits under the mask", unhex(t, "87080a000001ff000000")},
		{"an empty registered id", unhex(t, "8800")},
		{"an otherName without a value", unhex(t, "a00406022a03")},
		{"an otherName with an empty value", unhex(t, "a00606022a03a000")},
		{"an otherName with trailing data", unhex(t, "a00a06022a03a00205000500")},
		{
			// read with the asterisk, and a country is not written with it
			"a directoryName with a country that is not printable",
			directoryName(t, unhex(t, "300d310b3009060355040613022a2a")),
		},
		{"a directoryName that is not a sequence", directoryName(t, unhex(t, "0500"))},
		{"a directoryName with trailing data", directoryName(t, unhex(t, "30000500"))},
		{"a directoryName with an RDN that is not a set", directoryName(t, unhex(t, "30020500"))},
		{"a directoryName with an empty RDN", directoryName(t, emptySet)},
		{"a directoryName with an attribute without a value", directoryName(t, unhex(t, "3009310730050603550403"))},
		{
			"a directoryName with an attribute with two values",
			directoryName(t, unhex(t, "300f310d300b06035504030c01610c0162")),
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			der := generalNames(t, tc.element)
			var names oid.GeneralNames
			require.NoError(t, names.UnmarshalDER(der))
			require.Len(t, names, 1)
			assert.Equal(t, oid.GeneralName{Raw: tc.element}, names[0])

			encoded, err := names.MarshalDER()
			require.NoError(t, err)
			assert.Equal(t, hex.EncodeToString(der), hex.EncodeToString(encoded))
		})
	}
}

// wrap returns the hex of an element with the tag and the content, for a
// content shorter than 128 bytes.
func wrap(tag, content string) string {
	return tag + hex.EncodeToString([]byte{byte(len(content) / 2)}) + content
}

func TestGeneralNameIP(t *testing.T) {
	t.Parallel()

	tcases := []struct {
		text      string
		canonical string
		der       string
	}{
		{"192.0.2.1", "", "8704c0000201"},
		{"2001:db8::1", "", "871020010db8000000000000000000000001"},
		{"2001:0DB8:0::1", "2001:db8::1", "871020010db8000000000000000000000001"},
		{"10.0.0.0/8", "", "87080a000000ff000000"},
		{"10.1.2.3/8", "10.0.0.0/8", "87080a000000ff000000"},
		{"0.0.0.0/0", "", "87080000000000000000"},
		{"192.0.2.1/32", "", "8708c0000201ffffffff"},
		{"2001:db8::/32", "", "872020010db8000000000000000000000000ffffffff000000000000000000000000"},
	}
	for _, tc := range tcases {
		t.Run(tc.text, func(t *testing.T) {
			t.Parallel()

			canonical := tc.canonical
			if canonical == "" {
				canonical = tc.text
			}
			names := oid.GeneralNames{{IP: tc.text}}
			if strings.Contains(tc.text, "/") {
				// a range is the base of a subtree of name constraints
				_, err := names.MarshalDER()
				require.EqualError(t, err, fmt.Sprintf("general name: ip %q: a range is for name constraints, and only a range", tc.text))

				constraints := oid.NameConstraints{Permitted: names}
				der, err := constraints.MarshalDER()
				require.NoError(t, err)
				assert.Equal(t, wrap("30", wrap("a0", wrap("30", tc.der))), hex.EncodeToString(der))

				var decoded oid.NameConstraints
				require.NoError(t, decoded.UnmarshalDER(der))
				assert.Equal(t, oid.NameConstraints{Permitted: []oid.GeneralName{{IP: canonical}}}, decoded)
				return
			}
			der, err := names.MarshalDER()
			require.NoError(t, err)
			assert.Equal(t, wrap("30", tc.der), hex.EncodeToString(der))

			var decoded oid.GeneralNames
			require.NoError(t, decoded.UnmarshalDER(der))
			assert.Equal(t, oid.GeneralNames{{IP: canonical}}, decoded)
		})
	}
}

// The serial number of an authority key identifier is an INTEGER with an
// implicit tag: a leading zero keeps a large number positive.
func TestAuthorityKeyIDSerial(t *testing.T) {
	t.Parallel()

	tcases := []struct {
		serial string
		der    string
	}{
		{"0", "820100"},
		{"127", "82017f"},
		{"128", "82020080"},
		{"65536", "8203010000"},
		{"-1", "8201ff"},
		{"-129", "8202ff7f"},
	}
	for _, tc := range tcases {
		t.Run(tc.serial, func(t *testing.T) {
			t.Parallel()

			value := oid.AuthorityKeyID{
				Issuer: []oid.GeneralName{
					{DNS: "ca.test"},
				},
				SerialNumber: tc.serial,
			}
			der, err := value.MarshalDER()
			require.NoError(t, err)
			const issuer = "a109" + "8207" + "63612e74657374"
			body := issuer + tc.der
			assert.Equal(t, "30"+hex.EncodeToString([]byte{byte(len(body) / 2)})+body, hex.EncodeToString(der))

			var decoded oid.AuthorityKeyID
			require.NoError(t, decoded.UnmarshalDER(der))
			assert.Equal(t, value, decoded)
		})
	}
}
