package oid

import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/cockroachdb/errors"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Attribute types of a distinguished name that are not in oidinfo.go.
var (
	nameSurname     = asn1.ObjectIdentifier{2, 5, 4, 4}
	nameTitle       = asn1.ObjectIdentifier{2, 5, 4, 12}
	nameGivenName   = asn1.ObjectIdentifier{2, 5, 4, 42}
	nameDNQualifier = asn1.ObjectIdentifier{2, 5, 4, 46}
	nameOrgID       = asn1.ObjectIdentifier{2, 5, 4, 97}
	nameUserID      = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}
	nameDC          = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
)

// dnAttributeNames lists the short names of attribute types in the string
// form of a distinguished name (RFC 4514, 3, and the names OpenSSL prints).
var dnAttributeNames = []struct {
	name string
	id   asn1.ObjectIdentifier
}{
	{"CN", NameCN},
	{"SN", nameSurname},
	{"SERIALNUMBER", NameSerial},
	{"C", NameC},
	{"L", NameL},
	{"ST", NameST},
	{"STREET", NameStreet},
	{"O", NameO},
	{"OU", NameOU},
	{"T", nameTitle},
	{"POSTALCODE", NamePostal},
	{"GN", nameGivenName},
	{"DNQ", nameDNQualifier},
	{"ORGANIZATIONIDENTIFIER", nameOrgID},
	{"UID", nameUserID},
	{"DC", nameDC},
	{"EMAILADDRESS", NameEmailAddress},
}

// Characters RFC 4514 escapes with a backslash anywhere in a value.
const dnEscaped = `"+,;<>\`

// dnAttr is one attribute of a relative distinguished name.
type dnAttr struct {
	typ asn1.ObjectIdentifier
	// value is the text of a string value.
	value string
	// raw is the DER of the value when it is not a string, or when the
	// name gives it as #hex.
	raw []byte
}

// dnValueTag returns the string type a value of the attribute is encoded
// with: the types RFC 5280 fixes, and UTF8String for a DirectoryString.
func dnValueTag(typ asn1.ObjectIdentifier) cbasn1.Tag {
	switch {
	case typ.Equal(NameC), typ.Equal(NameSerial), typ.Equal(nameDNQualifier):
		return cbasn1.PrintableString
	case typ.Equal(nameDC), typ.Equal(NameEmailAddress):
		return cbasn1.IA5String
	}
	return cbasn1.UTF8String
}

// readDN reads the RDNs of the contents of a Name.
func readDN(input *cryptobyte.String) ([][]dnAttr, error) {
	var rdns [][]dnAttr
	for !input.Empty() {
		var set cryptobyte.String
		if !input.ReadASN1(&set, cbasn1.SET) {
			return nil, errors.New("invalid distinguished name")
		}
		rdn, err := readRDN(&set)
		if err != nil {
			return nil, err
		}
		rdns = append(rdns, rdn)
	}
	return rdns, nil
}

// readRDN reads the attributes of the contents of one RDN.
func readRDN(set *cryptobyte.String) ([]dnAttr, error) {
	var rdn []dnAttr
	for !set.Empty() {
		var atv, value cryptobyte.String
		var attr dnAttr
		var tag cbasn1.Tag
		if !set.ReadASN1(&atv, cbasn1.SEQUENCE) ||
			!atv.ReadASN1ObjectIdentifier(&attr.typ) {
			return nil, errors.New("invalid distinguished name")
		}
		element := atv
		if !atv.ReadAnyASN1(&value, &tag) || !atv.Empty() {
			return nil, errors.New("invalid distinguished name")
		}
		text, ok := decodeString(tag, value)
		if ok {
			attr.value = text
		} else {
			attr.raw = element
		}
		rdn = append(rdn, attr)
	}
	if len(rdn) == 0 {
		return nil, errors.New("invalid distinguished name: empty RDN")
	}
	return rdn, nil
}

// addDN writes a Name.
func addDN(b *cryptobyte.Builder, rdns [][]dnAttr) {
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		for _, rdn := range rdns {
			addRDN(b, cbasn1.SET, rdn)
		}
	})
}

// addRDN writes one RDN with the tag: SET, or an implicit tag of it. The
// attributes of a multi-valued RDN are in the order of their encodings, as
// DER requires for a SET OF.
func addRDN(b *cryptobyte.Builder, tag cbasn1.Tag, rdn []dnAttr) {
	encoded := make([][]byte, 0, len(rdn))
	for _, attr := range rdn {
		der, err := buildDER(func(b *cryptobyte.Builder) {
			addDNAttribute(b, attr)
		})
		if err != nil {
			b.SetError(err)
			return
		}
		encoded = append(encoded, der)
	}
	slices.SortFunc(encoded, bytes.Compare)
	b.AddASN1(tag, func(b *cryptobyte.Builder) {
		for _, der := range encoded {
			b.AddBytes(der)
		}
	})
}

// addDNAttribute writes one AttributeTypeAndValue.
func addDNAttribute(b *cryptobyte.Builder, attr dnAttr) {
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(attr.typ)
		if attr.raw != nil {
			b.AddBytes(attr.raw)
			return
		}
		valueTag := dnValueTag(attr.typ)
		switch valueTag {
		case cbasn1.PrintableString:
			if !isPrintable(attr.value) {
				b.SetError(errors.Errorf("distinguished name: %q is not a printable string", attr.value))
				return
			}
		case cbasn1.IA5String:
			if !isIA5(attr.value) {
				b.SetError(errors.Errorf("distinguished name: %q is not an IA5 string", attr.value))
				return
			}
		}
		b.AddASN1(valueTag, func(b *cryptobyte.Builder) {
			b.AddBytes([]byte(attr.value))
		})
	})
}

// formatDN returns the RFC 4514 string of a name: the last RDN first.
func formatDN(rdns [][]dnAttr) string {
	parts := make([]string, 0, len(rdns))
	for _, rdn := range slices.Backward(rdns) {
		parts = append(parts, formatRDN(rdn))
	}
	return strings.Join(parts, ",")
}

// formatRDN returns the RFC 4514 string of one RDN.
func formatRDN(rdn []dnAttr) string {
	attrs := make([]string, 0, len(rdn))
	for _, attr := range rdn {
		value := "#" + hex.EncodeToString(attr.raw)
		if attr.raw == nil {
			value = escapeDNValue(attr.value)
		}
		attrs = append(attrs, dnAttributeName(attr.typ)+"="+value)
	}
	return strings.Join(attrs, "+")
}

// dnAttributeName returns the short name of an attribute type, or its
// dotted decimals.
func dnAttributeName(typ asn1.ObjectIdentifier) string {
	for _, known := range dnAttributeNames {
		if known.id.Equal(typ) {
			return known.name
		}
	}
	return typ.String()
}

// escapeDNValue escapes a string value as RFC 4514, 2.4 requires.
func escapeDNValue(value string) string {
	var b strings.Builder
	for i, r := range value {
		switch {
		case strings.ContainsRune(dnEscaped, r),
			i == 0 && (r == '#' || r == ' '),
			i == len(value)-1 && r == ' ':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < ' ':
			// a control character as a hex pair
			b.WriteByte('\\')
			b.WriteString(hex.EncodeToString([]byte{byte(r)}))
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// parseDN parses the RFC 4514 string of a name into RDNs in encoding
// order, the reverse of the string.
func parseDN(text string) ([][]dnAttr, error) {
	var rdns [][]dnAttr
	for _, part := range splitUnescaped(text, ',') {
		rdn, err := parseRDN(part)
		if err != nil {
			return nil, err
		}
		rdns = append(rdns, rdn)
	}
	slices.Reverse(rdns)
	return rdns, nil
}

// parseRDN parses the RFC 4514 string of one RDN.
func parseRDN(text string) ([]dnAttr, error) {
	var rdn []dnAttr
	for _, part := range splitUnescaped(text, '+') {
		name, value, found := strings.Cut(part, "=")
		if !found {
			return nil, errors.Errorf("invalid distinguished name: no '=' in %q", part)
		}
		typ, err := parseDNAttributeType(strings.TrimSpace(name))
		if err != nil {
			return nil, err
		}
		attr := dnAttr{typ: typ}
		value = trimUnescapedSpace(value)
		if hexValue, ok := strings.CutPrefix(value, "#"); ok {
			attr.raw, err = hex.DecodeString(hexValue)
			if err != nil || !isDERElement(attr.raw) {
				return nil, errors.Errorf("invalid distinguished name: invalid hex value in %q", part)
			}
		} else if attr.value, err = unescapeDNValue(value); err != nil {
			return nil, err
		}
		rdn = append(rdn, attr)
	}
	return rdn, nil
}

// parseDNAttributeType returns the attribute type for a short name or
// dotted decimals.
func parseDNAttributeType(name string) (asn1.ObjectIdentifier, error) {
	for _, known := range dnAttributeNames {
		if strings.EqualFold(known.name, name) {
			return known.id, nil
		}
	}
	if id, ok := parseDotted(name); ok {
		return id, nil
	}
	return nil, errors.Errorf("invalid distinguished name: unknown attribute %q", name)
}

// splitUnescaped splits text at each separator not preceded by a backslash.
func splitUnescaped(text string, sep byte) []string {
	var parts []string
	start := 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case sep:
			parts = append(parts, text[start:i])
			start = i + 1
		}
	}
	return append(parts, text[start:])
}

// trimUnescapedSpace removes the spaces around a value, keeping a trailing
// space that is escaped.
func trimUnescapedSpace(value string) string {
	value = strings.TrimLeft(value, " ")
	for strings.HasSuffix(value, " ") {
		rest := value[:len(value)-1]
		backslashes := len(rest) - len(strings.TrimRight(rest, `\`))
		if backslashes%2 != 0 {
			// the space is escaped
			break
		}
		value = rest
	}
	return value
}

// unescapeDNValue removes the escapes of a string value: a backslash
// before a character, or before two hex digits of a byte.
func unescapeDNValue(value string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		rest := value[i+1:]
		if len(rest) >= 2 {
			if raw, err := hex.DecodeString(rest[:2]); err == nil {
				b.WriteByte(raw[0])
				i += 2
				continue
			}
		}
		if rest == "" {
			return "", errors.Errorf("invalid distinguished name: trailing backslash in %q", value)
		}
		b.WriteByte(rest[0])
		i++
	}
	text := b.String()
	if !utf8.ValidString(text) {
		return "", errors.Errorf("invalid distinguished name: %q is not UTF-8", value)
	}
	return text, nil
}
