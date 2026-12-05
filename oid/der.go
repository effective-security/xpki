package oid

import (
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/cockroachdb/errors"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Prefixes that select the encoding of a byte string in YAML and JSON.
const (
	hexPrefix    = "hex:"
	base64Prefix = "base64:"
)

// ASN.1 string types that cryptobyte/asn1 does not name.
const (
	tagNumericString   = cbasn1.Tag(18)
	tagVisibleString   = cbasn1.Tag(26)
	tagUniversalString = cbasn1.Tag(28)
	tagBMPString       = cbasn1.Tag(30)
)

// contextTag returns the tag of a primitive context-specific element.
func contextTag(n uint8) cbasn1.Tag {
	return cbasn1.Tag(n).ContextSpecific()
}

// constructedTag returns the tag of a constructed context-specific element.
func constructedTag(n uint8) cbasn1.Tag {
	return cbasn1.Tag(n).ContextSpecific().Constructed()
}

// buildDER runs f on a new builder and returns the bytes it wrote.
func buildDER(f func(b *cryptobyte.Builder)) ([]byte, error) {
	var b cryptobyte.Builder
	f(&b)
	der, err := b.Bytes()
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return der, nil
}

// derEncoder is the encoding half of an ExtensionValue, which a value has
// without being a pointer.
type derEncoder interface {
	MarshalDER() ([]byte, error)
}

// checkEncodes returns the error of encoding a value that was just
// decoded. A decoder ends with it, so that a value it accepts is one this
// package writes: what the extension does not allow (an empty list, a
// number out of range, text out of its alphabet) is rejected when it is
// read, and not only when it is written back.
func checkEncodes(value derEncoder) error {
	_, err := value.MarshalDER()
	return err
}

// isDERElement reports whether raw is exactly one ASN.1 element, which is
// what a value given as its DER has to be before it is written.
func isDERElement(raw []byte) bool {
	input := cryptobyte.String(raw)
	var element cryptobyte.String
	var tag cbasn1.Tag
	return input.ReadAnyASN1Element(&element, &tag) && input.Empty()
}

// readElement returns the contents of the single element with the tag that
// makes up the whole of der.
func readElement(der []byte, tag cbasn1.Tag, what string) (cryptobyte.String, error) {
	input := cryptobyte.String(der)
	var body cryptobyte.String
	if !input.ReadASN1(&body, tag) {
		return nil, errors.Errorf("invalid %s", what)
	}
	if !input.Empty() {
		return nil, errors.Errorf("invalid %s: trailing data", what)
	}
	return body, nil
}

// readSequence returns the contents of the SEQUENCE that makes up der.
func readSequence(der []byte, what string) (cryptobyte.String, error) {
	return readElement(der, cbasn1.SEQUENCE, what)
}

// addIA5String writes s with the tag, which is IA5String or an implicit tag
// of one.
func addIA5String(b *cryptobyte.Builder, tag cbasn1.Tag, s, what string) {
	if !isIA5(s) {
		b.SetError(errors.Errorf("%s is not an IA5 string: %q", what, s))
		return
	}
	b.AddASN1(tag, func(b *cryptobyte.Builder) {
		b.AddBytes([]byte(s))
	})
}

// addUTF8String writes s as a UTF8String.
func addUTF8String(b *cryptobyte.Builder, s, what string) {
	if !utf8.ValidString(s) {
		b.SetError(errors.Errorf("%s is not a UTF-8 string", what))
		return
	}
	b.AddASN1(cbasn1.UTF8String, func(b *cryptobyte.Builder) {
		b.AddBytes([]byte(s))
	})
}

// isIA5 reports whether s has only 7-bit characters.
func isIA5(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

const (
	// printableStringPunctuation are the characters of a PrintableString
	// that are neither letters nor digits.
	printableStringPunctuation = " '()+,-./:=?"
	// printableStringTolerated are characters a PrintableString must not
	// have and certificates have anyway: the asterisk of a wildcard name
	// and the ampersand of a company name. crypto/x509 reads them too.
	printableStringTolerated = "*&"
	// numericStringChars are the characters of a NumericString.
	numericStringChars = "0123456789 "
)

// isPrintable reports whether s has only characters of a PrintableString.
func isPrintable(s string) bool {
	return hasOnlyPrintable(s, printableStringPunctuation)
}

// isPrintableRead reports whether s is what is read as a PrintableString:
// its characters, and the two that certificates have against the rule.
func isPrintableRead(s string) bool {
	return hasOnlyPrintable(s, printableStringPunctuation+printableStringTolerated)
}

// hasOnlyPrintable reports whether s has only letters, digits and the
// punctuation.
func hasOnlyPrintable(s, punctuation string) bool {
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte(punctuation, c) >= 0:
		default:
			return false
		}
	}
	return true
}

// isVisible reports whether s has only characters of a VisibleString: the
// graphic characters of ASCII and the space.
func isVisible(s string) bool {
	for i := range len(s) {
		if s[i] < ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// decodeString returns the text of an ASN.1 string with the tag; ok is
// false for another type and for text that is not valid for its type.
func decodeString(tag cbasn1.Tag, body []byte) (text string, ok bool) {
	switch tag {
	case cbasn1.UTF8String:
		return string(body), utf8.Valid(body)
	case cbasn1.IA5String:
		text = string(body)
		return text, isIA5(text)
	case cbasn1.PrintableString:
		text = string(body)
		return text, isPrintableRead(text)
	case tagNumericString:
		text = string(body)
		return text, strings.Trim(text, numericStringChars) == ""
	case tagVisibleString:
		text = string(body)
		return text, isVisible(text)
	case cbasn1.T61String:
		// read as ISO 8859-1, as most producers wrote it
		runes := make([]rune, len(body))
		for i, c := range body {
			runes[i] = rune(c)
		}
		return string(runes), true
	case tagBMPString:
		return decodeBMP(body)
	case tagUniversalString:
		if len(body)%4 != 0 {
			return "", false
		}
		runes := make([]rune, 0, len(body)/4)
		for i := 0; i < len(body); i += 4 {
			r := rune(body[i])<<24 | rune(body[i+1])<<16 | rune(body[i+2])<<8 | rune(body[i+3])
			if !utf8.ValidRune(r) {
				return "", false
			}
			runes = append(runes, r)
		}
		return string(runes), true
	}
	return "", false
}

// decodeBMP returns the text of the contents of a BMPString (UTF-16BE).
func decodeBMP(body []byte) (string, bool) {
	if len(body)%2 != 0 {
		return "", false
	}
	units := make([]uint16, 0, len(body)/2)
	for i := 0; i < len(body); i += 2 {
		units = append(units, uint16(body[i])<<8|uint16(body[i+1]))
	}
	return string(utf16.Decode(units)), true
}

// encodeBMP returns the contents of a BMPString (UTF-16BE) for s.
func encodeBMP(s string) []byte {
	units := utf16.Encode([]rune(s))
	body := make([]byte, 0, 2*len(units))
	for _, u := range units {
		body = append(body, byte(u>>8), byte(u))
	}
	return body
}

// readString reads the next element of input as an ASN.1 string.
func readString(input *cryptobyte.String, what string) (string, error) {
	var body cryptobyte.String
	var tag cbasn1.Tag
	if !input.ReadAnyASN1(&body, &tag) {
		return "", errors.Errorf("invalid %s", what)
	}
	text, ok := decodeString(tag, body)
	if !ok {
		return "", errors.Errorf("invalid %s: not a string", what)
	}
	return text, nil
}

// readStringList reads the SEQUENCE OF strings with the tag.
func readStringList(input *cryptobyte.String, what string) ([]string, error) {
	var list []string
	for !input.Empty() {
		text, err := readString(input, what)
		if err != nil {
			return nil, err
		}
		list = append(list, text)
	}
	return list, nil
}

// readInt reads an INTEGER with the tag that fits in an int.
func readInt(input *cryptobyte.String, tag cbasn1.Tag, what string) (int, error) {
	var value int64
	if !input.ReadASN1Int64WithTag(&value, tag) || int64(int(value)) != value {
		return 0, errors.Errorf("invalid %s", what)
	}
	return int(value), nil
}

// readOptionalInt reads an optional INTEGER with the tag.
func readOptionalInt(input *cryptobyte.String, tag cbasn1.Tag, what string) (*int, error) {
	if !input.PeekASN1Tag(tag) {
		return nil, nil
	}
	value, err := readInt(input, tag, what)
	if err != nil {
		return nil, err
	}
	return &value, nil
}

// readObjectIdentifier reads an OBJECT IDENTIFIER.
func readObjectIdentifier(input *cryptobyte.String, what string) (ID, error) {
	var id asn1.ObjectIdentifier
	if !input.ReadASN1ObjectIdentifier(&id) {
		return nil, errors.Errorf("invalid %s", what)
	}
	return ID(id), nil
}

// addObjectIdentifier writes an OBJECT IDENTIFIER.
func addObjectIdentifier(b *cryptobyte.Builder, id ID, what string) {
	if len(id) < minArcs {
		b.SetError(errors.Errorf("%s is not set", what))
		return
	}
	b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier(id))
}

// namedBits maps the names of the bits of a BIT STRING, by bit number. An
// empty name is a bit without one.
type namedBits []string

// decode returns the names of the bits set in the BIT STRING with the tag.
func (names namedBits) decode(input *cryptobyte.String, tag cbasn1.Tag, what string) ([]string, error) {
	var body cryptobyte.String
	var unused uint8
	if !input.ReadASN1(&body, tag) || !body.ReadUint8(&unused) || unused > 7 ||
		(len(body) == 0 && unused != 0) {
		return nil, errors.Errorf("invalid %s", what)
	}
	if last := len(body) - 1; last >= 0 && body[last]&(1<<unused-1) != 0 {
		return nil, errors.Errorf("invalid %s: padding bits are set", what)
	}
	var list []string
	for i := range len(body)*8 - int(unused) {
		if body[i/8]&(0x80>>(i%8)) == 0 {
			continue
		}
		if i >= len(names) || names[i] == "" {
			return nil, errors.Errorf("invalid %s: unknown bit %d", what, i)
		}
		list = append(list, names[i])
	}
	return list, nil
}

// encode writes the BIT STRING with the tag that has the named bits set,
// without trailing zero bits, as DER requires for a named bit list.
func (names namedBits) encode(b *cryptobyte.Builder, tag cbasn1.Tag, list []string, what string) {
	body := make([]byte, (len(names)+7)/8)
	last := -1
	for _, name := range list {
		bit := names.index(name)
		if bit < 0 {
			b.SetError(errors.Errorf("unknown %s: %q", what, name))
			return
		}
		body[bit/8] |= 0x80 >> (bit % 8)
		last = max(last, bit)
	}
	b.AddASN1(tag, func(b *cryptobyte.Builder) {
		used := last/8 + 1
		if last < 0 {
			used = 0
		}
		b.AddUint8(uint8(used*8 - last - 1))
		b.AddBytes(body[:used])
	})
}

// index returns the number of the named bit, or -1. Names are compared as
// registered names are.
func (names namedBits) index(name string) int {
	norm := normalizeName(name)
	if norm == "" {
		return -1
	}
	for i, n := range names {
		if normalizeName(n) == norm {
			return i
		}
	}
	return -1
}

// parseBytes decodes a byte string written in hex or base64. A "hex:" or
// "base64:" prefix selects the encoding; without one it is base64 when
// preferBase64 is set and hex otherwise. Hex digits may be separated by
// colons.
func parseBytes(text string, preferBase64 bool) ([]byte, error) {
	text = strings.TrimSpace(text)
	isBase64 := preferBase64
	if rest, ok := strings.CutPrefix(text, hexPrefix); ok {
		text, isBase64 = rest, false
	} else if rest, ok := strings.CutPrefix(text, base64Prefix); ok {
		text, isBase64 = rest, true
	}
	if isBase64 {
		raw, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return nil, errors.WithMessage(err, "invalid base64 value")
		}
		return raw, nil
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(text, ":", ""))
	if err != nil {
		return nil, errors.WithMessage(err, "invalid hex value")
	}
	return raw, nil
}

// HexBytes is a byte string inside an extension value, written in hex in
// YAML and JSON. A "hex:" prefix and colons between the bytes are accepted,
// and a "base64:" prefix reads base64. Quote a value of digits only, or
// give it the prefix: YAML reads 0012 and 12e4 as numbers.
type HexBytes []byte

// MarshalText returns the bytes in lower case hex.
func (h HexBytes) MarshalText() ([]byte, error) {
	return []byte(hex.EncodeToString(h)), nil
}

// UnmarshalText reads hex, or base64 with the "base64:" prefix.
func (h *HexBytes) UnmarshalText(text []byte) error {
	raw, err := parseBytes(string(text), false)
	if err != nil {
		return err
	}
	*h = raw
	return nil
}

// Base64Bytes is a byte string inside an extension value, written in base64
// in YAML and JSON. A "base64:" prefix is accepted, and a "hex:" prefix
// reads hex.
type Base64Bytes []byte

// MarshalText returns the bytes in standard base64.
func (h Base64Bytes) MarshalText() ([]byte, error) {
	return []byte(base64.StdEncoding.EncodeToString(h)), nil
}

// UnmarshalText reads base64, or hex with the "hex:" prefix.
func (h *Base64Bytes) UnmarshalText(text []byte) error {
	raw, err := parseBytes(string(text), true)
	if err != nil {
		return err
	}
	*h = raw
	return nil
}

// emptyJSONList is the JSON of a list without names.
const emptyJSONList = "[]"

// marshalJSONList returns the JSON of a list of names; an empty list is []
// and not null.
func marshalJSONList(list []string) ([]byte, error) {
	if len(list) == 0 {
		return []byte(emptyJSONList), nil
	}
	raw, err := json.Marshal(list)
	return raw, errors.WithStack(err)
}

// unmarshalJSONList reads the JSON of a list of names.
func unmarshalJSONList(data []byte) ([]string, error) {
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, errors.WithStack(err)
	}
	return list, nil
}
