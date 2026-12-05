package oid

import (
	"github.com/cockroachdb/errors"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// OctetString is the value of an extension that is one OCTET STRING, such
// as the subject key identifier (RFC 5280, 4.2.1.2) or the ACME identifier
// (RFC 8737). In YAML and JSON it is written in hex, as HexBytes is.
type OctetString []byte

// MarshalDER returns the DER of the OCTET STRING.
func (o OctetString) MarshalDER() ([]byte, error) {
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1OctetString(o)
	})
}

// UnmarshalDER decodes an OCTET STRING.
func (o *OctetString) UnmarshalDER(der []byte) error {
	body, err := readElement(der, cbasn1.OCTET_STRING, "octet string")
	if err != nil {
		return err
	}
	*o = OctetString(body)
	return nil
}

// MarshalText returns the bytes in lower case hex.
func (o OctetString) MarshalText() ([]byte, error) {
	return HexBytes(o).MarshalText()
}

// UnmarshalText reads hex, or base64 with the "base64:" prefix.
func (o *OctetString) UnmarshalText(text []byte) error {
	return (*HexBytes)(o).UnmarshalText(text)
}

// Integer is the value of an extension that is one INTEGER, such as
// inhibit anyPolicy (RFC 5280, 4.2.1.14).
type Integer int64

// MarshalDER returns the DER of the INTEGER.
func (i Integer) MarshalDER() ([]byte, error) {
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1Int64(int64(i))
	})
}

// UnmarshalDER decodes an INTEGER that fits in 64 bits.
func (i *Integer) UnmarshalDER(der []byte) error {
	input := cryptobyte.String(der)
	var value int64
	if !input.ReadASN1Integer(&value) {
		return errors.New("invalid integer")
	}
	if !input.Empty() {
		return errors.New("invalid integer: trailing data")
	}
	*i = Integer(value)
	return nil
}

// Null is the value of an extension that is present or absent and carries
// an ASN.1 NULL, such as OCSP no-check (RFC 6960, 4.2.2.2.1) or the
// precertificate poison (RFC 6962, 3.1). In YAML and JSON it is {}.
type Null struct{}

// MarshalDER returns the DER of NULL.
func (Null) MarshalDER() ([]byte, error) {
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1NULL()
	})
}

// UnmarshalDER decodes a NULL.
func (*Null) UnmarshalDER(der []byte) error {
	body, err := readElement(der, cbasn1.NULL, "null")
	if err != nil {
		return err
	}
	if len(body) != 0 {
		return errors.New("invalid null")
	}
	return nil
}

// IA5String is the value of an extension that is one IA5String, such as
// the Netscape comment.
type IA5String string

// MarshalDER returns the DER of the IA5String.
func (s IA5String) MarshalDER() ([]byte, error) {
	return buildDER(func(b *cryptobyte.Builder) {
		addIA5String(b, cbasn1.IA5String, string(s), "value")
	})
}

// UnmarshalDER decodes an IA5String.
func (s *IA5String) UnmarshalDER(der []byte) error {
	body, err := readElement(der, cbasn1.IA5String, "IA5 string")
	if err != nil {
		return err
	}
	text := string(body)
	if !isIA5(text) {
		return errors.New("invalid IA5 string")
	}
	*s = IA5String(text)
	return nil
}

// BMPString is the value of an extension that is one BMPString, such as
// the Microsoft certificate template name.
type BMPString string

// MarshalDER returns the DER of the BMPString.
func (s BMPString) MarshalDER() ([]byte, error) {
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(tagBMPString, func(b *cryptobyte.Builder) {
			b.AddBytes(encodeBMP(string(s)))
		})
	})
}

// UnmarshalDER decodes a BMPString.
func (s *BMPString) UnmarshalDER(der []byte) error {
	body, err := readElement(der, tagBMPString, "BMP string")
	if err != nil {
		return err
	}
	text, ok := decodeBMP(body)
	if !ok {
		return errors.New("invalid BMP string")
	}
	*s = BMPString(text)
	return nil
}
