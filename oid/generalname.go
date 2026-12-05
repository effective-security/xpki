package oid

import (
	"encoding/asn1"
	"encoding/hex"
	"net/netip"
	"strings"
	"unicode/utf8"

	"github.com/cockroachdb/errors"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Tag numbers of the GeneralName choices (RFC 5280, 4.2.1.6).
const (
	nameTagOther     = 0
	nameTagEmail     = 1
	nameTagDNS       = 2
	nameTagX400      = 3
	nameTagDirectory = 4
	nameTagEDIParty  = 5
	nameTagURI       = 6
	nameTagIP        = 7
	nameTagRID       = 8

	// ridParams are the encoding/asn1 parameters of a registeredID.
	ridParams = "tag:8"
)

// GeneralName is one name of a GeneralNames list (RFC 5280, 4.2.1.6), with
// exactly one field set:
//
//   - dns: example.com
//   - ip: 192.0.2.1
//   - dirname: CN=Example CA,O=Example,C=US
type GeneralName struct {
	// Other is an otherName: a type identifier and its value.
	Other *OtherName `json:"other,omitempty" yaml:"other,omitempty"`
	// Email is an rfc822Name.
	Email string `json:"email,omitempty" yaml:"email,omitempty"`
	// DNS is a dNSName; in name constraints, a domain.
	DNS string `json:"dns,omitempty" yaml:"dns,omitempty"`
	// DirName is a directoryName as an RFC 4514 string, the most specific
	// attribute first: "CN=Example CA,O=Example,C=US". Values are encoded
	// as UTF8String, except PrintableString for C, SERIALNUMBER and the DN
	// qualifier, and IA5String for DC and emailAddress. A value written as
	// #hex is the DER of the value, for any other type.
	DirName string `json:"dirname,omitempty" yaml:"dirname,omitempty"`
	// URI is a uniformResourceIdentifier.
	URI string `json:"uri,omitempty" yaml:"uri,omitempty"`
	// IP is an iPAddress: an IPv4 or IPv6 address, or in name constraints
	// an address range as a prefix, "10.0.0.0/8".
	IP string `json:"ip,omitempty" yaml:"ip,omitempty"`
	// RegisteredID is a registeredID.
	RegisteredID ID `json:"rid,omitempty" yaml:"rid,omitempty"`
	// Raw is the DER of a name of a form the other fields do not model: an
	// x400Address, an ediPartyName, or a name that does not decode.
	Raw HexBytes `json:"raw,omitempty" yaml:"raw,omitempty"`
}

// OtherName is the otherName form of a GeneralName. Exactly one of UTF8 and
// Value is set.
type OtherName struct {
	// Type identifies the kind of name, for example "ms upn".
	Type ID `json:"type" yaml:"type"`
	// UTF8 is the value when it is a UTF8String, as in a Microsoft UPN.
	UTF8 string `json:"utf8,omitempty" yaml:"utf8,omitempty"`
	// Value is the DER of a value of any other type.
	Value HexBytes `json:"value,omitempty" yaml:"value,omitempty"`
}

// GeneralNames is the value of the subject and issuer alternative name
// extensions (RFC 5280, 4.2.1.6 and 4.2.1.7): a list of names.
type GeneralNames []GeneralName

// MarshalDER returns the DER of a GeneralNames sequence with one name or
// more.
func (g GeneralNames) MarshalDER() ([]byte, error) {
	if len(g) == 0 {
		return nil, errors.New("general names: no names")
	}
	return buildDER(func(b *cryptobyte.Builder) {
		addGeneralNames(b, cbasn1.SEQUENCE, g)
	})
}

// UnmarshalDER decodes a GeneralNames sequence.
func (g *GeneralNames) UnmarshalDER(der []byte) error {
	body, err := readSequence(der, "general names")
	if err != nil {
		return err
	}
	names, err := readGeneralNames(&body)
	if err != nil {
		return err
	}
	if err := checkEncodes(GeneralNames(names)); err != nil {
		return err
	}
	*g = names
	return nil
}

// addGeneralNames writes the names as the contents of an element with the
// tag: SEQUENCE for GeneralNames, or an implicit tag of it.
func addGeneralNames(b *cryptobyte.Builder, tag cbasn1.Tag, names []GeneralName) {
	b.AddASN1(tag, func(b *cryptobyte.Builder) {
		for i := range names {
			names[i].marshal(b)
		}
	})
}

// readGeneralNames reads names until input is empty.
func readGeneralNames(input *cryptobyte.String) ([]GeneralName, error) {
	var names []GeneralName
	for !input.Empty() {
		var name GeneralName
		if err := name.unmarshal(input); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, nil
}

// forms returns the number of fields set in n.
func (n *GeneralName) forms() int {
	count := 0
	for _, set := range []bool{
		n.Other != nil,
		n.Email != "",
		n.DNS != "",
		n.DirName != "",
		n.URI != "",
		n.IP != "",
		len(n.RegisteredID) > 0,
		len(n.Raw) > 0,
	} {
		if set {
			count++
		}
	}
	return count
}

// marshal writes the name to b.
func (n *GeneralName) marshal(b *cryptobyte.Builder) {
	n.marshalName(b, false)
}

// marshalSubtree writes the name to b as the base of a subtree of name
// constraints, where an IP is a range.
func (n *GeneralName) marshalSubtree(b *cryptobyte.Builder) {
	n.marshalName(b, true)
}

// marshalName writes the name to b; ipRange tells which form an IP has.
func (n *GeneralName) marshalName(b *cryptobyte.Builder, ipRange bool) {
	if n.forms() != 1 {
		b.SetError(errors.New("general name: exactly one of other, email, dns, dirname, uri, ip, rid or raw is required"))
		return
	}
	switch {
	case n.Other != nil:
		n.Other.marshal(b)
	case n.Email != "":
		addIA5String(b, contextTag(nameTagEmail), n.Email, "email")
	case n.DNS != "":
		addIA5String(b, contextTag(nameTagDNS), n.DNS, "dns")
	case n.DirName != "":
		rdns, err := parseDN(n.DirName)
		if err != nil {
			b.SetError(err)
			return
		}
		// directoryName is a CHOICE, so its tag is explicit
		b.AddASN1(constructedTag(nameTagDirectory), func(b *cryptobyte.Builder) {
			addDN(b, rdns)
		})
	case n.URI != "":
		addIA5String(b, contextTag(nameTagURI), n.URI, "uri")
	case n.IP != "":
		if strings.Contains(n.IP, ipPrefixSeparator) != ipRange {
			b.SetError(errors.Errorf("general name: ip %q: a range is for name constraints, and only a range", n.IP))
			return
		}
		raw, err := parseIP(n.IP)
		if err != nil {
			b.SetError(err)
			return
		}
		b.AddASN1(contextTag(nameTagIP), func(b *cryptobyte.Builder) {
			b.AddBytes(raw)
		})
	case len(n.RegisteredID) > 0:
		der, err := asn1.MarshalWithParams(asn1.ObjectIdentifier(n.RegisteredID), ridParams)
		if err != nil {
			b.SetError(errors.Wrap(err, "general name: invalid rid"))
			return
		}
		b.AddBytes(der)
	default:
		if !isDERElement(n.Raw) {
			b.SetError(errors.New("general name: raw is not one DER element"))
			return
		}
		b.AddBytes(n.Raw)
	}
}

// unmarshal reads one name from input.
func (n *GeneralName) unmarshal(input *cryptobyte.String) error {
	return n.unmarshalName(input, false)
}

// unmarshalSubtree reads the base of a subtree of name constraints, where
// an IP is a range.
func (n *GeneralName) unmarshalSubtree(input *cryptobyte.String) error {
	return n.unmarshalName(input, true)
}

// unmarshalName reads one name from input; ipRange tells which form an IP
// has. A name that would not be written back from its text (an IP of the
// other form, a directory name with a value out of its alphabet, an
// otherName value that is not one element) is kept as DER.
func (n *GeneralName) unmarshalName(input *cryptobyte.String, ipRange bool) error {
	var element, body cryptobyte.String
	var tag cbasn1.Tag
	if !input.ReadAnyASN1Element(&element, &tag) {
		return errors.New("invalid general name")
	}
	content := element
	if !content.ReadAnyASN1(&body, &tag) {
		return errors.New("invalid general name")
	}

	*n = GeneralName{}
	switch tag {
	case constructedTag(nameTagOther):
		other := new(OtherName)
		if other.unmarshal(body) {
			n.Other = other
		}
	case contextTag(nameTagEmail):
		n.Email = ia5Text(body)
	case contextTag(nameTagDNS):
		n.DNS = ia5Text(body)
	case constructedTag(nameTagDirectory):
		n.DirName = readDirName(body)
	case contextTag(nameTagURI):
		n.URI = ia5Text(body)
	case contextTag(nameTagIP):
		n.IP = formatIP(body)
	case contextTag(nameTagRID):
		var id asn1.ObjectIdentifier
		if rest, err := asn1.UnmarshalWithParams(element, &id, ridParams); err == nil && len(rest) == 0 {
			n.RegisteredID = ID(id)
		}
	}
	if n.forms() == 1 {
		_, err := buildDER(func(b *cryptobyte.Builder) {
			n.marshalName(b, ipRange)
		})
		if err != nil {
			*n = GeneralName{}
		}
	}
	if n.forms() == 0 {
		// a form this type does not model, or a value that does not decode
		n.Raw = HexBytes(element)
	}
	return nil
}

// ia5Text returns the text of an IA5String, or "" when it is not one.
func ia5Text(body []byte) string {
	text := string(body)
	if !isIA5(text) {
		return ""
	}
	return text
}

// readDirName returns the RFC 4514 string of the Name in an explicit
// directoryName tag, or "" when it does not decode.
func readDirName(body cryptobyte.String) string {
	var seq cryptobyte.String
	if !body.ReadASN1(&seq, cbasn1.SEQUENCE) || !body.Empty() {
		return ""
	}
	rdns, err := readDN(&seq)
	if err != nil {
		return ""
	}
	return formatDN(rdns)
}

// marshal writes the otherName to b.
func (o *OtherName) marshal(b *cryptobyte.Builder) {
	if (o.UTF8 != "") == (len(o.Value) > 0) {
		b.SetError(errors.New("other name: exactly one of utf8 or value is required"))
		return
	}
	if len(o.Value) > 0 && !isDERElement(o.Value) {
		b.SetError(errors.New("other name: value is not one DER element"))
		return
	}
	b.AddASN1(constructedTag(nameTagOther), func(b *cryptobyte.Builder) {
		addObjectIdentifier(b, o.Type, "other name type")
		b.AddASN1(constructedTag(0), func(b *cryptobyte.Builder) {
			if o.UTF8 != "" {
				addUTF8String(b, o.UTF8, "other name")
				return
			}
			b.AddBytes(o.Value)
		})
	})
}

// unmarshal reads the contents of an otherName.
func (o *OtherName) unmarshal(body cryptobyte.String) bool {
	var id asn1.ObjectIdentifier
	var value, text cryptobyte.String
	if !body.ReadASN1ObjectIdentifier(&id) ||
		!body.ReadASN1(&value, constructedTag(0)) ||
		!body.Empty() || len(value) == 0 {
		return false
	}
	o.Type = ID(id)
	utf := value
	if utf.ReadASN1(&text, cbasn1.UTF8String) && utf.Empty() && len(text) > 0 && utf8.Valid(text) {
		o.UTF8 = string(text)
		return true
	}
	o.Value = HexBytes(value)
	return true
}

// ipPrefixSeparator separates the address and the length of a prefix.
const ipPrefixSeparator = "/"

// parseIP returns the bytes of an iPAddress: an address, or an address and
// a mask for a prefix.
func parseIP(text string) ([]byte, error) {
	if strings.Contains(text, ipPrefixSeparator) {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return nil, errors.Wrapf(err, "invalid ip range %q", text)
		}
		addr := prefix.Masked().Addr().AsSlice()
		mask := make([]byte, len(addr))
		for i := range prefix.Bits() {
			mask[i/8] |= 0x80 >> (i % 8)
		}
		return append(addr, mask...), nil
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return nil, errors.Wrapf(err, "invalid ip %q", text)
	}
	if addr.Zone() != "" {
		return nil, errors.Errorf("invalid ip %q: a zone is not encoded", text)
	}
	return addr.AsSlice(), nil
}

// formatIP returns the text of an iPAddress, or "" when it is neither an
// address nor an address with a contiguous mask.
func formatIP(raw []byte) string {
	if addr, ok := netip.AddrFromSlice(raw); ok {
		return addr.String()
	}
	half := len(raw) / 2
	addr, ok := netip.AddrFromSlice(raw[:half])
	if !ok || len(raw)%2 != 0 {
		return ""
	}
	bits := 0
	for bits < half*8 && raw[half+bits/8]&(0x80>>(bits%8)) != 0 {
		bits++
	}
	prefix := netip.PrefixFrom(addr, bits)
	expected, err := parseIP(prefix.String())
	if err != nil || hex.EncodeToString(expected) != hex.EncodeToString(raw) {
		return ""
	}
	return prefix.String()
}
