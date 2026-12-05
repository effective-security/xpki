package oid

import (
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"strings"

	"github.com/cockroachdb/errors"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Names of the policy qualifiers in PolicyQualifier.Type, the names a
// certificate profile uses.
const (
	// QualifierCPS is id-qt-cps: the value is the URI of a certification
	// practice statement.
	QualifierCPS = "id-qt-cps"
	// QualifierUserNotice is id-qt-unotice: the value is the explicit text
	// of a user notice.
	QualifierUserNotice = "id-qt-unotice"
)

var (
	idQualifierCPS        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 2, 1}
	idQualifierUserNotice = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 2, 2}
)

// keyUsageBitCount is the number of key usage bits RFC 5280, 4.2.1.3
// defines.
const keyUsageBitCount = 9

// reasonFlagNames names the bits of ReasonFlags (RFC 5280, 4.2.1.13).
var reasonFlagNames = namedBits{
	"unused",
	"key compromise",
	"ca compromise",
	"affiliation changed",
	"superseded",
	"cessation of operation",
	"certificate hold",
	"privilege withdrawn",
	"aa compromise",
}

// KeyUsageBits is the value of the key usage extension (RFC 5280, 4.2.1.3).
// In YAML and JSON it is the list of usage names KeyUsages returns, and
// every name of the KeyUsage map is read:
//
//	[signing, key encipherment]
type KeyUsageBits x509.KeyUsage

// MarshalDER returns the DER of the KeyUsage BIT STRING. A value without a
// usage is an error.
func (k KeyUsageBits) MarshalDER() ([]byte, error) {
	if k == 0 {
		return nil, errors.New("key usage: no usages")
	}
	if k>>keyUsageBitCount != 0 {
		return nil, errors.Errorf("key usage: unknown bits 0x%x", int(k))
	}
	body := make([]byte, 2)
	last := 0
	for i := range keyUsageBitCount {
		if k&(1<<i) != 0 {
			body[i/8] |= 0x80 >> (i % 8)
			last = i
		}
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.BIT_STRING, func(b *cryptobyte.Builder) {
			used := last/8 + 1
			b.AddUint8(uint8(used*8 - last - 1))
			b.AddBytes(body[:used])
		})
	})
}

// UnmarshalDER decodes a KeyUsage BIT STRING.
func (k *KeyUsageBits) UnmarshalDER(der []byte) error {
	var bits asn1.BitString
	rest, err := asn1.Unmarshal(der, &bits)
	if err != nil {
		return errors.Wrap(err, "invalid key usage")
	}
	if len(rest) > 0 {
		return errors.New("invalid key usage: trailing data")
	}
	var usage KeyUsageBits
	for i := range bits.BitLength {
		if bits.At(i) == 0 {
			continue
		}
		if i >= keyUsageBitCount {
			return errors.Errorf("invalid key usage: unknown bit %d", i)
		}
		usage |= 1 << i
	}
	if err := checkEncodes(usage); err != nil {
		return err
	}
	*k = usage
	return nil
}

// names returns the usage names in RFC 5280 bit order.
func (k KeyUsageBits) names() []string {
	return KeyUsages(x509.KeyUsage(k))
}

// setNames sets the usages from their names.
func (k *KeyUsageBits) setNames(names []string) error {
	var usage x509.KeyUsage
	for _, name := range names {
		bit, ok := KeyUsage[strings.ToLower(strings.TrimSpace(name))]
		if !ok {
			return errors.Errorf("unknown key usage: %q", name)
		}
		usage |= bit
	}
	*k = KeyUsageBits(usage)
	return nil
}

// MarshalJSON returns the list of usage names.
func (k KeyUsageBits) MarshalJSON() ([]byte, error) {
	return marshalJSONList(k.names())
}

// UnmarshalJSON reads a list of usage names.
func (k *KeyUsageBits) UnmarshalJSON(data []byte) error {
	names, err := unmarshalJSONList(data)
	if err != nil {
		return err
	}
	return k.setNames(names)
}

// MarshalYAML returns the list of usage names.
func (k KeyUsageBits) MarshalYAML() (any, error) {
	return k.names(), nil
}

// UnmarshalYAML reads a list of usage names.
func (k *KeyUsageBits) UnmarshalYAML(unmarshal func(any) error) error {
	var names []string
	if err := unmarshal(&names); err != nil {
		return err
	}
	return k.setNames(names)
}

// ExtendedKeyUsage is the value of the extended key usage extension
// (RFC 5280, 4.2.1.12): a list of key purposes, by registered name or
// dotted decimals:
//
//	[server auth, client auth, 1.3.6.1.4.1.311.20.2.2]
type ExtendedKeyUsage []ID

// MarshalDER returns the DER of the sequence of key purposes; it needs one
// or more.
func (e ExtendedKeyUsage) MarshalDER() ([]byte, error) {
	if len(e) == 0 {
		return nil, errors.New("extended key usage: no usages")
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for _, id := range e {
				addObjectIdentifier(b, id, "extended key usage")
			}
		})
	})
}

// UnmarshalDER decodes a sequence of key purposes.
func (e *ExtendedKeyUsage) UnmarshalDER(der []byte) error {
	body, err := readSequence(der, "extended key usage")
	if err != nil {
		return err
	}
	var list ExtendedKeyUsage
	for !body.Empty() {
		id, err := readObjectIdentifier(&body, "extended key usage")
		if err != nil {
			return err
		}
		list = append(list, id)
	}
	if err := checkEncodes(list); err != nil {
		return err
	}
	*e = list
	return nil
}

// BasicConstraints is the value of the basic constraints extension
// (RFC 5280, 4.2.1.9).
type BasicConstraints struct {
	// IsCA marks a CA certificate.
	IsCA bool `json:"is_ca" yaml:"is_ca"`
	// MaxPathLen is pathLenConstraint: the number of intermediate CA
	// certificates that may follow this one. Nil leaves it out.
	MaxPathLen *int `json:"max_path_len,omitempty" yaml:"max_path_len,omitempty"`
}

// MarshalDER returns the DER of BasicConstraints.
func (c BasicConstraints) MarshalDER() ([]byte, error) {
	if c.MaxPathLen != nil && *c.MaxPathLen < 0 {
		return nil, errors.Errorf("basic constraints: invalid max_path_len %d", *c.MaxPathLen)
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			if c.IsCA {
				b.AddASN1Boolean(true)
			}
			if c.MaxPathLen != nil {
				b.AddASN1Int64(int64(*c.MaxPathLen))
			}
		})
	})
}

// UnmarshalDER decodes BasicConstraints.
func (c *BasicConstraints) UnmarshalDER(der []byte) error {
	const what = "basic constraints"
	body, err := readSequence(der, what)
	if err != nil {
		return err
	}
	var decoded BasicConstraints
	if body.PeekASN1Tag(cbasn1.BOOLEAN) && !body.ReadASN1Boolean(&decoded.IsCA) {
		return errors.Errorf("invalid %s", what)
	}
	if decoded.MaxPathLen, err = readOptionalInt(&body, cbasn1.INTEGER, what); err != nil {
		return err
	}
	if !body.Empty() {
		return errors.Errorf("invalid %s: trailing data", what)
	}
	if err := checkEncodes(decoded); err != nil {
		return err
	}
	*c = decoded
	return nil
}

// NameConstraints is the value of the name constraints extension
// (RFC 5280, 4.2.1.10). A subtree is a GeneralName: a DNS domain, an email
// address or domain, a URI host, a directory name, or an IP range written
// as a prefix.
//
//	permitted:
//	  - dns: example.com
//	  - ip: 10.0.0.0/8
type NameConstraints struct {
	// Permitted lists the permitted subtrees.
	Permitted []GeneralName `json:"permitted,omitempty" yaml:"permitted,omitempty"`
	// Excluded lists the excluded subtrees.
	Excluded []GeneralName `json:"excluded,omitempty" yaml:"excluded,omitempty"`
}

// MarshalDER returns the DER of NameConstraints; it needs one subtree or
// more.
func (c NameConstraints) MarshalDER() ([]byte, error) {
	if len(c.Permitted) == 0 && len(c.Excluded) == 0 {
		return nil, errors.New("name constraints: no subtrees")
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			addSubtrees(b, constructedTag(0), c.Permitted)
			addSubtrees(b, constructedTag(1), c.Excluded)
		})
	})
}

// addSubtrees writes GeneralSubtrees with the tag, when there are any.
func addSubtrees(b *cryptobyte.Builder, tag cbasn1.Tag, subtrees []GeneralName) {
	if len(subtrees) == 0 {
		return
	}
	b.AddASN1(tag, func(b *cryptobyte.Builder) {
		for i := range subtrees {
			base := &subtrees[i]
			if base.IP != "" && !strings.Contains(base.IP, ipPrefixSeparator) {
				b.SetError(errors.Errorf("name constraints: ip %q is not a range", base.IP))
				return
			}
			b.AddASN1(cbasn1.SEQUENCE, base.marshalSubtree)
		}
	})
}

// UnmarshalDER decodes NameConstraints. A subtree with a minimum or a
// maximum, which RFC 5280 forbids, is an error.
func (c *NameConstraints) UnmarshalDER(der []byte) error {
	const what = "name constraints"
	body, err := readSequence(der, what)
	if err != nil {
		return err
	}
	var decoded NameConstraints
	if decoded.Permitted, err = readSubtrees(&body, constructedTag(0)); err != nil {
		return err
	}
	if decoded.Excluded, err = readSubtrees(&body, constructedTag(1)); err != nil {
		return err
	}
	if !body.Empty() {
		return errors.Errorf("invalid %s: trailing data", what)
	}
	if err := checkEncodes(decoded); err != nil {
		return err
	}
	*c = decoded
	return nil
}

// readSubtrees reads optional GeneralSubtrees with the tag.
func readSubtrees(input *cryptobyte.String, tag cbasn1.Tag) ([]GeneralName, error) {
	var subtrees cryptobyte.String
	var present bool
	if !input.ReadOptionalASN1(&subtrees, &present, tag) {
		return nil, errors.New("invalid name constraints")
	}
	var list []GeneralName
	for !subtrees.Empty() {
		var subtree cryptobyte.String
		var base GeneralName
		if !subtrees.ReadASN1(&subtree, cbasn1.SEQUENCE) {
			return nil, errors.New("invalid name constraints")
		}
		if err := base.unmarshalSubtree(&subtree); err != nil {
			return nil, err
		}
		if !subtree.Empty() {
			return nil, errors.New("name constraints: minimum and maximum are not supported")
		}
		list = append(list, base)
	}
	return list, nil
}

// DistributionPoint is one CRL distribution point (RFC 5280, 4.2.1.13).
type DistributionPoint struct {
	// FullName lists the locations of the CRL, usually one URI.
	FullName []GeneralName `json:"full_name,omitempty" yaml:"full_name,omitempty"`
	// RelativeName is nameRelativeToCRLIssuer as an RFC 4514 string of one
	// RDN, an alternative to FullName.
	RelativeName string `json:"relative_name,omitempty" yaml:"relative_name,omitempty"`
	// Reasons lists the revocation reasons the CRL covers, such as "key
	// compromise"; empty means all.
	Reasons []string `json:"reasons,omitempty" yaml:"reasons,omitempty"`
	// CRLIssuer names the issuer of an indirect CRL.
	CRLIssuer []GeneralName `json:"crl_issuer,omitempty" yaml:"crl_issuer,omitempty"`
}

// CRLDistributionPoints is the value of the CRL distribution points and
// freshest CRL extensions (RFC 5280, 4.2.1.13 and 4.2.1.15):
//
//   - full_name:
//   - uri: http://crl.example.com/ca.crl
type CRLDistributionPoints []DistributionPoint

// MarshalDER returns the DER of the sequence of distribution points; it
// needs one or more.
func (p CRLDistributionPoints) MarshalDER() ([]byte, error) {
	if len(p) == 0 {
		return nil, errors.New("crl distribution points: no points")
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for i := range p {
				p[i].marshal(b)
			}
		})
	})
}

func (p *DistributionPoint) marshal(b *cryptobyte.Builder) {
	const what = "crl distribution point"
	hasFullName := len(p.FullName) > 0
	hasRelativeName := p.RelativeName != ""
	if hasFullName && hasRelativeName {
		b.SetError(errors.Errorf("%s: full_name and relative_name are exclusive", what))
		return
	}
	if !hasFullName && !hasRelativeName && len(p.CRLIssuer) == 0 {
		b.SetError(errors.Errorf("%s: full_name, relative_name or crl_issuer is required", what))
		return
	}
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		// distributionPoint is a CHOICE, so its tag is explicit
		if hasFullName {
			b.AddASN1(constructedTag(0), func(b *cryptobyte.Builder) {
				addGeneralNames(b, constructedTag(0), p.FullName)
			})
		}
		if hasRelativeName {
			rdn, err := parseRDN(p.RelativeName)
			if err != nil {
				b.SetError(err)
				return
			}
			b.AddASN1(constructedTag(0), func(b *cryptobyte.Builder) {
				addRDN(b, constructedTag(1), rdn)
			})
		}
		if len(p.Reasons) > 0 {
			reasonFlagNames.encode(b, contextTag(1), p.Reasons, "revocation reason")
		}
		if len(p.CRLIssuer) > 0 {
			addGeneralNames(b, constructedTag(2), p.CRLIssuer)
		}
	})
}

// UnmarshalDER decodes a sequence of distribution points.
func (p *CRLDistributionPoints) UnmarshalDER(der []byte) error {
	body, err := readSequence(der, "crl distribution points")
	if err != nil {
		return err
	}
	var list CRLDistributionPoints
	for !body.Empty() {
		var point DistributionPoint
		if err = point.unmarshal(&body); err != nil {
			return err
		}
		list = append(list, point)
	}
	if err := checkEncodes(list); err != nil {
		return err
	}
	*p = list
	return nil
}

func (p *DistributionPoint) unmarshal(input *cryptobyte.String) error {
	const what = "crl distribution point"
	invalid := errors.Errorf("invalid %s", what)

	var seq, name, issuer cryptobyte.String
	var hasName, hasIssuer bool
	if !input.ReadASN1(&seq, cbasn1.SEQUENCE) ||
		!seq.ReadOptionalASN1(&name, &hasName, constructedTag(0)) {
		return invalid
	}
	var err error
	if hasName {
		// ReadASN1 consumes the element even when the tag differs
		var choice cryptobyte.String
		var tag cbasn1.Tag
		if !name.ReadAnyASN1(&choice, &tag) || !name.Empty() {
			return invalid
		}
		switch tag {
		case constructedTag(0):
			p.FullName, err = readGeneralNames(&choice)
			if err != nil {
				return err
			}
		case constructedTag(1):
			rdn, err := readRDN(&choice)
			if err != nil {
				return err
			}
			p.RelativeName = formatRDN(rdn)
		default:
			return invalid
		}
	}
	if seq.PeekASN1Tag(contextTag(1)) {
		p.Reasons, err = reasonFlagNames.decode(&seq, contextTag(1), "revocation reasons")
		if err != nil {
			return err
		}
		if len(p.Reasons) == 0 {
			// an empty list would not be written back
			return errors.New("invalid revocation reasons: no reasons")
		}
	}
	if !seq.ReadOptionalASN1(&issuer, &hasIssuer, constructedTag(2)) || !seq.Empty() {
		return invalid
	}
	if hasIssuer {
		p.CRLIssuer, err = readGeneralNames(&issuer)
		if err != nil {
			return err
		}
	}
	return nil
}

// PolicyQualifier is one qualifier of a certificate policy, in the form a
// certificate profile uses.
type PolicyQualifier struct {
	// Type is QualifierCPS, QualifierUserNotice, or the dotted decimals of
	// a qualifier given by its DER.
	Type string `json:"type" yaml:"type"`
	// Value is the CPS URI, the explicit text of the user notice, or for a
	// type in dotted decimals the hex of the DER of the qualifier.
	Value string `json:"value" yaml:"value"`
}

// PolicyInformation is one certificate policy and its qualifiers.
type PolicyInformation struct {
	// ID is the policy identifier.
	ID ID `json:"oid" yaml:"oid"`
	// Qualifiers lists the optional qualifiers.
	Qualifiers []PolicyQualifier `json:"qualifiers,omitempty" yaml:"qualifiers,omitempty"`
}

// CertificatePolicies is the value of the certificate policies extension
// (RFC 5280, 4.2.1.4), and of the Microsoft application policies, in the
// form of the policies of a certificate profile:
//
//   - oid: 2.23.140.1.2.1
//     qualifiers:
//   - type: id-qt-cps
//     value: https://example.com/cps
//
// A user notice with a notice reference, and a qualifier of another type,
// have the dotted decimals of the qualifier as the type and the hex of its
// DER as the value.
type CertificatePolicies []PolicyInformation

// MarshalDER returns the DER of the sequence of policies; it needs one or
// more.
func (p CertificatePolicies) MarshalDER() ([]byte, error) {
	if len(p) == 0 {
		return nil, errors.New("certificate policies: no policies")
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for i := range p {
				p[i].marshal(b)
			}
		})
	})
}

func (p *PolicyInformation) marshal(b *cryptobyte.Builder) {
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		addObjectIdentifier(b, p.ID, "policy identifier")
		if len(p.Qualifiers) == 0 {
			return
		}
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for _, q := range p.Qualifiers {
				b.AddASN1(cbasn1.SEQUENCE, q.marshal)
			}
		})
	})
}

// marshal writes the contents of a PolicyQualifierInfo.
func (q PolicyQualifier) marshal(b *cryptobyte.Builder) {
	switch q.Type {
	case QualifierCPS:
		b.AddASN1ObjectIdentifier(idQualifierCPS)
		addIA5String(b, cbasn1.IA5String, q.Value, "cps")
	case QualifierUserNotice:
		b.AddASN1ObjectIdentifier(idQualifierUserNotice)
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			addUTF8String(b, q.Value, "user notice")
		})
	default:
		id, ok := parseDotted(q.Type)
		raw, err := parseBytes(q.Value, false)
		if !ok || err != nil || !isDERElement(raw) {
			b.SetError(errors.Errorf("certificate policies: invalid qualifier %q", q.Type))
			return
		}
		b.AddASN1ObjectIdentifier(id)
		b.AddBytes(raw)
	}
}

// UnmarshalDER decodes a sequence of policies.
func (p *CertificatePolicies) UnmarshalDER(der []byte) error {
	const what = "certificate policies"
	body, err := readSequence(der, what)
	if err != nil {
		return err
	}
	var list CertificatePolicies
	for !body.Empty() {
		var info, qualifiers cryptobyte.String
		var policy PolicyInformation
		var hasQualifiers bool
		if !body.ReadASN1(&info, cbasn1.SEQUENCE) {
			return errors.Errorf("invalid %s", what)
		}
		if policy.ID, err = readObjectIdentifier(&info, what); err != nil {
			return err
		}
		if !info.ReadOptionalASN1(&qualifiers, &hasQualifiers, cbasn1.SEQUENCE) || !info.Empty() {
			return errors.Errorf("invalid %s", what)
		}
		for !qualifiers.Empty() {
			var q PolicyQualifier
			if err = q.unmarshal(&qualifiers); err != nil {
				return err
			}
			policy.Qualifiers = append(policy.Qualifiers, q)
		}
		list = append(list, policy)
	}
	if err := checkEncodes(list); err != nil {
		return err
	}
	*p = list
	return nil
}

func (q *PolicyQualifier) unmarshal(input *cryptobyte.String) error {
	const what = "policy qualifier"
	var info cryptobyte.String
	var id asn1.ObjectIdentifier
	if !input.ReadASN1(&info, cbasn1.SEQUENCE) || !info.ReadASN1ObjectIdentifier(&id) {
		return errors.Errorf("invalid %s", what)
	}
	switch {
	case id.Equal(idQualifierCPS):
		var uri cryptobyte.String
		if !info.ReadASN1(&uri, cbasn1.IA5String) || !info.Empty() || !isIA5(string(uri)) {
			return errors.Errorf("invalid %s: cps", what)
		}
		q.Type, q.Value = QualifierCPS, string(uri)
		return nil
	case id.Equal(idQualifierUserNotice):
		if text, ok := readExplicitText(info); ok {
			q.Type, q.Value = QualifierUserNotice, text
			return nil
		}
	}
	// another qualifier, or a user notice with a notice reference
	var element cryptobyte.String
	var tag cbasn1.Tag
	if !info.ReadAnyASN1Element(&element, &tag) || !info.Empty() {
		return errors.Errorf("invalid %s", what)
	}
	raw, _ := HexBytes(element).MarshalText()
	q.Type, q.Value = id.String(), string(raw)
	return nil
}

// readExplicitText returns the text of a UserNotice that has an explicit
// text and nothing else.
func readExplicitText(info cryptobyte.String) (string, bool) {
	var notice cryptobyte.String
	if !info.ReadASN1(&notice, cbasn1.SEQUENCE) || !info.Empty() {
		return "", false
	}
	text, err := readString(&notice, "user notice")
	if err != nil || !notice.Empty() {
		return "", false
	}
	return text, true
}

// PolicyMapping maps a policy of the issuer to an equivalent policy of the
// subject CA.
type PolicyMapping struct {
	// IssuerDomainPolicy is the policy in the issuer's domain.
	IssuerDomainPolicy ID `json:"issuer_domain_policy" yaml:"issuer_domain_policy"`
	// SubjectDomainPolicy is the policy in the subject's domain.
	SubjectDomainPolicy ID `json:"subject_domain_policy" yaml:"subject_domain_policy"`
}

// PolicyMappings is the value of the policy mappings extension (RFC 5280,
// 4.2.1.5).
type PolicyMappings []PolicyMapping

// MarshalDER returns the DER of the sequence of mappings; it needs one or
// more.
func (m PolicyMappings) MarshalDER() ([]byte, error) {
	if len(m) == 0 {
		return nil, errors.New("policy mappings: no mappings")
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for _, mapping := range m {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					addObjectIdentifier(b, mapping.IssuerDomainPolicy, "issuer_domain_policy")
					addObjectIdentifier(b, mapping.SubjectDomainPolicy, "subject_domain_policy")
				})
			}
		})
	})
}

// UnmarshalDER decodes a sequence of mappings.
func (m *PolicyMappings) UnmarshalDER(der []byte) error {
	const what = "policy mappings"
	body, err := readSequence(der, what)
	if err != nil {
		return err
	}
	var list PolicyMappings
	for !body.Empty() {
		var seq cryptobyte.String
		var mapping PolicyMapping
		if !body.ReadASN1(&seq, cbasn1.SEQUENCE) {
			return errors.Errorf("invalid %s", what)
		}
		if mapping.IssuerDomainPolicy, err = readObjectIdentifier(&seq, what); err != nil {
			return err
		}
		if mapping.SubjectDomainPolicy, err = readObjectIdentifier(&seq, what); err != nil {
			return err
		}
		if !seq.Empty() {
			return errors.Errorf("invalid %s: trailing data", what)
		}
		list = append(list, mapping)
	}
	if err := checkEncodes(list); err != nil {
		return err
	}
	*m = list
	return nil
}

// AuthorityKeyID is the value of the authority key identifier extension
// (RFC 5280, 4.2.1.1).
type AuthorityKeyID struct {
	// KeyID is the key identifier of the issuer's public key.
	KeyID HexBytes `json:"key_id,omitempty" yaml:"key_id,omitempty"`
	// Issuer names the issuer of the issuer's certificate; it comes with
	// SerialNumber.
	Issuer []GeneralName `json:"issuer,omitempty" yaml:"issuer,omitempty"`
	// SerialNumber is the serial number of the issuer's certificate, in
	// decimal. Quote it in YAML.
	SerialNumber string `json:"serial_number,omitempty" yaml:"serial_number,omitempty"`
}

// akiSerialParams are the encoding/asn1 parameters of
// authorityCertSerialNumber.
const akiSerialParams = "tag:2"

// MarshalDER returns the DER of AuthorityKeyIdentifier.
func (a AuthorityKeyID) MarshalDER() ([]byte, error) {
	const what = "authority key identifier"
	if (len(a.Issuer) > 0) != (a.SerialNumber != "") {
		return nil, errors.Errorf("%s: issuer and serial_number come together", what)
	}
	var serial *big.Int
	if a.SerialNumber != "" {
		var ok bool
		serial, ok = new(big.Int).SetString(a.SerialNumber, 10)
		if !ok {
			return nil, errors.Errorf("%s: invalid serial_number %q", what, a.SerialNumber)
		}
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			if len(a.KeyID) > 0 {
				b.AddASN1(contextTag(0), func(b *cryptobyte.Builder) {
					b.AddBytes(a.KeyID)
				})
			}
			if len(a.Issuer) > 0 {
				addGeneralNames(b, constructedTag(1), a.Issuer)
			}
			if serial != nil {
				// an INTEGER with the implicit tag 2
				der, err := asn1.MarshalWithParams(serial, akiSerialParams)
				if err != nil {
					b.SetError(errors.Wrapf(err, "%s: invalid serial_number", what))
					return
				}
				b.AddBytes(der)
			}
		})
	})
}

// UnmarshalDER decodes AuthorityKeyIdentifier.
func (a *AuthorityKeyID) UnmarshalDER(der []byte) error {
	const what = "authority key identifier"
	invalid := errors.Errorf("invalid %s", what)
	body, err := readSequence(der, what)
	if err != nil {
		return err
	}
	var decoded AuthorityKeyID
	var keyID, issuer, serial cryptobyte.String
	var hasKeyID, hasIssuer, hasSerial bool
	if !body.ReadOptionalASN1(&keyID, &hasKeyID, contextTag(0)) ||
		!body.ReadOptionalASN1(&issuer, &hasIssuer, constructedTag(1)) ||
		!body.ReadOptionalASN1(&serial, &hasSerial, contextTag(2)) ||
		!body.Empty() {
		return invalid
	}
	if hasKeyID {
		decoded.KeyID = HexBytes(keyID)
	}
	if hasIssuer {
		if decoded.Issuer, err = readGeneralNames(&issuer); err != nil {
			return err
		}
	}
	if hasSerial {
		if len(serial) == 0 {
			return invalid
		}
		value := new(big.Int).SetBytes(serial)
		if serial[0]&0x80 != 0 {
			// two's complement of a negative number
			value.Sub(value, new(big.Int).Lsh(big.NewInt(1), uint(8*len(serial))))
		}
		decoded.SerialNumber = value.String()
	}
	if err := checkEncodes(decoded); err != nil {
		return err
	}
	*a = decoded
	return nil
}

// PolicyConstraints is the value of the policy constraints extension
// (RFC 5280, 4.2.1.11).
type PolicyConstraints struct {
	// RequireExplicitPolicy is the number of certificates after which an
	// explicit policy is required.
	RequireExplicitPolicy *int `json:"require_explicit_policy,omitempty" yaml:"require_explicit_policy,omitempty"`
	// InhibitPolicyMapping is the number of certificates after which
	// policy mapping is no longer permitted.
	InhibitPolicyMapping *int `json:"inhibit_policy_mapping,omitempty" yaml:"inhibit_policy_mapping,omitempty"`
}

// MarshalDER returns the DER of PolicyConstraints; it needs one field or
// both.
func (c PolicyConstraints) MarshalDER() ([]byte, error) {
	const what = "policy constraints"
	if c.RequireExplicitPolicy == nil && c.InhibitPolicyMapping == nil {
		return nil, errors.Errorf("%s: no constraints", what)
	}
	for _, skip := range []*int{c.RequireExplicitPolicy, c.InhibitPolicyMapping} {
		if skip != nil && *skip < 0 {
			return nil, errors.Errorf("%s: invalid value %d", what, *skip)
		}
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			if c.RequireExplicitPolicy != nil {
				b.AddASN1Int64WithTag(int64(*c.RequireExplicitPolicy), contextTag(0))
			}
			if c.InhibitPolicyMapping != nil {
				b.AddASN1Int64WithTag(int64(*c.InhibitPolicyMapping), contextTag(1))
			}
		})
	})
}

// UnmarshalDER decodes PolicyConstraints.
func (c *PolicyConstraints) UnmarshalDER(der []byte) error {
	const what = "policy constraints"
	body, err := readSequence(der, what)
	if err != nil {
		return err
	}
	var decoded PolicyConstraints
	if decoded.RequireExplicitPolicy, err = readOptionalInt(&body, contextTag(0), what); err != nil {
		return err
	}
	if decoded.InhibitPolicyMapping, err = readOptionalInt(&body, contextTag(1), what); err != nil {
		return err
	}
	if !body.Empty() {
		return errors.Errorf("invalid %s: trailing data", what)
	}
	if err := checkEncodes(decoded); err != nil {
		return err
	}
	*c = decoded
	return nil
}

// AccessDescription is one entry of an authority or subject information
// access extension.
type AccessDescription struct {
	// Method is the access method, such as "ocsp" or "ca issuers".
	Method ID `json:"method" yaml:"method"`
	// Location is where the service or the information is, usually a URI.
	Location GeneralName `json:"location" yaml:"location"`
}

// InfoAccess is the value of the authority and subject information access
// extensions (RFC 5280, 4.2.2.1 and 4.2.2.2):
//
//   - method: ocsp
//     location:
//     uri: http://ocsp.example.com
type InfoAccess []AccessDescription

// MarshalDER returns the DER of the sequence of access descriptions; it
// needs one or more.
func (a InfoAccess) MarshalDER() ([]byte, error) {
	if len(a) == 0 {
		return nil, errors.New("info access: no access descriptions")
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for i := range a {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					addObjectIdentifier(b, a[i].Method, "access method")
					a[i].Location.marshal(b)
				})
			}
		})
	})
}

// UnmarshalDER decodes a sequence of access descriptions.
func (a *InfoAccess) UnmarshalDER(der []byte) error {
	const what = "info access"
	body, err := readSequence(der, what)
	if err != nil {
		return err
	}
	var list InfoAccess
	for !body.Empty() {
		var seq cryptobyte.String
		var description AccessDescription
		if !body.ReadASN1(&seq, cbasn1.SEQUENCE) {
			return errors.Errorf("invalid %s", what)
		}
		if description.Method, err = readObjectIdentifier(&seq, what); err != nil {
			return err
		}
		if err = description.Location.unmarshal(&seq); err != nil {
			return err
		}
		if !seq.Empty() {
			return errors.Errorf("invalid %s: trailing data", what)
		}
		list = append(list, description)
	}
	if err := checkEncodes(list); err != nil {
		return err
	}
	*a = list
	return nil
}
