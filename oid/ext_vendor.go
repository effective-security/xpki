package oid

import (
	"math"

	"github.com/cockroachdb/errors"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// netscapeCertTypeNames names the bits of the Netscape certificate type.
var netscapeCertTypeNames = namedBits{
	"ssl client",
	"ssl server",
	"s/mime",
	"object signing",
	"",
	"ssl ca",
	"s/mime ca",
	"object signing ca",
}

// NetscapeCertType is the value of the legacy Netscape certificate type
// extension: the list of the uses of the certificate, such as "ssl server".
type NetscapeCertType []string

// MarshalDER returns the DER of the BIT STRING; it needs one use or more.
func (t NetscapeCertType) MarshalDER() ([]byte, error) {
	if len(t) == 0 {
		return nil, errors.New("netscape cert type: no types")
	}
	return buildDER(func(b *cryptobyte.Builder) {
		netscapeCertTypeNames.encode(b, cbasn1.BIT_STRING, t, "netscape cert type")
	})
}

// UnmarshalDER decodes the BIT STRING.
func (t *NetscapeCertType) UnmarshalDER(der []byte) error {
	const what = "netscape cert type"
	input := cryptobyte.String(der)
	names, err := netscapeCertTypeNames.decode(&input, cbasn1.BIT_STRING, what)
	if err != nil {
		return err
	}
	if !input.Empty() {
		return errors.Errorf("invalid %s: trailing data", what)
	}
	if err := checkEncodes(NetscapeCertType(names)); err != nil {
		return err
	}
	*t = names
	return nil
}

// MSCertificateTemplate is the value of the Microsoft certificate template
// extension, version 2: the template an Active Directory Certificate
// Services CA issued the certificate from.
type MSCertificateTemplate struct {
	// ID is the object identifier of the template.
	ID ID `json:"template_id" yaml:"template_id"`
	// MajorVersion is the optional major version of the template.
	MajorVersion *int `json:"major_version,omitempty" yaml:"major_version,omitempty"`
	// MinorVersion is the optional minor version of the template.
	MinorVersion *int `json:"minor_version,omitempty" yaml:"minor_version,omitempty"`
}

// MarshalDER returns the DER of the template.
func (t MSCertificateTemplate) MarshalDER() ([]byte, error) {
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			addObjectIdentifier(b, t.ID, "template_id")
			if t.MinorVersion != nil && t.MajorVersion == nil {
				b.SetError(errors.New("ms certificate template: minor_version needs major_version"))
				return
			}
			// a version is INTEGER (0..4294967295)
			for _, version := range []*int{t.MajorVersion, t.MinorVersion} {
				if version == nil {
					continue
				}
				if *version < 0 || int64(*version) > math.MaxUint32 {
					b.SetError(errors.Errorf("ms certificate template: invalid version %d", *version))
					return
				}
				b.AddASN1Int64(int64(*version))
			}
		})
	})
}

// UnmarshalDER decodes the template.
func (t *MSCertificateTemplate) UnmarshalDER(der []byte) error {
	const what = "ms certificate template"
	body, err := readSequence(der, what)
	if err != nil {
		return err
	}
	var decoded MSCertificateTemplate
	if decoded.ID, err = readObjectIdentifier(&body, what); err != nil {
		return err
	}
	if decoded.MajorVersion, err = readOptionalInt(&body, cbasn1.INTEGER, what); err != nil {
		return err
	}
	if decoded.MinorVersion, err = readOptionalInt(&body, cbasn1.INTEGER, what); err != nil {
		return err
	}
	if !body.Empty() {
		return errors.Errorf("invalid %s: trailing data", what)
	}
	if err := checkEncodes(decoded); err != nil {
		return err
	}
	*t = decoded
	return nil
}
