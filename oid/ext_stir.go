package oid

import (
	"strings"

	"github.com/cockroachdb/errors"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

const (
	// telephoneNumberChars are the characters of a TelephoneNumber.
	telephoneNumberChars = "0123456789#*"
	// maxTelephoneNumber is the longest TelephoneNumber (RFC 8226, 9).
	maxTelephoneNumber = 15
	// minTelephoneRange is the smallest count of a TelephoneNumberRange.
	minTelephoneRange = 2
)

// TNRange is a range of telephone numbers: Count numbers from Start.
type TNRange struct {
	// Start is the first telephone number of the range.
	Start string `json:"start" yaml:"start"`
	// Count is the number of telephone numbers, two or more.
	Count int `json:"count" yaml:"count"`
}

// TNEntry is one entry of a TN authorization list, with exactly one field
// set. Quote the numbers in YAML: an unquoted number is read as an integer
// and loses a leading zero.
type TNEntry struct {
	// SPC is a service provider code, such as an OCN.
	SPC string `json:"spc,omitempty" yaml:"spc,omitempty"`
	// Range is a range of telephone numbers.
	Range *TNRange `json:"range,omitempty" yaml:"range,omitempty"`
	// One is one telephone number: 1 to 15 of the characters 0-9, # and *.
	One string `json:"one,omitempty" yaml:"one,omitempty"`
}

// TNAuthList is the value of the TN authorization list extension
// (RFC 8226, 9) of a STIR/SHAKEN certificate: the service provider codes
// and telephone numbers the subject is authorized for.
//
//   - spc: "709J"
//   - range:
//     start: "12025550100"
//     count: 100
type TNAuthList []TNEntry

// MarshalDER returns the DER of the TNAuthorizationList; it needs one entry
// or more.
func (l TNAuthList) MarshalDER() ([]byte, error) {
	if len(l) == 0 {
		return nil, errors.New("tn auth list: no entries")
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for i := range l {
				l[i].marshal(b)
			}
		})
	})
}

// marshal writes the entry; the tags of the CHOICE are explicit.
func (e *TNEntry) marshal(b *cryptobyte.Builder) {
	const what = "tn auth list"
	forms := 0
	for _, set := range []bool{e.SPC != "", e.Range != nil, e.One != ""} {
		if set {
			forms++
		}
	}
	if forms != 1 {
		b.SetError(errors.Errorf("%s: exactly one of spc, range or one is required", what))
		return
	}
	switch {
	case e.SPC != "":
		b.AddASN1(constructedTag(0), func(b *cryptobyte.Builder) {
			addIA5String(b, cbasn1.IA5String, e.SPC, "spc")
		})
	case e.Range != nil:
		if e.Range.Count < minTelephoneRange {
			b.SetError(errors.Errorf("%s: invalid range count %d", what, e.Range.Count))
			return
		}
		b.AddASN1(constructedTag(1), func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				addTelephoneNumber(b, e.Range.Start)
				b.AddASN1Int64(int64(e.Range.Count))
			})
		})
	default:
		b.AddASN1(constructedTag(2), func(b *cryptobyte.Builder) {
			addTelephoneNumber(b, e.One)
		})
	}
}

// isTelephoneNumber reports whether tn is a TelephoneNumber.
func isTelephoneNumber(tn string) bool {
	return tn != "" && len(tn) <= maxTelephoneNumber &&
		strings.Trim(tn, telephoneNumberChars) == ""
}

func addTelephoneNumber(b *cryptobyte.Builder, tn string) {
	if !isTelephoneNumber(tn) {
		b.SetError(errors.Errorf("tn auth list: invalid telephone number %q", tn))
		return
	}
	addIA5String(b, cbasn1.IA5String, tn, "telephone number")
}

// readIA5 reads an IA5String that is the whole of input.
func readIA5(input *cryptobyte.String, what string) (string, error) {
	var body cryptobyte.String
	if !input.ReadASN1(&body, cbasn1.IA5String) || !isIA5(string(body)) {
		return "", errors.Errorf("invalid %s", what)
	}
	return string(body), nil
}

// UnmarshalDER decodes a TNAuthorizationList.
func (l *TNAuthList) UnmarshalDER(der []byte) error {
	const what = "tn auth list"
	invalid := errors.Errorf("invalid %s", what)
	body, err := readSequence(der, what)
	if err != nil {
		return err
	}
	var list TNAuthList
	for !body.Empty() {
		var choice cryptobyte.String
		var tag cbasn1.Tag
		var entry TNEntry
		if !body.ReadAnyASN1(&choice, &tag) {
			return invalid
		}
		switch tag {
		case constructedTag(0):
			entry.SPC, err = readIA5(&choice, what)
		case constructedTag(1):
			var seq cryptobyte.String
			entry.Range = new(TNRange)
			if !choice.ReadASN1(&seq, cbasn1.SEQUENCE) {
				return invalid
			}
			if entry.Range.Start, err = readIA5(&seq, what); err != nil {
				return err
			}
			entry.Range.Count, err = readInt(&seq, cbasn1.INTEGER, what)
			if err == nil && !seq.Empty() {
				return invalid
			}
		case constructedTag(2):
			entry.One, err = readIA5(&choice, what)
		default:
			return invalid
		}
		if err != nil {
			return err
		}
		if !choice.Empty() {
			return invalid
		}
		list = append(list, entry)
	}
	if err := checkEncodes(list); err != nil {
		return err
	}
	*l = list
	return nil
}

// JWTClaimValues lists the values a PASSporT claim may have.
type JWTClaimValues struct {
	// Claim is the name of the claim.
	Claim string `json:"claim" yaml:"claim"`
	// Values lists the permitted values, each a JSON value as a string.
	Values []string `json:"values" yaml:"values"`
}

// JWTClaimConstraints is the value of the JWT claim constraints extension
// (RFC 8226, 8): the claims a PASSporT signed with the certificate must
// include and the values it may give them.
//
//	must_include: [rcd]
//	permitted_values:
//	  - claim: attest
//	    values: ['"A"', '"B"']
type JWTClaimConstraints struct {
	// MustInclude lists the claims that must be present.
	MustInclude []string `json:"must_include,omitempty" yaml:"must_include,omitempty"`
	// PermittedValues lists the claims limited to some values.
	PermittedValues []JWTClaimValues `json:"permitted_values,omitempty" yaml:"permitted_values,omitempty"`
}

// EnhancedJWTClaimConstraints is the value of the enhanced JWT claim
// constraints extension (RFC 9118): JWTClaimConstraints and the claims a
// PASSporT must not include.
type EnhancedJWTClaimConstraints struct {
	// MustInclude lists the claims that must be present.
	MustInclude []string `json:"must_include,omitempty" yaml:"must_include,omitempty"`
	// PermittedValues lists the claims limited to some values.
	PermittedValues []JWTClaimValues `json:"permitted_values,omitempty" yaml:"permitted_values,omitempty"`
	// MustExclude lists the claims that must be absent.
	MustExclude []string `json:"must_exclude,omitempty" yaml:"must_exclude,omitempty"`
}

// MarshalDER returns the DER of JWTClaimConstraints; it needs one field or
// both.
func (c JWTClaimConstraints) MarshalDER() ([]byte, error) {
	return marshalClaimConstraints("jwt claim constraints", c.MustInclude, c.PermittedValues, nil)
}

// UnmarshalDER decodes JWTClaimConstraints.
func (c *JWTClaimConstraints) UnmarshalDER(der []byte) error {
	const what = "jwt claim constraints"
	decoded, err := unmarshalClaimConstraints(what, der)
	if err != nil {
		return err
	}
	if len(decoded.MustExclude) > 0 {
		return errors.Errorf("invalid %s: trailing data", what)
	}
	constraints := JWTClaimConstraints{
		MustInclude:     decoded.MustInclude,
		PermittedValues: decoded.PermittedValues,
	}
	if err = checkEncodes(constraints); err != nil {
		return err
	}
	*c = constraints
	return nil
}

// MarshalDER returns the DER of EnhancedJWTClaimConstraints; it needs one
// field or more.
func (c EnhancedJWTClaimConstraints) MarshalDER() ([]byte, error) {
	return marshalClaimConstraints("enhanced jwt claim constraints", c.MustInclude, c.PermittedValues, c.MustExclude)
}

// UnmarshalDER decodes EnhancedJWTClaimConstraints.
func (c *EnhancedJWTClaimConstraints) UnmarshalDER(der []byte) error {
	decoded, err := unmarshalClaimConstraints("enhanced jwt claim constraints", der)
	if err != nil {
		return err
	}
	if err := checkEncodes(decoded); err != nil {
		return err
	}
	*c = decoded
	return nil
}

// marshalClaimConstraints writes the claim constraints of both extensions;
// the tags are explicit.
func marshalClaimConstraints(what string, mustInclude []string, permitted []JWTClaimValues, mustExclude []string) ([]byte, error) {
	if len(mustInclude) == 0 && len(permitted) == 0 && len(mustExclude) == 0 {
		return nil, errors.Errorf("%s: no constraints", what)
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			addClaimNames(b, constructedTag(0), mustInclude)
			if len(permitted) > 0 {
				b.AddASN1(constructedTag(1), func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
						for _, claim := range permitted {
							if claim.Claim == "" || len(claim.Values) == 0 {
								b.SetError(errors.Errorf("%s: a permitted claim needs a name and values", what))
								return
							}
							b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
								addIA5String(b, cbasn1.IA5String, claim.Claim, "claim")
								b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
									for _, value := range claim.Values {
										addUTF8String(b, value, "claim value")
									}
								})
							})
						}
					})
				})
			}
			addClaimNames(b, constructedTag(2), mustExclude)
		})
	})
}

// addClaimNames writes JWTClaimNames in an explicit tag, when there are
// any.
func addClaimNames(b *cryptobyte.Builder, tag cbasn1.Tag, names []string) {
	if len(names) == 0 {
		return
	}
	b.AddASN1(tag, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for _, name := range names {
				if name == "" {
					b.SetError(errors.New("jwt claim constraints: empty claim name"))
					return
				}
				addIA5String(b, cbasn1.IA5String, name, "claim")
			}
		})
	})
}

// readTaggedSequence reads an optional SEQUENCE in an explicit tag.
func readTaggedSequence(input *cryptobyte.String, tag cbasn1.Tag) (seq cryptobyte.String, present, ok bool) {
	var wrapped cryptobyte.String
	if !input.ReadOptionalASN1(&wrapped, &present, tag) {
		return nil, false, false
	}
	if !present {
		return nil, false, true
	}
	ok = wrapped.ReadASN1(&seq, cbasn1.SEQUENCE) && wrapped.Empty()
	return seq, true, ok
}

// unmarshalClaimConstraints decodes the claim constraints of both
// extensions.
func unmarshalClaimConstraints(what string, der []byte) (EnhancedJWTClaimConstraints, error) {
	var decoded EnhancedJWTClaimConstraints
	invalid := errors.Errorf("invalid %s", what)
	body, err := readSequence(der, what)
	if err != nil {
		return decoded, err
	}

	names, present, ok := readTaggedSequence(&body, constructedTag(0))
	if !ok {
		return decoded, invalid
	}
	if present {
		if decoded.MustInclude, err = readStringList(&names, what); err != nil {
			return decoded, err
		}
	}

	permitted, _, ok := readTaggedSequence(&body, constructedTag(1))
	if !ok {
		return decoded, invalid
	}
	for !permitted.Empty() {
		var seq, values cryptobyte.String
		var claim JWTClaimValues
		if !permitted.ReadASN1(&seq, cbasn1.SEQUENCE) {
			return decoded, invalid
		}
		if claim.Claim, err = readIA5(&seq, what); err != nil {
			return decoded, err
		}
		if !seq.ReadASN1(&values, cbasn1.SEQUENCE) || !seq.Empty() {
			return decoded, invalid
		}
		if claim.Values, err = readStringList(&values, what); err != nil {
			return decoded, err
		}
		decoded.PermittedValues = append(decoded.PermittedValues, claim)
	}

	names, present, ok = readTaggedSequence(&body, constructedTag(2))
	if !ok || !body.Empty() {
		return decoded, invalid
	}
	if present {
		if decoded.MustExclude, err = readStringList(&names, what); err != nil {
			return decoded, err
		}
	}
	return decoded, nil
}
