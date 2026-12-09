package csr

import (
	"bytes"
	"encoding/asn1"
	"encoding/json"
	"reflect"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/oid"
)

// newContent returns an empty value of the Go type registered for the
// extension, for its content.
func newContent(id OID) (oid.ExtensionValue, error) {
	value, err := oid.NewExtensionValue(asn1.ObjectIdentifier(id))
	if err != nil {
		return nil, errors.WithMessage(err, "content needs a registered extension type, use value")
	}
	return value, nil
}

// checkContent rejects an extension that has both a raw value and content,
// and content of another type than the one registered for the extension.
func (ext X509Extension) checkContent() error {
	if ext.Value != "" {
		return errors.Errorf("extension %s: value and content are exclusive", ext.ID.String())
	}
	if content := reflect.ValueOf(ext.Content); content.Kind() == reflect.Pointer && content.IsNil() {
		return errors.Errorf("extension %s: content is a nil %s", ext.ID.String(), content.Type())
	}
	info, ok := oid.LookupExtension(asn1.ObjectIdentifier(ext.ID))
	if !ok || info.New == nil {
		// not registered: the caller's own type
		return nil
	}
	if expected, actual := reflect.TypeOf(info.New()), reflect.TypeOf(ext.Content); expected != actual {
		return errors.Errorf("extension %s: content is %s, expected %s", ext.ID.String(), actual, expected)
	}
	return nil
}

// jsonExtension is the JSON form of an extension, with its content not yet
// decoded.
type jsonExtension struct {
	ID       OID             `json:"id"`
	Critical bool            `json:"critical"`
	Value    string          `json:"value"`
	Content  json.RawMessage `json:"content"`
}

// UnmarshalJSON reads an extension with a raw value or with content, which
// is decoded into the Go type registered for the extension. Unknown fields
// of the content are an error; those of the extension itself are ignored,
// as encoding/json does, except in DecodeProfile.
func (ext *X509Extension) UnmarshalJSON(data []byte) error {
	return ext.unmarshalJSON(data, false)
}

// unmarshalJSON is UnmarshalJSON; with strict an unknown field of the
// extension is an error too.
func (ext *X509Extension) unmarshalJSON(data []byte, strict bool) error {
	var raw jsonExtension
	decoder := json.NewDecoder(bytes.NewReader(data))
	if strict {
		decoder.DisallowUnknownFields()
	}
	if err := decoder.Decode(&raw); err != nil {
		return errors.WithStack(err)
	}
	decoded := X509Extension{
		ID:       raw.ID,
		Critical: raw.Critical,
		Value:    raw.Value,
	}
	if len(raw.Content) > 0 && !bytes.Equal(raw.Content, []byte("null")) {
		value, err := newContent(raw.ID)
		if err != nil {
			return errors.WithMessagef(err, "extension %s", raw.ID.String())
		}
		decoder := json.NewDecoder(bytes.NewReader(raw.Content))
		decoder.DisallowUnknownFields()
		if err = decoder.Decode(value); err != nil {
			return errors.Wrapf(err, "extension %s: invalid content", raw.ID.String())
		}
		decoded.Content = value
		if err = decoded.checkContent(); err != nil {
			return err
		}
	}
	*ext = decoded
	return nil
}

// yamlPresence records that a YAML key has a value, without decoding it.
type yamlPresence struct {
	present bool
}

// UnmarshalYAML records the value.
func (p *yamlPresence) UnmarshalYAML(func(any) error) error {
	p.present = true
	return nil
}

// yamlExtension is the YAML form of an extension, with its content not yet
// decoded; a strict decoder names the type in the error for an unknown key.
type yamlExtension struct {
	ID       OID          `yaml:"id"`
	Critical bool         `yaml:"critical"`
	Value    string       `yaml:"value"`
	Content  yamlPresence `yaml:"content"`
}

// yamlTypedExtension is the YAML form of an extension with its content.
type yamlTypedExtension struct {
	ID       OID         `yaml:"id"`
	Critical bool        `yaml:"critical"`
	Value    string      `yaml:"value"`
	Content  yamlContent `yaml:"content"`
}

// yamlContent decodes a YAML value into the extension value it holds.
type yamlContent struct {
	value oid.ExtensionValue
}

// UnmarshalYAML decodes the content.
func (c *yamlContent) UnmarshalYAML(unmarshal func(any) error) error {
	return unmarshal(c.value)
}

// UnmarshalYAML reads an extension with a raw value or with content, which
// is decoded into the Go type registered for the extension. It works with
// the YAML packages that support this form of the interface, and a strict
// decoder rejects unknown fields of the content.
func (ext *X509Extension) UnmarshalYAML(unmarshal func(any) error) error {
	// The first pass reads the identifier, which selects the type of the
	// content; the second decodes the content into that type.
	var raw yamlExtension
	if err := unmarshal(&raw); err != nil {
		return err
	}
	decoded := X509Extension{
		ID:       raw.ID,
		Critical: raw.Critical,
		Value:    raw.Value,
	}
	if raw.Content.present {
		value, err := newContent(raw.ID)
		if err != nil {
			return errors.WithMessagef(err, "extension %s", raw.ID.String())
		}
		var typed yamlTypedExtension
		typed.Content.value = value
		if err = unmarshal(&typed); err != nil {
			return errors.Wrapf(err, "extension %s: invalid content", raw.ID.String())
		}
		decoded.Content = value
		if err = decoded.checkContent(); err != nil {
			return err
		}
	}
	*ext = decoded
	return nil
}

// NewExtension returns the extension with the content, the typed form of
// its value: a pointer to an extension type of the oid package, such as
// *oid.TNAuthList.
func NewExtension(id asn1.ObjectIdentifier, critical bool, content oid.ExtensionValue) X509Extension {
	return X509Extension{
		ID:       OID(id),
		Critical: critical,
		Content:  content,
	}
}

// resolveOID returns the identifier written as dotted decimals or as a
// name registered in the oid package, such as "subject alt name".
func resolveOID(text string) (OID, error) {
	parsed, err := ParseObjectIdentifier(text)
	if err == nil {
		return parsed, nil
	}
	if id, ok := oid.Lookup(text); ok {
		return OID(id), nil
	}
	return nil, err
}
