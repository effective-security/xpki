package configfile

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v3"
)

// Extensions of the formats; any other extension is YAML.
const (
	extJSON = ".json"
	extTOML = ".toml"
)

// yamlPosition is what an error of the YAML decoder says about the text it
// read, which for TOML is not the text of the file.
var yamlPosition = regexp.MustCompile(`yaml: |line \d+: `)

func ext(name string) string {
	return strings.ToLower(filepath.Ext(name))
}

// IsJSON reports whether the content of the file name is JSON.
func IsJSON(name string) bool {
	return ext(name) == extJSON
}

// Unmarshal decodes data, the content of the file name, into v, as
// configloader.Unmarshal decodes a file: unknown keys are ignored.
func Unmarshal(name string, data []byte, v any) error {
	switch ext(name) {
	case extJSON:
		if err := json.Unmarshal(data, v); err != nil {
			return errors.WithMessagef(err, "unable parse JSON: %s", name)
		}
	case extTOML:
		doc, _, err := tomlToYAML(data)
		if err == nil {
			err = tomlError(yaml.Unmarshal(doc, v))
		}
		if err != nil {
			return errors.WithMessagef(err, "unable parse TOML: %s", name)
		}
	default:
		if err := yaml.Unmarshal(data, v); err != nil {
			return errors.WithMessagef(err, "unable parse YAML: %s", name)
		}
	}
	return nil
}

// UnmarshalStrict decodes data, the content of the file name, into v. A key
// that v does not have is an error, and so are no content, a second YAML
// document with content, and data after the JSON value. kind names what the
// content is in these errors, such as "CSR profile".
func UnmarshalStrict(name, kind string, data []byte, v any) error {
	switch ext(name) {
	case extJSON:
		return strictJSON(kind, data, v)
	case extTOML:
		doc, empty, err := tomlToYAML(data)
		if err != nil {
			return err
		}
		if empty {
			return errEmpty(kind)
		}
		return tomlError(strictYAML(kind, doc, v))
	default:
		return strictYAML(kind, data, v)
	}
}

func errEmpty(kind string) error {
	return errors.Errorf("empty %s", kind)
}

func strictJSON(kind string, data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return errEmpty(kind)
		}
		return errors.WithStack(err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.Errorf("unexpected data after the %s", kind)
	}
	return nil
}

func strictYAML(kind string, data []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return errEmpty(kind)
		}
		return errors.WithStack(err)
	}
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return errors.WithStack(err)
		}
		if !isEmptyDocument(&doc) {
			line := doc.Line
			if len(doc.Content) > 0 {
				line = doc.Content[0].Line
			}
			return errors.Errorf("line %d: a %s has one YAML document", line, kind)
		}
	}
}

// isEmptyDocument reports whether doc is a YAML document without content:
// what a "---" at the end of a file starts.
func isEmptyDocument(doc *yaml.Node) bool {
	if doc.Kind != yaml.DocumentNode {
		return false
	}
	for _, n := range doc.Content {
		if n.Kind != yaml.ScalarNode || n.Tag != "!!null" || n.Value != "" {
			return false
		}
	}
	return true
}

// tomlToYAML returns the YAML of a TOML document, so that the `yaml` tags
// and the UnmarshalYAML methods of a type apply to it, and whether the
// document has no keys.
func tomlToYAML(data []byte) (doc []byte, empty bool, err error) {
	tree, err := tomlTree(data)
	if err != nil {
		return nil, false, err
	}
	doc, err = yaml.Marshal(tree)
	return doc, len(tree) == 0, errors.WithStack(err)
}

// tomlTree returns the content of a TOML document. An error has its position.
func tomlTree(data []byte) (map[string]any, error) {
	tree := map[string]any{}
	if err := toml.Unmarshal(data, &tree); err != nil {
		var derr *toml.DecodeError
		if errors.As(err, &derr) {
			row, col := derr.Position()
			return nil, errors.WithMessagef(err, "line %d, column %d", row, col)
		}
		return nil, errors.WithStack(err)
	}
	return tree, nil
}

// tomlError returns err, of decoding the YAML of a TOML document, without
// the lines of that YAML, which are not the lines of the file.
func tomlError(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(yamlPosition.ReplaceAllString(err.Error(), ""))
}
