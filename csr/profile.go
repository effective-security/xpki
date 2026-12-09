package csr

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"

	"github.com/cockroachdb/errors"
	"go.yaml.in/yaml/v3"
)

// profileJSONExt is the suffix of a CSR profile read as JSON; any other
// file is read as YAML, as cryptoprov.LoadTokenConfig decides.
const profileJSONExt = ".json"

// errEmptyProfile is the error of a CSR profile without a document.
var errEmptyProfile = errors.New("empty CSR profile")

// DecodeProfile decodes a CSR profile, the CertificateRequest that a file
// such as the --csr-profile of hsm-tool describes, from data into req. name
// is the name of the file data was read from: a name that ends in ".json"
// is JSON, any other YAML.
//
// Decoding is strict, so that a mistake in the file is not silently a
// certificate without the field: a key the request does not have is an
// error at every level (the subject names, the key request, the extensions
// and their typed content). In YAML the error names the line, and keys
// match exactly, so "C" under names is an error and not the country "c".
// In JSON, keys match regardless of case, as encoding/json matches them. An
// empty profile is an error, and so is a second YAML document with content
// or anything after the JSON value; a YAML stream that ends with an empty
// document ("---" and nothing else) is accepted.
//
// A field data does not set keeps the value it has in req, and a null
// clears it, so a caller
// sets its defaults first: hsm-tool sets the key label of its flag and an
// ECDSA P-256 signing key. The profile is not validated beyond its syntax:
// the key request and the subject alternative names are checked when the
// request is created.
func DecodeProfile(name string, data []byte, req *CertificateRequest) error {
	if req == nil {
		return errors.New("nil CSR profile")
	}
	if strings.HasSuffix(name, profileJSONExt) {
		return decodeJSONProfile(data, req)
	}
	return decodeYAMLProfile(data, req)
}

// strictJSONExtensions decodes the extensions of a JSON profile and rejects
// an unknown key of an extension, which X509Extension.UnmarshalJSON
// ignores.
type strictJSONExtensions []X509Extension

// UnmarshalJSON decodes each extension strictly.
func (list *strictJSONExtensions) UnmarshalJSON(data []byte) error {
	var raw []json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return errors.WithStack(err)
	}
	res := make(strictJSONExtensions, len(raw))
	for i, item := range raw {
		if err := res[i].unmarshalJSON(item, true); err != nil {
			return errors.WithMessagef(err, "extension %d", i)
		}
	}
	*list = res
	return nil
}

// decodeJSONProfile decodes one JSON value into req, rejecting unknown keys.
func decodeJSONProfile(data []byte, req *CertificateRequest) error {
	// The extensions of the embedded request are shadowed by the strict
	// ones: the outer field wins, and the others decode into req.
	var profile struct {
		*CertificateRequest
		Extensions json.RawMessage `json:"extensions,omitempty"`
	}
	profile.CertificateRequest = req

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&profile); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.WithStack(errEmptyProfile)
		}
		return errors.WithStack(err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after the CSR profile")
	}
	// Omitted keeps the extensions of req; null clears them, as it does
	// for the other lists of the request and in YAML.
	switch {
	case profile.Extensions == nil:
	case bytes.Equal(profile.Extensions, jsonNull):
		req.Extensions = nil
	default:
		var list strictJSONExtensions
		if err := list.UnmarshalJSON(profile.Extensions); err != nil {
			return err
		}
		req.Extensions = []X509Extension(list)
	}
	return nil
}

// jsonNull is the JSON null literal, as encoding/json gives it to a
// json.RawMessage.
var jsonNull = []byte("null")

// decodeYAMLProfile decodes the first YAML document into req, rejecting
// unknown keys, and accepts only empty documents after it.
func decodeYAMLProfile(data []byte, req *CertificateRequest) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(req); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.WithStack(errEmptyProfile)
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
			return errors.Errorf("line %d: a CSR profile has one YAML document", line)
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
