package csr

import (
	"bytes"
	"encoding/json"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/internal/configfile"
)

// profileKind names a CSR profile in the errors of its content.
const profileKind = "CSR profile"

// DecodeProfile decodes a CSR profile, the CertificateRequest that a file
// such as the --csr-profile of hsm-tool describes, from data into req. name
// is the name of the file data was read from: a name that ends in ".json"
// is JSON, in ".toml" TOML, any other YAML.
//
// Decoding is strict, so that a mistake in the file is not silently a
// certificate without the field: a key the request does not have is an
// error at every level (the subject names, the key request, the extensions
// and their typed content). In YAML the error names the line. In YAML and
// TOML keys match exactly, so "C" under names is an error and not the
// country "c".
// In JSON, keys match regardless of case, as encoding/json matches them. An
// empty profile is an error, and so is a second YAML document with content
// or anything after the JSON value; a YAML stream that ends with an empty
// document ("---" and nothing else) is accepted.
//
// A field data does not set keeps the value it has in req, and a null, which
// TOML does not have, clears it, so a caller sets its defaults first: hsm-tool sets the key label of its flag and an
// ECDSA P-256 signing key. The profile is not validated beyond its syntax:
// the key request and the subject alternative names are checked when the
// request is created.
func DecodeProfile(name string, data []byte, req *CertificateRequest) error {
	if req == nil {
		return errors.New("nil CSR profile")
	}
	if configfile.IsJSON(name) {
		return decodeJSONProfile(name, data, req)
	}
	return configfile.UnmarshalStrict(name, profileKind, data, req)
}

// ExpandProfile returns data, the content of a CSR profile, with each ${NAME}
// in a value replaced by the variable NAME of lookup, which os.LookupEnv is
// for the environment, so that one profile serves several subjects and key
// sizes:
//
//	common_name: ${CA_CN}
//	key:
//	  algo: ECDSA
//	  size: ${CA_KEY_SIZE}
//
// DecodeProfile reads the result, under the same name. name is as in
// DecodeProfile; JSON and TOML have a variable in quotes, also for a number
// ("size": "${CA_KEY_SIZE}"). The result has the values, so a digest or a
// copy of it stands for the request whatever the environment is later.
//
// Only a value is replaced, not a key or a comment, and a variable cannot add
// a key. A variable that is not set is an error, not an empty field, and so is
// any other ${: there is no ${file://} or ${env://}, as a configuration of the
// authority package has. A value of several lines is an error too. An error
// names the variable and not its value. The lines of YAML and JSON stay where
// they are; TOML with a variable is written anew, without its comments.
func ExpandProfile(name string, data []byte, lookup func(name string) (string, bool)) ([]byte, error) {
	return configfile.Expand(name, profileKind, data, (*CertificateRequest)(nil), lookup)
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
func decodeJSONProfile(name string, data []byte, req *CertificateRequest) error {
	// The extensions of the embedded request are shadowed by the strict
	// ones: the outer field wins, and the others decode into req.
	var profile struct {
		*CertificateRequest
		Extensions json.RawMessage `json:"extensions,omitempty"`
	}
	profile.CertificateRequest = req

	if err := configfile.UnmarshalStrict(name, profileKind, data, &profile); err != nil {
		return err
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
