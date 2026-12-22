package cryptoprov

import (
	"bytes"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
)

// Names of the clouds in the encoded forms of Credentials, which start the
// errors about their fields; the outer object has none.
const (
	cloudNone = ""
	cloudAWS  = "aws"
	cloudGCP  = "gcp"
)

// UnmarshalJSON reads the JSON form of c, strictly: a field that Credentials
// does not have, one that is there twice, and one that is empty or null are
// ErrInvalidCredentials, and c is not changed. Credentials without the field
// can be valid and stand for another identity, such as that of the process, so
// leaving it out must be an intention. The names are case-sensitive. The error
// has the name of the field and never a value.
func (c *Credentials) UnmarshalJSON(data []byte) error {
	type fields Credentials
	return decodeJSON(cloudNone, data, (*fields)(c))
}

// UnmarshalYAML reads the YAML form of c, as strictly as UnmarshalJSON.
func (c *Credentials) UnmarshalYAML(unmarshal func(any) error) error {
	type fields Credentials
	return decodeYAML(cloudNone, unmarshal, (*fields)(c))
}

// UnmarshalJSON reads the JSON form of c, as strictly as that of Credentials.
func (c *AWSCredentials) UnmarshalJSON(data []byte) error {
	type fields AWSCredentials
	return decodeJSON(cloudAWS, data, (*fields)(c))
}

// UnmarshalYAML reads the YAML form of c, as strictly as that of Credentials.
func (c *AWSCredentials) UnmarshalYAML(unmarshal func(any) error) error {
	type fields AWSCredentials
	return decodeYAML(cloudAWS, unmarshal, (*fields)(c))
}

// UnmarshalJSON reads the JSON form of c, as strictly as that of Credentials.
func (c *GCPCredentials) UnmarshalJSON(data []byte) error {
	type fields GCPCredentials
	return decodeJSON(cloudGCP, data, (*fields)(c))
}

// UnmarshalYAML reads the YAML form of c, as strictly as that of Credentials.
func (c *GCPCredentials) UnmarshalYAML(unmarshal func(any) error) error {
	type fields GCPCredentials
	return decodeYAML(cloudGCP, unmarshal, (*fields)(c))
}

// invalidRecord is the error for the encoded credentials of a cloud.
func invalidRecord(cloud, format string, args ...any) error {
	if cloud != cloudNone {
		format = cloud + ": " + format
	}
	return errors.Wrapf(ErrInvalidCredentials, format, args...)
}

// malformedRecord takes the place of the error of a decoder, which may quote a
// value.
func malformedRecord(cloud string) error {
	return invalidRecord(cloud, "malformed credentials")
}

// decodeJSON decodes data into dst, a struct without an UnmarshalJSON.
func decodeJSON[T any](cloud string, data []byte, dst *T) error {
	names, err := jsonNames(cloud, data)
	if err != nil {
		return err
	}
	return decodeFields(cloud, names, dst, func(v *T) error {
		return json.Unmarshal(data, v)
	})
}

// jsonNames returns the names of the JSON object data, in order.
func jsonNames(cloud string, data []byte) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return nil, malformedRecord(cloud)
	}
	var names []string
	for dec.More() {
		token, err := dec.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return nil, malformedRecord(cloud)
		}
		var value json.RawMessage
		if err = dec.Decode(&value); err != nil {
			return nil, malformedRecord(cloud)
		}
		if slices.Contains(names, name) {
			// encoding/json would take the last one
			return nil, invalidRecord(cloud, "the field %q is repeated", name)
		}
		names = append(names, name)
	}
	return names, nil
}

// decodeYAML decodes the node of unmarshal into dst, a struct without an
// UnmarshalYAML. The decoder refuses a repeated name itself.
func decodeYAML[T any](cloud string, unmarshal func(any) error, dst *T) error {
	var node map[string]any
	if err := unmarshal(&node); err != nil {
		return malformedRecord(cloud)
	}
	return decodeFields(cloud, slices.Sorted(maps.Keys(node)), dst, func(v *T) error {
		return unmarshal(v)
	})
}

// decodeFields sets dst to what decode returns for a record with the fields
// names, each of which T must have and the record must give a value.
func decodeFields[T any](cloud string, names []string, dst *T, decode func(*T) error) error {
	var decoded T
	fields := fieldsByName(&decoded)
	for _, name := range names {
		if _, ok := fields[name]; !ok {
			return invalidRecord(cloud, "unknown field %q", name)
		}
	}
	if err := decode(&decoded); err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			// of the cloud in the record
			return err
		}
		return malformedRecord(cloud)
	}
	for _, name := range names {
		if isEmptyField(fields[name]) {
			return invalidRecord(cloud, "the field %q is empty", name)
		}
	}
	*dst = decoded
	return nil
}

// fieldsByName returns the fields of the struct v points to by the name of
// their json tag, which is that of the yaml tag too.
func fieldsByName(v any) map[string]reflect.Value {
	value := reflect.ValueOf(v).Elem()
	fields := make(map[string]reflect.Value, value.NumField())
	for i := range value.NumField() {
		name, _, _ := strings.Cut(value.Type().Field(i).Tag.Get("json"), ",")
		fields[name] = value.Field(i)
	}
	return fields
}

func isEmptyField(v reflect.Value) bool {
	return v.IsZero() || (v.Kind() == reflect.Slice && v.Len() == 0)
}
