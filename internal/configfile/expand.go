package configfile

import (
	"bytes"
	"encoding"
	"encoding/json"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v3"
)

const (
	varStart = "${"
	varEnd   = "}"
	utf8BOM  = "\xef\xbb\xbf"
)

var (
	// varName is what a variable may be named.
	varName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// yamlBreak is what ends a line in the YAML decoder.
	yamlBreak = regexp.MustCompile("\r\n|[\r\n\u0085\U00002028\U00002029]")
)

// The types that jsonValue and jsonTakes look for.
var (
	extensionValue  = reflect.TypeFor[oid.ExtensionValue]()
	jsonUnmarshaler = reflect.TypeFor[json.Unmarshaler]()
	textUnmarshaler = reflect.TypeFor[encoding.TextUnmarshaler]()
)

// Lookup returns the value of a variable, and whether it is set, as
// os.LookupEnv does.
type Lookup func(name string) (value string, ok bool)

// Expand returns data, the content of the file name, with each ${NAME} in a
// value replaced by what lookup has for NAME. Comments and keys are not
// values. kind names what the content is in an error, as in UnmarshalStrict.
//
// The document is parsed first and a value is written back quoted, so what a
// variable holds is never more than one value: it cannot add a key. A value
// that is then a decimal integer, true or false is written without quotes, so
// that a variable can set a number or a bool: in YAML and TOML a field that is
// a text takes it as a text, and in JSON, which does not, it depends on the
// field of v, the value that the content is decoded into, or a pointer to it.
// The content of an extension has the type that the oid package has for its id.
//
// YAML and JSON are changed in place, so that a line keeps its number, and TOML
// is written anew. Without a variable data is returned as it is.
//
// A variable that is not set is an error, which names all of them, and so is a
// name that is none, and a value with a control character, invalid UTF-8 or
// a ${ of its own. No error has the value of a variable.
func Expand(name, kind string, data []byte, v any, lookup Lookup) ([]byte, error) {
	if lookup == nil {
		return nil, errors.New("nil variable lookup")
	}
	x := &expansion{
		lookup: lookup,
	}
	var res []byte
	var err error
	switch ext(name) {
	case extJSON:
		res, err = x.json(kind, data, reflect.TypeOf(v))
	case extTOML:
		res, err = x.toml(data)
	default:
		res, err = x.yaml(data)
	}
	if err != nil {
		return nil, err
	}
	if len(x.missing) > 0 {
		slices.Sort(x.missing)
		return nil, errors.Errorf("variables are not set: %s", strings.Join(slices.Compact(x.missing), ", "))
	}
	return res, nil
}

// edit replaces the bytes from start to end with text.
type edit struct {
	start, end int
	text       []byte
}

// expansion is one call of Expand.
type expansion struct {
	lookup  Lookup
	missing []string
	edits   []edit
}

// text returns s with its variables replaced. One that is not set is added to
// missing.
func (x *expansion) text(s string) (string, error) {
	var b strings.Builder
	for rest := s; ; {
		prefix, tail, found := strings.Cut(rest, varStart)
		b.WriteString(prefix)
		if !found {
			return b.String(), nil
		}
		name, after, closed := strings.Cut(tail, varEnd)
		if !closed || !varName.MatchString(name) {
			return "", errors.Errorf("invalid variable in %q: the form is ${NAME}", s)
		}
		val, ok := x.lookup(name)
		switch {
		case !ok:
			x.missing = append(x.missing, name)
		case !utf8.ValidString(val) || strings.ContainsFunc(val, unicode.IsControl):
			return "", errors.Errorf("the value of %s is not text of one line", name)
		case strings.Contains(val, varStart):
			return "", errors.Errorf("the value of %s has a variable", name)
		}
		b.WriteString(val)
		rest = after
	}
}

// apply returns data with the edits.
func (x *expansion) apply(data []byte) []byte {
	if len(x.edits) == 0 {
		return data
	}
	slices.SortFunc(x.edits, func(a, b edit) int { return a.start - b.start })
	var b bytes.Buffer
	last := 0
	for _, e := range x.edits {
		b.Write(data[last:e.start])
		b.Write(e.text)
		last = e.end
	}
	b.Write(data[last:])
	return b.Bytes()
}

// scalar returns s as an int64 or a bool when it is the usual text of one, and
// as a string otherwise: "0123" and "1e3" stay text.
func scalar(s string) any {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && strconv.FormatInt(n, 10) == s {
		return n
	}
	switch s {
	case "true":
		return true
	case "false":
		return false
	}
	return s
}

// literal returns v, a value of scalar, as JSON, which is YAML as well.
func literal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, errors.WithStack(err)
	}
	return bytes.TrimSpace(b.Bytes()), nil
}

func (x *expansion) yaml(data []byte) ([]byte, error) {
	// the decoder does not count a byte order mark
	lines := []int{len(data) - len(bytes.TrimPrefix(data, []byte(utf8BOM)))}
	for _, m := range yamlBreak.FindAllIndex(data, -1) {
		lines = append(lines, m[1])
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return x.apply(data), nil
		}
		if err != nil {
			return nil, errors.WithStack(err)
		}
		if err = x.yamlNode(data, lines, &doc); err != nil {
			return nil, err
		}
	}
}

// yamlNode adds the edits of the values under n. The node of an alias has no
// content: the value is replaced once, at its anchor.
func (x *expansion) yamlNode(data []byte, lines []int, n *yaml.Node) error {
	for i, child := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 0 {
			continue
		}
		if err := x.yamlNode(data, lines, child); err != nil {
			return err
		}
	}
	if n.Kind != yaml.ScalarNode || !strings.Contains(n.Value, varStart) {
		return nil
	}
	val, err := x.text(n.Value)
	if err != nil {
		return errors.WithMessagef(err, "line %d", n.Line)
	}
	start, end, ok := yamlSpan(data, lines, n)
	if !ok {
		return errors.Errorf("line %d: a value with a variable is on one line, without a tag or an anchor", n.Line)
	}
	text, err := literal(scalar(val))
	if err != nil {
		return err
	}
	x.edits = append(x.edits, edit{
		start: start,
		end:   end,
		text:  text,
	})
	return nil
}

// yamlSpan returns where data has the scalar n, when that is on one line. The
// text found there is checked to be the one of the node.
func yamlSpan(data []byte, lines []int, n *yaml.Node) (start, end int, ok bool) {
	if n.Line < 1 || n.Line > len(lines) {
		return 0, 0, false
	}
	start = lines[n.Line-1]
	line := data[start:]
	if n.Line < len(lines) {
		line = data[start:lines[n.Line]]
	}
	// a column counts characters
	for range n.Column - 1 {
		_, size := utf8.DecodeRune(line)
		line = line[size:]
		start += size
	}
	size := len(n.Value)
	switch n.Style {
	case 0:
		return start, start + size, bytes.HasPrefix(line, []byte(n.Value))
	case yaml.DoubleQuotedStyle, yaml.SingleQuotedStyle:
		size = quotedSize(line)
		var val string
		err := yaml.Unmarshal(line[:size], &val)
		return start, start + size, size > 0 && err == nil && val == n.Value
	}
	return 0, 0, false
}

// quotedSize returns the size of the quoted text line starts with, or 0.
func quotedSize(line []byte) int {
	if len(line) == 0 {
		return 0
	}
	quote := line[0]
	for i := 1; i < len(line); i++ {
		switch {
		case quote == '"' && line[i] == '\\':
			i++
		case line[i] != quote:
		case quote == '\'' && i+1 < len(line) && line[i+1] == quote:
			i++
		default:
			return i + 1
		}
	}
	return 0
}

func (x *expansion) json(kind string, data []byte, t reflect.Type) ([]byte, error) {
	// one value, and not nested deeper than encoding/json allows
	var raw json.RawMessage
	if err := strictJSON(kind, data, &raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := x.jsonValue(data, dec, t); err != nil {
		return nil, err
	}
	return x.apply(data), nil
}

// jsonValue adds the edits of the next value of dec, which is decoded into t;
// t is nil when that is not known.
func (x *expansion) jsonValue(data []byte, dec *json.Decoder, t reflect.Type) error {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	before := int(dec.InputOffset())
	token, err := dec.Token()
	if err != nil {
		return errors.WithStack(err)
	}
	switch token := token.(type) {
	case json.Delim:
		for dec.More() {
			var item reflect.Type
			if token == '{' {
				key, err := dec.Token()
				if err != nil {
					return errors.WithStack(err)
				}
				if item = jsonField(t, key); item == extensionValue {
					item = x.contentType(data[before:])
				}
			} else if t != nil && t.Kind() == reflect.Slice {
				item = t.Elem()
			}
			if err := x.jsonValue(data, dec, item); err != nil {
				return err
			}
		}
		// the closing bracket
		_, err = dec.Token()
		return errors.WithStack(err)
	case string:
		if !strings.Contains(token, varStart) {
			return nil
		}
		val, err := x.text(token)
		if err != nil {
			return err
		}
		res := scalar(val)
		if !jsonTakes(t, res) {
			res = val
		}
		text, err := literal(res)
		if err != nil {
			return err
		}
		x.edits = append(x.edits, edit{
			start: before + bytes.IndexByte(data[before:], '"'),
			end:   int(dec.InputOffset()),
			text:  text,
		})
	}
	return nil
}

// contentType returns the type of the content of an extension, by the id
// next to it, or nil. data has the JSON object of the extension first, after a
// separator.
func (x *expansion) contentType(data []byte) reflect.Type {
	var ext struct {
		ID string `json:"id"`
	}
	// what is wrong with the id is reported where it is expanded or decoded
	if json.NewDecoder(bytes.NewReader(data[bytes.IndexByte(data, '{'):])).Decode(&ext) != nil {
		return nil
	}
	name, err := x.text(ext.ID)
	if err != nil {
		return nil
	}
	id, err := oid.Parse(name)
	if err != nil {
		return nil
	}
	value, err := oid.NewExtensionValue(id)
	if err != nil {
		return nil
	}
	return reflect.TypeOf(value)
}

// jsonField returns the type of the value that the JSON object of a t has for
// key, or nil.
func jsonField(t reflect.Type, key json.Token) reflect.Type {
	name, ok := key.(string)
	if t == nil || !ok {
		return nil
	}
	switch t.Kind() {
	case reflect.Map:
		return t.Elem()
	case reflect.Struct:
		for _, f := range reflect.VisibleFields(t) {
			tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if f.IsExported() && strings.EqualFold(tag, name) {
				return f.Type
			}
		}
	}
	return nil
}

// jsonTakes reports whether v is a number or a bool as t is one. A type that
// decodes itself, such as a TLS feature or a duration, takes text.
func jsonTakes(t reflect.Type, v any) bool {
	if t == nil || reflect.PointerTo(t).Implements(jsonUnmarshaler) || reflect.PointerTo(t).Implements(textUnmarshaler) {
		return false
	}
	switch v.(type) {
	case int64:
		return t.Kind() >= reflect.Int && t.Kind() <= reflect.Float64
	case bool:
		return t.Kind() == reflect.Bool
	}
	return false
}

func (x *expansion) toml(data []byte) ([]byte, error) {
	tree, err := tomlTree(data)
	if err != nil {
		return nil, err
	}
	changed := false
	if err = x.tomlValues(tree, &changed); err != nil || !changed {
		return data, err
	}
	res, err := toml.Marshal(tree)
	return res, errors.WithStack(err)
}

// tomlValues replaces the variables under v, a table or an array.
func (x *expansion) tomlValues(v any, changed *bool) error {
	replace := func(item any, set func(any)) error {
		s, ok := item.(string)
		if !ok {
			return x.tomlValues(item, changed)
		}
		if !strings.Contains(s, varStart) {
			return nil
		}
		val, err := x.text(s)
		if err != nil {
			return err
		}
		*changed = true
		set(scalar(val))
		return nil
	}
	switch v := v.(type) {
	case map[string]any:
		for key, item := range v {
			if err := replace(item, func(val any) { v[key] = val }); err != nil {
				return err
			}
		}
	case []any:
		for i, item := range v {
			if err := replace(item, func(val any) { v[i] = val }); err != nil {
				return err
			}
		}
	}
	return nil
}
