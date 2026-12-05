package oid

import (
	"cmp"
	"encoding/asn1"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/cockroachdb/errors"
)

// minArcs is the smallest number of arcs of an object identifier that DER
// can encode.
const minArcs = 2

// noValueFormat is the error for a constructor of an extension value that
// returns nil.
const noValueFormat = "the constructor of extension %s returns no value"

// ErrNotRegistered is returned, wrapped, when an object identifier or a name
// is not in the registry, or when an extension has no registered Go type.
var ErrNotRegistered = errors.New("not registered")

// ExtensionValue is the decoded value of an X.509 extension: a Go type that
// maps to the DER of extnValue on one side and to YAML or JSON on the other,
// so the same type prints a certificate and describes the extension in a
// certificate profile. The registered types are pointers to the types of
// this package.
type ExtensionValue interface {
	// MarshalDER returns the DER encoding of extnValue. A value the
	// extension does not allow, such as an empty list, is an error.
	MarshalDER() ([]byte, error)
	// UnmarshalDER replaces the value with the decoded extnValue. Trailing
	// data, an element the type does not model, and a value MarshalDER
	// does not write, are errors: what is decoded encodes again.
	UnmarshalDER(der []byte) error
}

// ExtensionInfo describes a registered X.509 extension.
type ExtensionInfo struct {
	// ID is the object identifier of the extension.
	ID asn1.ObjectIdentifier
	// Name is the display name, such as "Key Usage". It is also the name
	// Lookup accepts, in any spelling that keeps its letters and digits:
	// "key usage", "key_usage" or "keyUsage".
	Name string
	// New returns an empty value of the extension, a pointer that is not
	// nil. It is nil for an extension that is named but has no Go type.
	New func() ExtensionValue
}

// registry holds the named object identifiers and the extension types. The
// built-in entries are added when the package is initialized; Register and
// RegisterExtension add more at any time.
type registry struct {
	lock sync.RWMutex
	// names maps the dotted form of an identifier to its canonical name.
	names map[string]string
	// ids maps a normalized name or alias to its identifier.
	ids map[string]asn1.ObjectIdentifier
	// extensions maps the dotted form of an identifier to its extension.
	extensions map[string]ExtensionInfo
}

var global = newRegistry()

func newRegistry() *registry {
	r := &registry{
		names:      map[string]string{},
		ids:        map[string]asn1.ObjectIdentifier{},
		extensions: map[string]ExtensionInfo{},
	}
	// The built-in tables are checked by the tests of this package, so the
	// errors of a clashing entry are not handled here.
	for _, n := range builtinNames {
		_ = r.register(n.id, n.name, n.aliases...)
	}
	for _, e := range builtinExtensions {
		_ = r.registerExtension(ExtensionInfo{
			ID:   e.id,
			Name: e.name,
			New:  e.create,
		}, e.aliases...)
	}
	return r
}

// normalizeName returns the form names are compared in: the letters and
// digits of the name, in lower case.
func normalizeName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

// isNumeric reports whether s has only digits, so it cannot be told from
// an arc of an identifier.
func isNumeric(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return !unicode.IsDigit(r) }) < 0
}

func (r *registry) register(id asn1.ObjectIdentifier, name string, aliases ...string) error {
	if len(id) < minArcs {
		return errors.Errorf("invalid object identifier: %q", id.String())
	}
	key := id.String()
	all := append([]string{name}, aliases...)
	normalized := make([]string, len(all))
	for i, n := range all {
		norm := normalizeName(n)
		if norm == "" || isNumeric(norm) {
			return errors.Errorf("invalid name %q for %s", n, key)
		}
		normalized[i] = norm
	}

	r.lock.Lock()
	defer r.lock.Unlock()

	if existing, ok := r.names[key]; ok && existing != name {
		return errors.Errorf("%s is already registered as %q", key, existing)
	}
	for i, norm := range normalized {
		if other, ok := r.ids[norm]; ok && !other.Equal(id) {
			return errors.Errorf("name %q is already registered for %s", all[i], other.String())
		}
	}

	r.names[key] = name
	for _, norm := range normalized {
		r.ids[norm] = slices.Clone(id)
	}
	return nil
}

func (r *registry) registerExtension(info ExtensionInfo, aliases ...string) error {
	if info.New != nil && isNilValue(info.New()) {
		return errors.Errorf(noValueFormat, info.ID.String())
	}
	if err := r.register(info.ID, info.Name, aliases...); err != nil {
		return err
	}
	info.ID = slices.Clone(info.ID)

	key := info.ID.String()
	r.lock.Lock()
	defer r.lock.Unlock()
	if info.New == nil {
		// a name alone does not take away the type of an extension
		info.New = r.extensions[key].New
	}
	r.extensions[key] = info
	return nil
}

func (r *registry) name(id asn1.ObjectIdentifier) string {
	key := id.String()
	r.lock.RLock()
	defer r.lock.RUnlock()
	return r.names[key]
}

func (r *registry) lookup(name string) (asn1.ObjectIdentifier, bool) {
	norm := normalizeName(name)
	r.lock.RLock()
	defer r.lock.RUnlock()
	id, ok := r.ids[norm]
	return slices.Clone(id), ok
}

func (r *registry) extension(id asn1.ObjectIdentifier) (ExtensionInfo, bool) {
	key := id.String()
	r.lock.RLock()
	defer r.lock.RUnlock()
	info, ok := r.extensions[key]
	info.ID = slices.Clone(info.ID)
	return info, ok
}

func (r *registry) allExtensions() []ExtensionInfo {
	r.lock.RLock()
	list := make([]ExtensionInfo, 0, len(r.extensions))
	for _, info := range r.extensions {
		info.ID = slices.Clone(info.ID)
		list = append(list, info)
	}
	r.lock.RUnlock()

	slices.SortFunc(list, func(a, b ExtensionInfo) int {
		return cmp.Or(slices.Compare(a.ID, b.ID), cmp.Compare(a.Name, b.Name))
	})
	return list
}

// Register gives an object identifier a name, and optional aliases, for
// Name, Lookup and Parse. Names are compared by their letters and digits
// only, without case, and one name belongs to one identifier: registering a
// name of another identifier, or another name for a registered identifier,
// is an error. Registering the same pair again is not.
func Register(id asn1.ObjectIdentifier, name string, aliases ...string) error {
	return global.register(id, name, aliases...)
}

// RegisterExtension registers the name of an X.509 extension and, when
// info.New is set, its Go type, so that DecodeExtension, a certificate
// profile and the print package handle it. It follows the rules of Register.
// Registering an extension again with info.New replaces its type, which is
// how an application gives a built-in extension its own type; without
// info.New the extension keeps the type it has. An info.New that returns
// nil, or a nil pointer, is an error and registers nothing.
func RegisterExtension(info ExtensionInfo) error {
	return global.registerExtension(info)
}

// Name returns the registered name of an object identifier, or an empty
// string.
func Name(id asn1.ObjectIdentifier) string {
	return global.name(id)
}

// Lookup returns the object identifier registered with a name or an alias.
// The spelling may differ in case, spaces and punctuation: "Subject Alt
// Name", "subject_alt_name" and "subjectAltName" are the same name.
func Lookup(name string) (asn1.ObjectIdentifier, bool) {
	return global.lookup(name)
}

// Parse returns the object identifier written as dotted decimals
// ("2.5.29.15") or as a registered name ("key usage").
func Parse(s string) (asn1.ObjectIdentifier, error) {
	s = strings.TrimSpace(s)
	if id, ok := parseDotted(s); ok {
		return id, nil
	}
	if id, ok := global.lookup(s); ok {
		return id, nil
	}
	return nil, errors.Wrapf(ErrNotRegistered, "invalid object identifier %q", s)
}

// parseDotted parses the dotted decimal form of an object identifier.
func parseDotted(s string) (asn1.ObjectIdentifier, bool) {
	if s == "" {
		return nil, false
	}
	var id asn1.ObjectIdentifier
	for arc := range strings.SplitSeq(s, ".") {
		if arc == "" || !isNumeric(arc) {
			return nil, false
		}
		n, err := strconv.Atoi(arc)
		if err != nil {
			return nil, false
		}
		id = append(id, n)
	}
	if len(id) < minArcs {
		return nil, false
	}
	return id, true
}

// LookupExtension returns the registered extension with the identifier.
func LookupExtension(id asn1.ObjectIdentifier) (ExtensionInfo, bool) {
	return global.extension(id)
}

// Extensions returns the registered extensions ordered by identifier.
func Extensions() []ExtensionInfo {
	return global.allExtensions()
}

// NewExtensionValue returns an empty value of the Go type registered for
// the extension. The error wraps ErrNotRegistered when the extension is
// unknown or only named; a registered constructor that returns nil is
// another error.
func NewExtensionValue(id asn1.ObjectIdentifier) (ExtensionValue, error) {
	info, ok := global.extension(id)
	if !ok || info.New == nil {
		return nil, errors.Wrapf(ErrNotRegistered, "extension %s has no type", id.String())
	}
	value := info.New()
	if isNilValue(value) {
		// checked when it was registered, but a constructor may do
		// anything on a later call
		return nil, errors.Errorf(noValueFormat, id.String())
	}
	return value, nil
}

// isNilValue reports whether a constructor returned nil, or a nil pointer
// in the interface, which would panic when it is decoded into.
func isNilValue(value ExtensionValue) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// DecodeExtension decodes the DER value of the extension with the
// identifier into its registered Go type. The error wraps ErrNotRegistered
// when the extension has no type.
func DecodeExtension(id asn1.ObjectIdentifier, der []byte) (ExtensionValue, error) {
	value, err := NewExtensionValue(id)
	if err != nil {
		return nil, err
	}
	if err = value.UnmarshalDER(der); err != nil {
		return nil, errors.WithMessagef(err, "extension %s", id.String())
	}
	return value, nil
}

// ID is an object identifier inside an extension value. In YAML and JSON it
// is the registered name when it has one ("server auth") and dotted
// decimals otherwise; both forms are read.
type ID asn1.ObjectIdentifier

// OID returns the identifier as an asn1.ObjectIdentifier.
func (id ID) OID() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier(id)
}

// Equal reports whether both identifiers are the same.
func (id ID) Equal(other ID) bool {
	return asn1.ObjectIdentifier(id).Equal(asn1.ObjectIdentifier(other))
}

// String returns the registered name, or the dotted decimals.
func (id ID) String() string {
	if name := Name(asn1.ObjectIdentifier(id)); name != "" {
		return name
	}
	return asn1.ObjectIdentifier(id).String()
}

// MarshalText returns the registered name, or the dotted decimals.
func (id ID) MarshalText() ([]byte, error) {
	if len(id) < minArcs {
		return nil, errors.Errorf("invalid object identifier: %q", asn1.ObjectIdentifier(id).String())
	}
	return []byte(id.String()), nil
}

// UnmarshalText reads a registered name or dotted decimals.
func (id *ID) UnmarshalText(text []byte) error {
	parsed, err := Parse(string(text))
	if err != nil {
		return err
	}
	*id = ID(parsed)
	return nil
}
