// Package oid names well-known X.509 object identifiers and gives the
// extensions of a certificate Go types.
//
// # Names
//
// Name returns the name of an identifier, and Lookup and Parse the
// identifier of a name. Names are compared by their letters and digits
// only, so "Subject Alt Name", "subject_alt_name" and "subjectAltName" are
// one name. The names are in one namespace, whatever they identify:
// extensions, extended key usages, access methods, policy qualifiers and
// otherName types. ID is an identifier that is written in JSON and YAML as
// its name, or as dotted decimals when it has none.
//
// The KeyUsage and ExtKeyUsage maps name the usages of a certificate
// profile. They are process-global and must not be mutated after init.
//
// # Extensions
//
// An extension with a Go type implements ExtensionValue: UnmarshalDER reads
// the extnValue of the extension and MarshalDER writes it. The types have
// JSON and YAML tags, so a value is also the content of an extension in a
// certificate profile (csr.X509Extension) and what print.Extensions shows.
// The built-in types cover RFC 5280, the STIR/SHAKEN extensions of RFC 8226
// and RFC 9118, Certificate Transparency, ACME, qualified certificates,
// S/MIME and the common Microsoft and Netscape extensions; Extensions lists
// them.
//
//	value, err := oid.DecodeExtension(ext.Id, ext.Value)
//	if errors.Is(err, oid.ErrNotRegistered) {
//		// no Go type: use ext.Value
//	}
//	if list, ok := value.(*oid.TNAuthList); ok {
//		// (*list)[0].SPC
//	}
//
//	der, err := oid.TNAuthList{{SPC: "1234"}}.MarshalDER()
//
// RegisterExtension adds an extension of the caller, and Register a name:
//
//	err := oid.RegisterExtension(oid.ExtensionInfo{
//		ID:   asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1},
//		Name: "Device Class",
//		New:  func() oid.ExtensionValue { return new(oid.IA5String) },
//	})
//
// The registry is process-global and safe for concurrent use. Nothing is
// removed from it, and a name cannot be given to a second identifier nor an
// identifier a second display name. Registering an extension again with a
// type replaces the type, so an application can give a built-in extension
// its own. Register at start-up, before profiles are read.
//
// Decoding is strict and never panics on input: a value that is not the
// DER the extension defines, or that MarshalDER would not write, is an
// error, so what decodes always encodes. Parts a type does not model, such
// as a GeneralName form without a text representation, are kept as their
// DER and written back unchanged.
package oid
