// Package configfile decodes a configuration whose content is in memory, or
// that must be decoded strictly. A file that needs neither is read with
// github.com/effective-security/x/configloader, whose choice of the format
// this package follows: the extension of the name, regardless of case, is
// .json or .toml, and any other is YAML. A type needs `json` tags for JSON and
// `yaml` tags for both YAML and TOML.
//
// Expand replaces the ${NAME} of a content before it is decoded, for a caller
// that keeps or digests what it decodes.
package configfile
