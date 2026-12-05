package print

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/oid"
	"go.yaml.in/yaml/v3"
)

const (
	// extensionIndent is the indentation of the extensions of a certificate
	// or a request under their "Extensions:" line.
	extensionIndent = "  "
	// yamlIndent is the indentation inside the printed YAML.
	yamlIndent = 2
	// rawValuePrefix marks the hex of an extension value that is not decoded.
	rawValuePrefix = "hex:"
	// reencodeComment marks content that does not encode to the bytes of
	// the extension: a value that is not DER, or that uses other string
	// types than this module writes.
	reencodeComment = "encodes differently, the value is "
	// idValueIndex is the position of the value of the "id" key in the
	// YAML mapping of extensionView.
	idValueIndex = 1
)

// extensionView is the printed form of an extension. It has the keys of an
// extension of a certificate profile (csr.X509Extension), so the output can
// be copied into one.
type extensionView struct {
	ID       string `yaml:"id"`
	Critical bool   `yaml:"critical"`
	// Value is the hex of the DER, for an extension that is not decoded.
	Value string `yaml:"value,omitempty"`
	// Content is the decoded value of a registered extension.
	Content any `yaml:"content,omitempty"`
}

// Extensions prints X.509 extensions as a YAML list in the form of the
// extensions of a certificate profile: the id with the registered name as
// a comment, the critical flag, and the content decoded by the type the oid
// package has for the extension. An extension without a type, or with a
// value that does not decode, is printed with its DER in hex. Content that
// encodes to other bytes than the extension has (a value that is not DER,
// or that has other string types than this module writes) has the original
// bytes in a comment.
func Extensions(w io.Writer, list []pkix.Extension) {
	printExtensions(w, list, "")
}

// printExtensions prints the extensions with every line indented.
func printExtensions(w io.Writer, list []pkix.Extension, indent string) {
	doc := yaml.Node{
		Kind: yaml.SequenceNode,
	}
	for _, ext := range list {
		doc.Content = append(doc.Content, extensionNode(ext))
	}

	var out bytes.Buffer
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(yamlIndent)
	err := encoder.Encode(&doc)
	if err == nil {
		err = encoder.Close()
	}
	if err != nil {
		// not reachable for the nodes built here; say so instead of hiding it
		_, _ = fmt.Fprintf(w, "%s# cannot print extensions: %s\n", indent, oneLine(err))
		return
	}
	for line := range strings.Lines(out.String()) {
		_, _ = fmt.Fprint(w, indent, line)
	}
}

// extensionNode returns the YAML mapping of one extension.
func extensionNode(ext pkix.Extension) *yaml.Node {
	view := extensionView{
		ID:       ext.Id.String(),
		Critical: ext.Critical,
	}
	raw := rawValuePrefix + hex.EncodeToString(ext.Value)

	content, decodeErr := oid.DecodeExtension(ext.Id, ext.Value)
	node := new(yaml.Node)
	var printErr error
	if decodeErr == nil {
		view.Content = content
		// YAML cannot hold every text, such as one that starts with a tab
		// and has several lines
		printErr = node.Encode(view)
	}
	if decodeErr != nil || printErr != nil {
		view.Content = nil
		view.Value = raw
		node = new(yaml.Node)
		// a view without content has only strings and a flag
		_ = node.Encode(view)
	}

	// a mapping is a list of keys and values: the last two are the key
	// "content" or "value" and what it has
	last := len(node.Content) - 1
	if last <= idValueIndex {
		return node
	}
	node.Content[idValueIndex].LineComment = oid.Name(ext.Id)
	switch {
	case printErr != nil:
		node.Content[last].LineComment = "cannot print the content: " + oneLine(printErr)
	case decodeErr == nil:
		if der, err := content.MarshalDER(); err != nil || !bytes.Equal(der, ext.Value) {
			// content that is written back gives other bytes; the comment
			// is on the line of the key
			target := node.Content[last]
			if len(target.Content) > 0 {
				target = node.Content[last-1]
			}
			target.LineComment = reencodeComment + raw
		}
	case !errors.Is(decodeErr, oid.ErrNotRegistered):
		node.Content[last].LineComment = "cannot decode: " + oneLine(decodeErr)
	}
	return node
}

// oneLine returns the message of err on one line, for a YAML comment.
func oneLine(err error) string {
	return strings.Join(strings.Fields(err.Error()), " ")
}
