package print_test

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/effective-security/xpki/v2/x/print"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// extensionsOutput is what Extensions prints for printedExtensions.
const extensionsOutput = `- id: 2.5.29.15 # Key Usage
  critical: true
  content:
    - signing
    - cert sign
    - crl sign
- id: 1.3.6.1.5.5.7.1.26 # TN Auth List
  critical: false
  content:
    - spc: "1234"
    - range:
        start: "12025550100"
        count: 100
- id: 2.5.29.31 # CRL Distribution Points
  critical: false
  content:
    - full_name:
        - uri: http://crl.example.com/ca.crl
      crl_issuer:
        - dirname: CN=CRL Issuer,O=Example\, Inc.,C=US
- id: 2.5.29.14 # Subject Key Identifier
  critical: false
  content: "1234"
- id: 1.3.6.1.5.5.7.48.1.5 # OCSP No Check
  critical: false
  content: {}
- id: 2.16.840.1.113730.1.13 # Netscape Comment
  critical: false
  content: |-
    a # b: c
    d'"
- id: 2.5.29.19 # Basic Constraints
  critical: true
  content: # encodes differently, the value is hex:3003010100
    is_ca: false
- id: 2.5.29.32 # Certificate Policies
  critical: false
  value: hex:3000 # cannot decode: extension 2.5.29.32: certificate policies: no policies
- id: 2.16.840.1.113730.1.1 # Netscape Cert Type
  critical: false
  content: # encodes differently, the value is hex:03020080
    - ssl client
- id: 2.16.840.1.113730.1.13 # Netscape Comment
  critical: false
  value: hex:16050961620a63 # cannot print the content: yaml: line 3: found a tab character where an indentation space is expected
- id: 2.5.29.37 # Extended Key Usage
  critical: false
  value: hex:300a # cannot decode: extension 2.5.29.37: invalid extended key usage
- id: 2.5.29.54 # Inhibit Any Policy
  critical: true
  value: 'hex:' # cannot decode: extension 2.5.29.54: invalid integer
- id: 2.5.29.20 # CRL Number
  critical: false
  value: hex:020105
- id: 1.3.999.1
  critical: true
  value: hex:0500
`

// Values that decode and encode to other bytes, and one the extension does
// not allow.
const (
	nonDERBasicConstraints = "3003010100"
	nonDERBits             = "03020080"
	emptyPolicies          = "3000"
)

// reencoded has what the content of such a value encodes to, by the value
// and the extension it is of.
var reencoded = map[string]string{
	nonDERBasicConstraints + oid.ExtensionBasicConstraints.String(): "3000",
	nonDERBits + oid.ExtensionNetscapeCertType.String():             "03020780",
}

func unhex(t *testing.T, text string) []byte {
	t.Helper()

	raw, err := hex.DecodeString(text)
	require.NoError(t, err)
	return raw
}

// printedExtensions has decoded extensions, extensions with a value that
// does not decode, one with a name only and one that is not registered.
func printedExtensions(t *testing.T) []pkix.Extension {
	t.Helper()

	distributionPoint, err := oid.CRLDistributionPoints{
		{
			FullName: []oid.GeneralName{
				{URI: "http://crl.example.com/ca.crl"},
			},
			CRLIssuer: []oid.GeneralName{
				{DirName: `CN=CRL Issuer,O=Example\, Inc.,C=US`},
			},
		},
	}.MarshalDER()
	require.NoError(t, err)

	return []pkix.Extension{
		{
			Id:       oid.ExtensionKeyUsage,
			Critical: true,
			Value:    unhex(t, "03020186"),
		},
		{
			Id:    oid.ExtensionTNAuthList,
			Value: unhex(t, "301ca006160431323334a1123010160b3132303235353530313030020164"),
		},
		{
			Id:    oid.ExtensionCRLDistributionPoints,
			Value: distributionPoint,
		},
		{
			Id:    oid.ExtensionSubjectKeyID,
			Value: unhex(t, "04021234"),
		},
		{
			Id:    oid.OCSPNoCheck,
			Value: unhex(t, "0500"),
		},
		{
			Id:    oid.ExtensionNetscapeComment,
			Value: append(unhex(t, "160c"), "a # b: c\nd'\""...),
		},
		{
			// cA has its default value, which DER leaves out
			Id:       oid.ExtensionBasicConstraints,
			Critical: true,
			Value:    unhex(t, nonDERBasicConstraints),
		},
		{
			// no policies, which the extension does not allow: not decoded
			Id:    oid.ExtensionCertificatePolicies,
			Value: unhex(t, emptyPolicies),
		},
		{
			// a named bit list with trailing zero bits
			Id:    oid.ExtensionNetscapeCertType,
			Value: unhex(t, nonDERBits),
		},
		{
			// text of two lines that starts with a tab, which YAML does
			// not read back
			Id:    oid.ExtensionNetscapeComment,
			Value: unhex(t, "16050961620a63"),
		},
		{
			Id:    oid.ExtensionExtendedKeyUsage,
			Value: unhex(t, "300a"),
		},
		{
			Id:       oid.ExtensionInhibitAnyPolicy,
			Critical: true,
		},
		{
			Id:    oid.ExtensionCRLNumber,
			Value: unhex(t, "020105"),
		},
		{
			Id:       asn1.ObjectIdentifier{1, 3, 999, 1},
			Critical: true,
			Value:    unhex(t, "0500"),
		},
	}
}

func TestExtensions(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	print.Extensions(&out, printedExtensions(t))
	assert.Equal(t, extensionsOutput, out.String())

	out.Reset()
	print.Extensions(&out, nil)
	assert.Equal(t, "[]\n", out.String())
}

// What is printed is the extensions of a profile: read as one, every
// extension has the identifier, the flag and the value of the original,
// but for the values that the output marks as not DER.
func TestExtensionsAreProfileSyntax(t *testing.T) {
	t.Parallel()

	extensions := printedExtensions(t)
	for _, file := range []string{
		"testdata/trusty_peer_wfe.pem",
		"testdata/goog-shaken-chain.pem",
	} {
		for _, crt := range loadCerts(t, file) {
			extensions = append(extensions, crt.Extensions...)
		}
	}

	var out bytes.Buffer
	print.Extensions(&out, extensions)

	var profile []csr.X509Extension
	decoder := yaml.NewDecoder(&out)
	decoder.KnownFields(true)
	require.NoError(t, decoder.Decode(&profile))
	require.Len(t, profile, len(extensions))
	for i, ext := range extensions {
		assert.Equal(t, csr.OID(ext.Id), profile[i].ID)
		assert.Equal(t, ext.Critical, profile[i].Critical, ext.Id.String())
		original := hex.EncodeToString(ext.Value)
		expected, marked := reencoded[original+ext.Id.String()]
		if !marked {
			expected = original
		}
		der, err := profile[i].GetValue()
		require.NoError(t, err, ext.Id.String())
		assert.Equal(t, expected, hex.EncodeToString(der), ext.Id.String())
	}
}

// The extensions of a certificate and of a request are under "Extensions:".
func TestCertificateExtensions(t *testing.T) {
	t.Parallel()

	certs := loadCerts(t, "testdata/goog-shaken-chain.pem")
	var out bytes.Buffer
	print.Certificate(&out, certs[0], true)
	_, extensions, found := strings.Cut(out.String(), "Extensions:\n")
	require.True(t, found)
	assert.Equal(t, `  - id: 1.3.6.1.5.5.7.1.26 # TN Auth List
    critical: false
    content:
      - spc: 969H
  - id: 2.5.29.19 # Basic Constraints
    critical: true
    content: # encodes differently, the value is hex:3003010100
      is_ca: false
  - id: 2.5.29.15 # Key Usage
    critical: true
    content:
      - signing
  - id: 2.5.29.35 # Authority Key Identifier
    critical: false
    content:
      key_id: ebaa25f0b8eeaf16459f811cbe70764c31e6752c
  - id: 2.5.29.14 # Subject Key Identifier
    critical: false
    content: 5794909e1b1c65407c8608ba3d7fd504eb62add7
  - id: 2.5.29.31 # CRL Distribution Points
    critical: false
    content:
      - full_name:
          - uri: https://authenticate-api.iconectiv.com/download/v1/crl
  - id: 2.5.29.32 # Certificate Policies
    critical: true
    content:
      - oid: 2.16.840.1.114569.1.1.1
`, extensions)

	out.Reset()
	print.Certificate(&out, certs[0], false)
	assert.NotContains(t, out.String(), "Extensions:")

	raw, err := os.ReadFile("testdata/trusty_dev_peer.csr")
	require.NoError(t, err)
	block, _ := pem.Decode(raw)
	require.NotNil(t, block)
	request, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	out.Reset()
	print.CertificateRequest(&out, request)
	_, extensions, found = strings.Cut(out.String(), "Extensions:\n")
	require.True(t, found)
	assert.Equal(t, `  - id: 2.5.29.17 # Subject Alt Name
    critical: false
    content:
      - dns: localhost
      - ip: 127.0.0.1
`, extensions)
}
