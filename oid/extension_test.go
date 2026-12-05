package oid_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"math/big"
	"net"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

const (
	// opensslCert is a certificate OpenSSL 3.5 issued from
	// testdata/openssl_extensions.cnf, with every extension it can write.
	opensslCert = "testdata/openssl_extensions.pem"
	// opensslGolden is the YAML this package decodes its extensions into.
	opensslGolden = "testdata/openssl_extensions.yaml"
	// goldenIndent is the YAML indentation of the golden file.
	goldenIndent = 2
	// goldenMode is the mode of a rewritten golden file.
	goldenMode = 0o644
)

var update = flag.Bool("update", false, "rewrite the golden files of the oid tests")

// goldenExtension is one extension in the golden file. Content is the
// decoded value when the file is written and its YAML when it is read.
type goldenExtension[T any] struct {
	ID      string `yaml:"id"`
	Name    string `yaml:"name"`
	Content T      `yaml:"content"`
}

// certificateExtensions returns the extensions of a PEM certificate without
// crypto/x509, which rejects some valid extension values.
func certificateExtensions(t *testing.T, file string) []pkix.Extension {
	t.Helper()

	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	block, _ := pem.Decode(raw)
	require.NotNil(t, block)

	var cert struct {
		TBS struct {
			Version    int `asn1:"optional,explicit,default:0,tag:0"`
			Serial     *big.Int
			Signature  asn1.RawValue
			Issuer     asn1.RawValue
			Validity   asn1.RawValue
			Subject    asn1.RawValue
			PublicKey  asn1.RawValue
			Extensions []pkix.Extension `asn1:"optional,explicit,tag:3"`
		}
		Algorithm asn1.RawValue
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(block.Bytes, &cert)
	require.NoError(t, err)
	require.Empty(t, rest)
	require.NotEmpty(t, cert.TBS.Extensions)
	return cert.TBS.Extensions
}

func marshalYAML(t *testing.T, value any) []byte {
	t.Helper()

	var out bytes.Buffer
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(goldenIndent)
	require.NoError(t, encoder.Encode(value))
	require.NoError(t, encoder.Close())
	return out.Bytes()
}

// checkRoundTrip decodes der, and checks that the value encodes to the same
// DER directly, through YAML and through JSON. It returns the YAML.
func checkRoundTrip(t *testing.T, id asn1.ObjectIdentifier, der []byte) []byte {
	t.Helper()

	value, err := oid.DecodeExtension(id, der)
	require.NoError(t, err)

	encoded, err := value.MarshalDER()
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(der), hex.EncodeToString(encoded), "DER")

	asYAML := marshalYAML(t, value)
	fromYAML, err := oid.NewExtensionValue(id)
	require.NoError(t, err)
	require.NoError(t, yaml.Unmarshal(asYAML, fromYAML), string(asYAML))
	assert.Equal(t, value, fromYAML, "YAML")
	encoded, err = fromYAML.MarshalDER()
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(der), hex.EncodeToString(encoded), "DER from YAML")

	asJSON, err := json.Marshal(value)
	require.NoError(t, err)
	fromJSON, err := oid.NewExtensionValue(id)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(asJSON, fromJSON), string(asJSON))
	assert.Equal(t, value, fromJSON, "JSON")
	encoded, err = fromJSON.MarshalDER()
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(der), hex.EncodeToString(encoded), "DER from JSON")

	return asYAML
}

// The extensions OpenSSL wrote decode into the golden YAML and encode back
// to the same bytes; the golden YAML, read as a profile would be, encodes
// to the bytes of OpenSSL.
func TestOpenSSLExtensions(t *testing.T) {
	t.Parallel()

	extensions := certificateExtensions(t, opensslCert)

	var decoded []goldenExtension[oid.ExtensionValue]
	for _, ext := range extensions {
		checkRoundTrip(t, ext.Id, ext.Value)
		value, err := oid.DecodeExtension(ext.Id, ext.Value)
		require.NoError(t, err)
		decoded = append(decoded, goldenExtension[oid.ExtensionValue]{
			ID:      ext.Id.String(),
			Name:    oid.Name(ext.Id),
			Content: value,
		})
	}
	actual := marshalYAML(t, decoded)
	if *update {
		require.NoError(t, os.WriteFile(opensslGolden, actual, goldenMode))
	}

	golden, err := os.ReadFile(opensslGolden)
	require.NoError(t, err)
	assert.Equal(t, string(golden), string(actual))

	var profile []goldenExtension[yaml.Node]
	require.NoError(t, yaml.Unmarshal(golden, &profile))
	require.Len(t, profile, len(extensions))
	for i, entry := range profile {
		// the name selects the extension, as in a certificate profile
		id, err := oid.Parse(entry.Name)
		require.NoError(t, err)
		assert.Equal(t, extensions[i].Id, id)

		value, err := oid.NewExtensionValue(id)
		require.NoError(t, err)
		require.NoError(t, entry.Content.Decode(value), entry.Name)
		der, err := value.MarshalDER()
		require.NoError(t, err, entry.Name)
		assert.Equal(t, hex.EncodeToString(extensions[i].Value), hex.EncodeToString(der), entry.Name)
	}
}

// vectors are extension values OpenSSL has no configuration for. The STIR
// values follow the modules of RFC 8226 and RFC 9118, and the SCT list is
// the one of a public certificate.
var vectors = []struct {
	name string
	id   asn1.ObjectIdentifier
	der  string
	yaml string
}{
	{
		name: "tn auth list of a SHAKEN certificate",
		id:   oid.ExtensionTNAuthList,
		der:  "3008a006160439363948",
		yaml: "- spc: 969H\n",
	},
	{
		name: "tn auth list with every entry type",
		id:   oid.ExtensionTNAuthList,
		der:  "302ba006160431323334a1123010160b3132303235353530313030020164a20d160b3132303235353530313939",
		yaml: `- spc: "1234"
- range:
    start: "12025550100"
    count: 100
- one: "12025550199"
`,
	},
	{
		name: "jwt claim constraints",
		id:   oid.ExtensionJWTClaimConstraints,
		der:  "3028a00c300a1603726364160363726ea118301630141606617474657374300a0c032241220c03224222",
		yaml: `must_include:
  - rcd
  - crn
permitted_values:
  - claim: attest
    values:
      - '"A"'
      - '"B"'
`,
	},
	{
		name: "enhanced jwt claim constraints",
		id:   oid.ExtensionEnhancedJWTClaimConstraints,
		der:  "3027a00730051603726364a1133011300f160661747465737430050c03224122a20730051603646976",
		yaml: `must_include:
  - rcd
permitted_values:
  - claim: attest
    values:
      - '"A"'
must_exclude:
  - div
`,
	},
	{
		name: "enhanced jwt claim constraints with exclusions only",
		id:   oid.ExtensionEnhancedJWTClaimConstraints,
		der:  "3009a20730051603646976",
		yaml: "must_exclude:\n  - div\n",
	},
	{
		name: "sct list of a public certificate",
		id:   oid.ExtensionSCTList,
		der: "0481fb00f90077004c63dc98e59c1dab88f61e8a3ddeae8fab44a3377b5f9b94c3fba19cfcc1be26000001a1e589afd0" +
			"00000403004830460221008097eab1686ff31df03a359774ff0f8687534b29ee6eaa9022070e4be5225f19022100e5246d" +
			"9c0f6050ee08361b0497a043bfc313ebc687ef9fdac995029af974f9c9007e00a2810018734e176e1d47e09540f381ba54" +
			"6697cd63a84350716eb8094edaf10d000001a1e589b09500080000050047af4c9d040300473045022100862a12ba759815" +
			"62cf00f2fbfea3064cfe1f3c75692a4f088dd53e151d2fae5702207b00eda1d78e97deec8ef1126f3495fa0e24610d81aa" +
			"13365bce2bf4a7b55e0a",
		yaml: `- version: 1
  log_id: TGPcmOWcHauI9h6KPd6uj6tEozd7X5uUw/uhnPzBviY=
  timestamp: 2026-11-16T18:06:08.336Z
  algorithm: ecdsa-sha256
  signature: MEYCIQCAl+qxaG/zHfA6NZd0/w+Gh1NLKe5uqpAiBw5L5SJfGQIhAOUkbZwPYFDuCDYbBJegQ7/DE+vGh++f2smVApr5dPnJ
- version: 1
  log_id: ooEAGHNOF24dR+CVQPOBulRml81jqENQcW64CU7a8Q0=
  timestamp: 2026-11-16T18:06:08.533Z
  extensions: 0000050047af4c9d
  algorithm: ecdsa-sha256
  signature: MEUCIQCGKhK6dZgVYs8A8vv+owZM/h88dWkqTwiN1T4VHS+uVwIgewDtodeOl97sjvESbzSV+g4kYQ2BqhM2W84r9Ke1Xgo=
`,
	},
	{
		name: "sct with an algorithm that has no name",
		id:   oid.ExtensionSCTList,
		der: "0435" + "0033" + "0031" + "00" +
			"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
			"0000000000000001" + "0000" + "0907" + "0002abcd",
		yaml: `- version: 1
  log_id: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
  timestamp: 1970-01-01T00:00:00.001Z
  algorithm: 7-9
  signature: q80=
`,
	},
	{
		name: "acme identifier",
		id:   oid.ExtensionACMEIdentifier,
		der:  "0420" + "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		yaml: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n",
	},
	{
		name: "ct poison",
		id:   oid.ExtensionCTPoison,
		der:  "0500",
		yaml: "{}\n",
	},
	{
		name: "no revocation available",
		id:   oid.ExtensionNoRevAvail,
		der:  "0500",
		yaml: "{}\n",
	},
	{
		name: "ms ntds ca security",
		id:   oid.ExtensionMSNTDSCASecurity,
		der:  "3017a015060a2b060104018237190201a0070405532d312d35",
		yaml: `- other:
    type: ms object sid
    value: 0405532d312d35
`,
	},
	{
		name: "key usage with a bit in the second byte",
		id:   oid.ExtensionKeyUsage,
		der:  "0303078080",
		yaml: "- signing\n- decipher only\n",
	},
	{
		name: "basic constraints of an end entity",
		id:   oid.ExtensionBasicConstraints,
		der:  "3000",
		yaml: "is_ca: false\n",
	},
	{
		name: "authority key identifier with a key id only",
		id:   oid.ExtensionAuthorityKeyID,
		der:  "30068004deadbeef",
		yaml: "key_id: deadbeef\n",
	},
	{
		name: "tls feature without a name",
		id:   oid.ExtensionTLSFeature,
		der:  "300602010502012a",
		yaml: "- status_request\n- \"42\"\n",
	},
	{
		name: "negative integer",
		id:   oid.ExtensionMSCAVersion,
		der:  "0201ff",
		yaml: "-1\n",
	},
	{
		name: "name constraints with excluded subtrees only",
		id:   oid.ExtensionNameConstraints,
		der:  "300fa10d300b8209" + hex.EncodeToString([]byte(".bad.test")),
		yaml: "excluded:\n  - dns: .bad.test\n",
	},
	{
		name: "ms certificate template without versions",
		id:   oid.ExtensionMSCertificateTemplate,
		der:  "300506032a0304",
		yaml: "template_id: 1.2.3.4\n",
	},
}

func TestExtensionVectors(t *testing.T) {
	t.Parallel()

	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			der, err := hex.DecodeString(tc.der)
			require.NoError(t, err)
			asYAML := checkRoundTrip(t, tc.id, der)
			assert.Equal(t, tc.yaml, string(asYAML))
		})
	}
}

// testArcs are the arcs the tests and the examples of this package
// register their own extensions under.
var testArcs = []asn1.ObjectIdentifier{
	{1, 3, 9999},
	{1, 3, 6, 1, 4, 1, 99999},
}

// registeredByTests reports whether the identifier is under a test arc.
func registeredByTests(id asn1.ObjectIdentifier) bool {
	for _, arc := range testArcs {
		if len(id) > len(arc) && id[:len(arc)].Equal(arc) {
			return true
		}
	}
	return false
}

// Every extension with a type has a test vector.
func TestExtensionVectorsCoverTypes(t *testing.T) {
	t.Parallel()

	covered := map[string]bool{}
	for _, ext := range certificateExtensions(t, opensslCert) {
		covered[ext.Id.String()] = true
	}
	for _, tc := range vectors {
		covered[tc.id.String()] = true
	}
	for _, info := range oid.Extensions() {
		if info.New == nil || registeredByTests(info.ID) {
			// named only, or not built in
			continue
		}
		assert.True(t, covered[info.ID.String()], "no vector for %s (%s)", info.Name, info.ID)
	}
}

// crypto/x509 encodes the extensions of a template the way this package
// does.
func TestX509Extensions(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	spiffe, err := url.Parse("spiffe://example.com/workload")
	require.NoError(t, err)
	_, ipv4Range, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)
	_, ipv6Range, err := net.ParseCIDR("2001:db8::/32")
	require.NoError(t, err)
	policy, err := x509.OIDFromInts([]uint64{2, 23, 140, 1, 2, 1})
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "[TEST] x509 extensions",
		},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign |
			x509.KeyUsageDigitalSignature | x509.KeyUsageDecipherOnly,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
			x509.ExtKeyUsageOCSPSigning,
		},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{
			{1, 3, 6, 1, 4, 1, 311, 20, 2, 2},
			{1, 2, 3, 4, 5},
		},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          []byte{1, 2, 3, 4},
		DNSNames:              []string{"example.com", "*.example.com"},
		EmailAddresses:        []string{"admin@example.com"},
		IPAddresses:           []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")},
		URIs:                  []*url.URL{spiffe},
		OCSPServer:            []string{"http://ocsp.example.com"},
		IssuingCertificateURL: []string{"http://ca.example.com/ca.crt"},
		CRLDistributionPoints: []string{"http://crl.example.com/ca.crl"},
		PermittedDNSDomains:   []string{"example.com"},
		ExcludedDNSDomains:    []string{"bad.example.com"},
		PermittedIPRanges:     []*net.IPNet{ipv4Range, ipv6Range},
		PermittedURIDomains:   []string{".example.com"},
		ExcludedEmailAddresses: []string{
			"user@example.org",
			".example.org",
		},
		Policies: []x509.OID{policy},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	expected := map[string]string{
		oid.ExtensionKeyUsage.String():         "- signing\n- cert sign\n- crl sign\n- decipher only\n",
		oid.ExtensionExtendedKeyUsage.String(): "- server auth\n- client auth\n- ocsp signing\n- microsoft smartcard logon\n- 1.2.3.4.5\n",
		oid.ExtensionBasicConstraints.String(): "is_ca: true\nmax_path_len: 0\n",
		oid.ExtensionSubjectKeyID.String():     "\"01020304\"\n",
		oid.ExtensionSubjectAltName.String(): `- dns: example.com
- dns: '*.example.com'
- email: admin@example.com
- ip: 192.0.2.1
- ip: 2001:db8::1
- uri: spiffe://example.com/workload
`,
		oid.ExtensionAuthorityInfoAccess.String(): `- method: ocsp
  location:
    uri: http://ocsp.example.com
- method: ca issuers
  location:
    uri: http://ca.example.com/ca.crt
`,
		oid.ExtensionCRLDistributionPoints.String(): "- full_name:\n    - uri: http://crl.example.com/ca.crl\n",
		oid.ExtensionCertificatePolicies.String():   "- oid: 2.23.140.1.2.1\n",
		oid.ExtensionNameConstraints.String(): `permitted:
  - dns: example.com
  - ip: 10.0.0.0/8
  - ip: 2001:db8::/32
  - uri: .example.com
excluded:
  - dns: bad.example.com
  - email: user@example.org
  - email: .example.org
`,
	}
	require.Len(t, cert.Extensions, len(expected))
	for _, ext := range cert.Extensions {
		asYAML := checkRoundTrip(t, ext.Id, ext.Value)
		assert.Equal(t, expected[ext.Id.String()], string(asYAML), oid.Name(ext.Id))
	}
}
