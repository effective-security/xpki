package csr_test

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"testing"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// strictYAML decodes as a loader that rejects unknown keys does.
func strictYAML(text string, out any) error {
	decoder := yaml.NewDecoder(bytes.NewReader([]byte(text)))
	decoder.KnownFields(true)
	return decoder.Decode(out)
}

// extensionCases are extensions in the syntax of a profile, with the DER
// they encode to.
var extensionCases = []struct {
	name     string
	yaml     string
	json     string
	id       asn1.ObjectIdentifier
	critical bool
	der      string
}{
	{
		name: "typed content, the extension by name",
		yaml: `
id: tn auth list
content:
  - spc: "1234"
  - range:
      start: "12025550100"
      count: 100
`,
		json: `{"id":"TN Auth List","content":[{"spc":"1234"},{"range":{"start":"12025550100","count":100}}]}`,
		id:   oid.ExtensionTNAuthList,
		der:  "301ca006160431323334a1123010160b3132303235353530313030020164",
	},
	{
		name: "typed content, the extension by dotted decimals",
		yaml: `
id: 2.5.29.15
critical: true
content: [cert sign, crl sign]
`,
		json:     `{"id":"2.5.29.15","critical":true,"content":["cert sign","crl sign"]}`,
		id:       oid.ExtensionKeyUsage,
		critical: true,
		der:      "03020106",
	},
	{
		name: "content of a mapping",
		yaml: `
id: basicConstraints
critical: true
content:
  is_ca: true
  max_path_len: 0
`,
		json:     `{"id":"basicConstraints","critical":true,"content":{"is_ca":true,"max_path_len":0}}`,
		id:       oid.ExtensionBasicConstraints,
		critical: true,
		der:      "30060101ff020100",
	},
	{
		name: "content of a scalar",
		yaml: `
id: subject key identifier
content: "01020304"
`,
		json: `{"id":"subject key identifier","content":"01020304"}`,
		id:   oid.ExtensionSubjectKeyID,
		der:  "040401020304",
	},
	{
		name: "content without fields",
		yaml: `
id: ocsp no check
content: {}
`,
		json: `{"id":"ocsp no check","content":{}}`,
		id:   oid.OCSPNoCheck,
		der:  "0500",
	},
	{
		name: "a distribution point with a CRL issuer",
		yaml: `
id: crl distribution points
content:
  - full_name:
      - uri: http://crl.example.com/ca.crl
    crl_issuer:
      - dirname: CN=CRL Issuer,O=Example,C=US
`,
		json: `{"id":"crl distribution points","content":[{"full_name":[{"uri":"http://crl.example.com/ca.crl"}],` +
			`"crl_issuer":[{"dirname":"CN=CRL Issuer,O=Example,C=US"}]}]}`,
		id: oid.ExtensionCRLDistributionPoints,
		der: "305f305da021a01f861d687474703a2f2f63726c2e6578616d706c652e636f6d2f63612e63726c" +
			"a238a4363034310b3009060355040613025553" + "3110300e060355040a0c074578616d706c65" +
			"3113301106035504030c0a43524c20497373756572",
	},
	{
		name: "raw value in hex",
		yaml: `
id: 1.2.3.4
critical: true
value: hex:0500
`,
		json:     `{"id":"1.2.3.4","critical":true,"value":"hex:0500"}`,
		id:       asn1.ObjectIdentifier{1, 2, 3, 4},
		critical: true,
		der:      "0500",
	},
	{
		name: "raw value of a registered extension",
		yaml: `
id: key usage
value: base64:AwIBBg==
`,
		json: `{"id":"key usage","value":"base64:AwIBBg=="}`,
		id:   oid.ExtensionKeyUsage,
		der:  "03020106",
	},
	{
		name: "content that is null is no content: the value counts",
		yaml: `
id: 1.2.3.4
value: "0500"
content: null
`,
		json: `{"id":"1.2.3.4","value":"0500","content":null}`,
		id:   asn1.ObjectIdentifier{1, 2, 3, 4},
		der:  "0500",
	},
}

func TestX509ExtensionDecode(t *testing.T) {
	t.Parallel()

	for _, tc := range extensionCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var fromYAML, fromStrictYAML, fromJSON csr.X509Extension
			require.NoError(t, yaml.Unmarshal([]byte(tc.yaml), &fromYAML))
			require.NoError(t, strictYAML(tc.yaml, &fromStrictYAML))
			require.NoError(t, json.Unmarshal([]byte(tc.json), &fromJSON))
			assert.Equal(t, fromYAML, fromStrictYAML)
			assert.Equal(t, fromYAML, fromJSON)

			assert.Equal(t, csr.OID(tc.id), fromYAML.ID)
			assert.Equal(t, tc.critical, fromYAML.Critical)
			der, err := fromYAML.GetValue()
			require.NoError(t, err)
			assert.Equal(t, tc.der, hex.EncodeToString(der))

			// written and read again, it is the same extension
			asYAML, err := yaml.Marshal(fromYAML)
			require.NoError(t, err)
			var again csr.X509Extension
			require.NoError(t, strictYAML(string(asYAML), &again), string(asYAML))
			assert.Equal(t, fromYAML, again)

			asJSON, err := json.Marshal(fromYAML)
			require.NoError(t, err)
			again = csr.X509Extension{}
			require.NoError(t, json.Unmarshal(asJSON, &again), string(asJSON))
			assert.Equal(t, fromYAML, again)
		})
	}
}

func TestX509ExtensionDecodeRejects(t *testing.T) {
	t.Parallel()

	tcases := []struct {
		name string
		yaml string
		json string
		err  string
	}{
		{
			name: "value and content",
			yaml: "{id: key usage, value: hex:03020106, content: [cert sign]}",
			json: `{"id":"key usage","value":"hex:03020106","content":["cert sign"]}`,
			err:  "extension 2.5.29.15: value and content are exclusive",
		},
		{
			name: "content of an extension that is not registered",
			yaml: "{id: 1.2.3.4, content: {a: b}}",
			json: `{"id":"1.2.3.4","content":{"a":"b"}}`,
			err:  "extension 1.2.3.4: content needs a registered extension type, use value: extension 1.2.3.4 has no type: not registered",
		},
		{
			name: "content of an extension that has a name only",
			yaml: "{id: crl number, content: 5}",
			json: `{"id":"crl number","content":5}`,
			err:  "extension 2.5.29.20: content needs a registered extension type, use value",
		},
		{
			name: "content of another shape",
			yaml: "{id: key usage, content: {cert_sign: true}}",
			json: `{"id":"key usage","content":{"cert_sign":true}}`,
			err:  "extension 2.5.29.15: invalid content",
		},
		{
			name: "content with an unknown name",
			yaml: "{id: key usage, content: [sealing]}",
			json: `{"id":"key usage","content":["sealing"]}`,
			err:  `unknown key usage: "sealing"`,
		},
		{
			name: "unknown field of the content",
			yaml: "{id: basic constraints, content: {is_ca: true, path: 1}}",
			json: `{"id":"basic constraints","content":{"is_ca":true,"path":1}}`,
			err:  "extension 2.5.29.19: invalid content",
		},
		{
			name: "identifier that is not registered",
			yaml: "{id: no such extension, value: hex:0500}",
			json: `{"id":"no such extension","value":"hex:0500"}`,
			err:  "no such extension",
		},
		{
			name: "identifier that is not a string",
			yaml: "{id: [1, 2], value: hex:0500}",
			json: `{"id":12,"value":"hex:0500"}`,
			err:  "",
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ext := csr.X509Extension{
				ID: csr.OID{1, 1},
			}
			err := strictYAML(tc.yaml, &ext)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.err)
			assert.Equal(t, csr.OID{1, 1}, ext.ID, "an error leaves the extension unchanged")

			err = json.Unmarshal([]byte(tc.json), &ext)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.err)
			assert.Equal(t, csr.OID{1, 1}, ext.ID, "an error leaves the extension unchanged")
		})
	}

	// a decoder that is not strict ignores an unknown field of the content
	var ext csr.X509Extension
	require.NoError(t, yaml.Unmarshal([]byte("{id: basic constraints, content: {is_ca: true, path: 1}}"), &ext))
	assert.Equal(t, &oid.BasicConstraints{IsCA: true}, ext.Content)

	// an unknown key of the extension is rejected by a strict decoder only
	err := strictYAML("{id: key usage, value: hex:03020106, comment: x}", &ext)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field comment not found")
	err = strictYAML("{id: key usage, content: [cert sign], comment: x}", &ext)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "field comment not found")
}

// ownExtension is a value of an extension the registry does not know.
type ownExtension struct {
	der []byte
}

func (o *ownExtension) MarshalDER() ([]byte, error) {
	return o.der, nil
}

func (o *ownExtension) UnmarshalDER(der []byte) error {
	o.der = der
	return nil
}

func TestNewExtension(t *testing.T) {
	t.Parallel()

	ext := csr.NewExtension(oid.ExtensionTNAuthList, false, &oid.TNAuthList{
		{SPC: "969H"},
	})
	assert.Equal(t, csr.OID(oid.ExtensionTNAuthList), ext.ID)
	assert.False(t, ext.Critical)
	assert.Empty(t, ext.Value)
	der, err := ext.GetValue()
	require.NoError(t, err)
	assert.Equal(t, "3008a006160439363948", hex.EncodeToString(der))

	asJSON, err := json.Marshal(ext)
	require.NoError(t, err)
	assert.JSONEq(t, `{"id":"1.3.6.1.5.5.7.1.26","critical":false,"content":[{"spc":"969H"}]}`, string(asJSON))

	asYAML, err := yaml.Marshal(ext)
	require.NoError(t, err)
	assert.Equal(t, "id: 1.3.6.1.5.5.7.1.26\ncritical: false\ncontent:\n    - spc: 969H\n", string(asYAML))

	// a raw value has no content key
	raw := csr.X509Extension{
		ID:       csr.OID{1, 2, 3, 4},
		Critical: true,
		Value:    "hex:0500",
	}
	asJSON, err = json.Marshal(raw)
	require.NoError(t, err)
	assert.JSONEq(t, `{"id":"1.2.3.4","critical":true,"value":"hex:0500"}`, string(asJSON))
	asYAML, err = yaml.Marshal(raw)
	require.NoError(t, err)
	assert.Equal(t, "id: 1.2.3.4\ncritical: true\nvalue: hex:0500\n", string(asYAML))

	// a value that does not encode
	ext = csr.NewExtension(oid.ExtensionKeyUsage, true, new(oid.KeyUsageBits))
	_, err = ext.GetValue()
	assert.EqualError(t, err, "extension 2.5.29.15: key usage: no usages")

	// content of another extension
	ext = csr.NewExtension(oid.ExtensionKeyUsage, true, new(oid.Null))
	_, err = ext.GetValue()
	assert.EqualError(t, err, "extension 2.5.29.15: content is *oid.Null, expected *oid.KeyUsageBits")

	// a nil value of the right type
	ext = csr.NewExtension(oid.ExtensionTNAuthList, false, (*oid.TNAuthList)(nil))
	_, err = ext.GetValue()
	assert.EqualError(t, err, "extension 1.3.6.1.5.5.7.1.26: content is a nil *oid.TNAuthList")

	// neither form of the value
	ext = csr.X509Extension{
		ID: csr.OID(oid.OCSPNoCheck),
	}
	_, err = ext.GetValue()
	assert.EqualError(t, err, "extension 1.3.6.1.5.5.7.48.1.5: value or content is required")

	// both forms of the value
	ext = csr.NewExtension(oid.OCSPNoCheck, false, new(oid.Null))
	ext.Value = "hex:0500"
	_, err = ext.GetValue()
	assert.EqualError(t, err, "extension 1.3.6.1.5.5.7.48.1.5: value and content are exclusive")

	// the caller's own type, for an extension without a registered one
	ext = csr.NewExtension(asn1.ObjectIdentifier{1, 2, 3, 4}, false, &ownExtension{der: []byte{0x05, 0x00}})
	der, err = ext.GetValue()
	require.NoError(t, err)
	assert.Equal(t, []byte{0x05, 0x00}, der)
}

// An identifier is written as dotted decimals, or as a registered name.
func TestOIDNames(t *testing.T) {
	t.Parallel()

	type profile struct {
		Allowed []csr.OID `json:"allowed_extensions" yaml:"allowed_extensions"`
	}
	expected := profile{
		Allowed: []csr.OID{
			csr.OID(oid.ExtensionTNAuthList),
			csr.OID(oid.ExtensionSubjectAltName),
			{1, 2, 3, 4},
		},
	}

	var fromYAML, fromJSON profile
	require.NoError(t, strictYAML("allowed_extensions: [tn auth list, subjectAltName, 1.2.3.4]", &fromYAML))
	assert.Equal(t, expected, fromYAML)
	require.NoError(t, json.Unmarshal([]byte(`{"allowed_extensions":["TN Auth List","subject_alt_name","1.2.3.4"]}`), &fromJSON))
	assert.Equal(t, expected, fromJSON)

	// names are not written
	asYAML, err := yaml.Marshal(expected)
	require.NoError(t, err)
	assert.Equal(t, "allowed_extensions:\n    - 1.3.6.1.5.5.7.1.26\n    - 2.5.29.17\n    - 1.2.3.4\n", string(asYAML))
	asJSON, err := json.Marshal(expected)
	require.NoError(t, err)
	assert.JSONEq(t, `{"allowed_extensions":["1.3.6.1.5.5.7.1.26","2.5.29.17","1.2.3.4"]}`, string(asJSON))

	for _, invalid := range []string{"no such name", "1.x", ""} {
		err = strictYAML("allowed_extensions: ['"+invalid+"']", &fromYAML)
		require.Error(t, err, invalid)
		err = json.Unmarshal([]byte(`{"allowed_extensions":["`+invalid+`"]}`), &fromJSON)
		require.Error(t, err, invalid)
	}

	// the parser of dotted decimals takes no names
	_, err = csr.ParseObjectIdentifier("tn auth list")
	require.Error(t, err)
}

// shakenRequestProfile is the request profile sample with typed extensions.
const shakenRequestProfile = "../authority/testdata/csrprofiles/shaken_sp.yaml"

// A request profile with the content of an extension gives a request that
// has the extension.
func TestRequestProfileTypedExtensions(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(shakenRequestProfile)
	require.NoError(t, err)
	// as hsm-tool reads a request profile
	provider := csr.NewProvider(inmemcrypto.NewProvider())
	req := csr.CertificateRequest{
		KeyRequest: provider.NewKeyRequest("shaken", "ECDSA", 256, csr.SigningKey),
	}
	require.NoError(t, yaml.Unmarshal(raw, &req))
	require.Len(t, req.Extensions, 1)
	assert.Equal(t, &oid.TNAuthList{
		{SPC: "1234"},
	}, req.Extensions[0].Content)

	csrPEM, _, _, err := provider.GenerateKeyAndRequest(t.Context(), &req)
	require.NoError(t, err)

	block, _ := pem.Decode(csrPEM)
	require.NotNil(t, block)
	parsed, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	ext := certutil.FindExtension(parsed.Extensions, oid.ExtensionTNAuthList)
	require.NotNil(t, ext)
	assert.False(t, ext.Critical)
	assert.Equal(t, "3008a006160431323334", hex.EncodeToString(ext.Value))

	// content that does not encode fails the request
	req.Extensions[0].Content = &oid.TNAuthList{}
	_, _, _, err = provider.GenerateKeyAndRequest(t.Context(), &req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "extension 1.3.6.1.5.5.7.1.26: tn auth list: no entries")
}
