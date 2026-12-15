package csr_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// profileDefaults is the request a caller prepares before it decodes a
// profile, as hsm-tool does: the key label of its flag and a P-256 key.
func profileDefaults() csr.CertificateRequest {
	return csr.CertificateRequest{
		KeyRequest: csr.NewKeyRequest(nil, "flag-label", "ECDSA", 256, csr.SigningKey),
	}
}

func TestDecodeProfile(t *testing.T) {
	t.Parallel()

	const (
		yamlProfile = `common_name: Test CA
names:
  - c: US
    st: WA
    l: Seattle
    o: Example
    ou: PKI
key:
  algo: rsa
  size: 3072
san:
  - ca.example.com
extensions:
  - id: basic constraints
    critical: true
    content: {is_ca: true, max_path_len: 1}
`
		jsonProfile = `{
  "common_name": "Test CA",
  "names": [{"c": "US", "st": "WA", "l": "Seattle", "o": "Example", "ou": "PKI"}],
  "key": {"algo": "rsa", "size": 3072},
  "san": ["ca.example.com"],
  "extensions": [
    {"id": "basic constraints", "critical": true, "content": {"is_ca": true, "max_path_len": 1}}
  ]
}`
		tomlProfile = `common_name = "Test CA"
san = ["ca.example.com"]

[[names]]
c = "US"
st = "WA"
l = "Seattle"
o = "Example"
ou = "PKI"

[key]
algo = "rsa"
size = 3072

[[extensions]]
id = "basic constraints"
critical = true
content = {is_ca = true, max_path_len = 1}
`
	)
	check := func(t *testing.T, req *csr.CertificateRequest) {
		t.Helper()
		assert.Equal(t, "Test CA", req.CommonName)
		assert.Equal(t, []csr.X509Name{
			{
				Country:            "US",
				Province:           "WA",
				Locality:           "Seattle",
				Organization:       "Example",
				OrganizationalUnit: "PKI",
			},
		}, req.Names)
		assert.Equal(t, []string{"ca.example.com"}, req.SAN)
		require.NotNil(t, req.KeyRequest)
		assert.Equal(t, "flag-label", req.KeyRequest.Label(), "a default the profile does not set is kept")
		assert.Equal(t, "rsa", req.KeyRequest.Algo())
		assert.Equal(t, 3072, req.KeyRequest.Size())
		assert.Equal(t, int(csr.SigningKey), req.KeyRequest.Purpose())
		require.Len(t, req.Extensions, 1)
		assert.True(t, req.Extensions[0].Critical)
		pathLen := 1
		assert.Equal(t, &oid.BasicConstraints{IsCA: true, MaxPathLen: &pathLen}, req.Extensions[0].Content)
	}

	for _, tc := range []struct {
		name string
		data string
	}{
		{"profile.yaml", yamlProfile},
		{"profile.yml", yamlProfile},
		{"profile", yamlProfile},
		// a stream that ends with an empty document
		{"profile.yaml", yamlProfile + "---\n"},
		{"profile.yaml", yamlProfile + "---\n# nothing else\n"},
		{"profile.json", jsonProfile},
		{"profile.json", jsonProfile + "\n\n"},
		{"profile.JSON", jsonProfile},
		{"profile.toml", tomlProfile},
	} {
		req := profileDefaults()
		require.NoError(t, csr.DecodeProfile(tc.name, []byte(tc.data), &req), tc.name)
		check(t, &req)
	}

	// the extensions of the caller are kept when the profile has none
	req := profileDefaults()
	req.Extensions = []csr.X509Extension{{ID: csr.OID{1, 2, 3}, Value: "hex:0500"}}
	require.NoError(t, csr.DecodeProfile("p.json", []byte(`{"common_name": "x"}`), &req))
	assert.Len(t, req.Extensions, 1)
	require.NoError(t, csr.DecodeProfile("p.toml", []byte(`common_name = "x"`), &req))
	assert.Len(t, req.Extensions, 1)
	require.NoError(t, csr.DecodeProfile("p.yaml", []byte(`common_name: x`), &req))
	assert.Len(t, req.Extensions, 1)
}

// TestDecodeProfile_ExtensionDefaults checks that an omitted extensions key
// keeps the extensions the caller set, and that null and an empty list
// clear them, in JSON as in YAML.
func TestDecodeProfile_ExtensionDefaults(t *testing.T) {
	t.Parallel()
	defaults := []csr.X509Extension{
		csr.NewExtension(oid.ExtensionBasicConstraints, true, &oid.BasicConstraints{IsCA: true}),
	}
	for _, tc := range []struct {
		name, data string
		want       []csr.X509Extension
	}{
		{name: "p.json", data: `{"common_name": "x"}`, want: defaults},
		{name: "p.json", data: `{"common_name": "x", "extensions": null}`, want: nil},
		{name: "p.json", data: `{"common_name": "x", "extensions": []}`, want: []csr.X509Extension{}},
		{name: "p.yaml", data: "common_name: x\n", want: defaults},
		{name: "p.yaml", data: "common_name: x\nextensions: null\n", want: nil},
		{name: "p.yaml", data: "common_name: x\nextensions: []\n", want: []csr.X509Extension{}},
	} {
		req := profileDefaults()
		req.Extensions = defaults
		require.NoError(t, csr.DecodeProfile(tc.name, []byte(tc.data), &req), tc.data)
		assert.Equal(t, "x", req.CommonName, tc.data)
		assert.Equal(t, tc.want, req.Extensions, tc.data)
	}
}

func TestDecodeProfile_Errors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		desc string
		name string
		data string
		err  string
	}{
		{
			desc: "uppercase subject key",
			name: "p.yaml",
			data: "common_name: Root\nnames:\n  - C: US\n    O: Example\n",
			err:  "yaml: unmarshal errors:\n  line 3: field C not found in type csr.X509Name\n  line 4: field O not found in type csr.X509Name",
		},
		{
			desc: "unknown top-level key",
			name: "p.yaml",
			data: "common_name: Root\nsubject: x\n",
			err:  "yaml: unmarshal errors:\n  line 2: field subject not found in type csr.CertificateRequest",
		},
		{
			desc: "unknown key of the key request",
			name: "p.yaml",
			data: "key:\n  algo: ecdsa\n  curve: P-256\n",
			err:  "yaml: unmarshal errors:\n  line 3: field curve not found in type csr.KeyRequest",
		},
		{
			desc: "unknown key of an extension",
			name: "p.yaml",
			data: "extensions:\n  - id: 1.2.3\n    value: hex:0500\n    criticl: true\n",
			err:  "yaml: unmarshal errors:\n  line 4: field criticl not found in type csr.yamlExtension",
		},
		{
			desc: "unknown key of typed content",
			name: "p.yaml",
			data: "extensions:\n  - id: basic constraints\n    content: {is_ca: true, bogus: 1}\n",
			err:  "extension 2.5.29.19: invalid content: yaml: unmarshal errors:\n  line 3: field bogus not found in type oid.BasicConstraints",
		},
		{
			desc: "second document",
			name: "p.yaml",
			data: "common_name: a\n---\ncommon_name: b\n",
			err:  "line 3: a CSR profile has one YAML document",
		},
		{
			desc: "empty YAML",
			name: "p.yaml",
			data: "# nothing\n",
			err:  "empty CSR profile",
		},
		{
			desc: "invalid YAML",
			name: "p.yaml",
			data: "common_name: [\n",
			err:  "yaml: line 1: did not find expected node content",
		},
		{
			desc: "uppercase TOML subject key",
			name: "p.toml",
			data: "common_name = 'Root'\n[[names]]\nC = 'US'\n",
			err:  "unmarshal errors:\n  field C not found in type csr.X509Name",
		},
		{
			desc: "unknown key of a TOML extension",
			name: "p.toml",
			data: "[[extensions]]\nid = '1.2.3'\nvalue = 'hex:0500'\ncriticl = true\n",
			err:  "unmarshal errors:\n  field criticl not found in type csr.yamlExtension",
		},
		{
			desc: "unknown key of TOML typed content",
			name: "p.toml",
			data: "[[extensions]]\nid = 'basic constraints'\ncontent = {is_ca = true, bogus = 1}\n",
			err:  "extension 2.5.29.19: invalid content: unmarshal errors:\n  field bogus not found in type oid.BasicConstraints",
		},
		{
			desc: "empty TOML",
			name: "p.toml",
			data: "# nothing\n",
			err:  "empty CSR profile",
		},
		{
			desc: "unknown JSON key",
			name: "p.json",
			data: `{"common_name": "Root", "subject": "x"}`,
			err:  `json: unknown field "subject"`,
		},
		{
			desc: "unknown key of JSON names",
			name: "p.json",
			data: `{"names": [{"country": "US"}]}`,
			err:  `json: unknown field "country"`,
		},
		{
			desc: "unknown key of a JSON extension",
			name: "p.json",
			data: `{"extensions": [{"id": "1.2.3", "value": "hex:0500", "criticl": true}]}`,
			err:  `extension 0: json: unknown field "criticl"`,
		},
		{
			desc: "unknown key of JSON typed content",
			name: "p.json",
			data: `{"extensions": [{"id": "basic constraints", "content": {"is_ca": true, "bogus": 1}}]}`,
			err:  `extension 0: extension 2.5.29.19: invalid content: json: unknown field "bogus"`,
		},
		{
			desc: "data after the JSON value",
			name: "p.json",
			data: `{"common_name": "a"} {"common_name": "b"}`,
			err:  "unexpected data after the CSR profile",
		},
		{
			desc: "empty JSON",
			name: "p.json",
			data: " \n",
			err:  "empty CSR profile",
		},
		{
			desc: "YAML read as JSON",
			name: "p.json",
			data: "common_name: Root\n",
			err:  "invalid character 'c' looking for beginning of value",
		},
	} {
		req := profileDefaults()
		err := csr.DecodeProfile(tc.name, []byte(tc.data), &req)
		assert.EqualError(t, err, tc.err, tc.desc)
	}

	// the type in the message of encoding/json depends on the Go version
	req := profileDefaults()
	err := csr.DecodeProfile("p.json", []byte(`{"extensions": {"id": "1.2.3"}}`), &req)
	assert.ErrorContains(t, err, "json: cannot unmarshal object into Go value of type")

	assert.EqualError(t, csr.DecodeProfile("p.yaml", []byte("common_name: x\n"), nil), "nil CSR profile")
}

// TestExpandProfile checks that a profile with variables is the request of the
// profile with their values, in every format.
func TestExpandProfile(t *testing.T) {
	t.Parallel()

	vars := map[string]string{
		"CA_CN":       "Example Root: 1",
		"CA_O":        "Example, Inc.",
		"CA_KEY_SIZE": "384",
		"CA_LEN":      "1",
	}
	lookup := func(name string) (string, bool) {
		val, ok := vars[name]
		return val, ok
	}
	want := profileDefaults()
	require.NoError(t, csr.DecodeProfile("p.yaml", []byte(`common_name: "Example Root: 1"
names:
  - o: Example, Inc.
    ou: "384"
key: {algo: ecdsa, size: 384}
`), &want))

	for name, data := range map[string]string{
		"p.yaml": "common_name: ${CA_CN}\nnames:\n  - o: ${CA_O}\n    ou: ${CA_KEY_SIZE}\nkey:\n  algo: ecdsa\n  size: ${CA_KEY_SIZE}\n",
		"p.json": `{"common_name": "${CA_CN}", "names": [{"o": "${CA_O}", "ou": "${CA_KEY_SIZE}"}], "key": {"algo": "ecdsa", "size": "${CA_KEY_SIZE}"}}`,
		"p.toml": "common_name = '${CA_CN}'\n[[names]]\no = '${CA_O}'\nou = '${CA_KEY_SIZE}'\n[key]\nalgo = 'ecdsa'\nsize = '${CA_KEY_SIZE}'\n",
	} {
		res, err := csr.ExpandProfile(name, []byte(data), lookup)
		require.NoError(t, err, name)
		req := profileDefaults()
		require.NoError(t, csr.DecodeProfile(name, res, &req), string(res))
		assert.Equal(t, want, req, name)
	}

	// the content of a typed extension
	data := "common_name: x\nextensions:\n  - id: basic constraints\n    content: {is_ca: true, max_path_len: \"${CA_LEN}\"}\n"
	res, err := csr.ExpandProfile("p.yaml", []byte(data), lookup)
	require.NoError(t, err)
	assert.Equal(t, strings.ReplaceAll(data, `"${CA_LEN}"`, "1"), string(res))

	_, err = csr.ExpandProfile("p.yaml", []byte("common_name: ${CA_NAME}\n"), lookup)
	assert.EqualError(t, err, "variables are not set: CA_NAME")

	// a value that is not a size is refused where it is used
	res, err = csr.ExpandProfile("p.yaml", []byte("key: {size: '${CA_O}'}\n"), lookup)
	require.NoError(t, err)
	req := profileDefaults()
	assert.ErrorContains(t, csr.DecodeProfile("p.yaml", res, &req), "line 1: cannot unmarshal !!str `Example...` into int")
}

// TestExpandProfile_ExtensionContent checks that a variable in the typed
// content of an extension has the type of its field in JSON, as it has in
// YAML, and that a field of text keeps a text that looks like a number.
func TestExpandProfile_ExtensionContent(t *testing.T) {
	t.Parallel()

	vars := map[string]string{
		"CA_IS_CA": "true",
		"CA_LEN":   "1",
		"SPC":      "1234",
		"FEATURE":  "5",
		"BC":       "basic constraints",
	}
	lookup := func(name string) (string, bool) {
		val, ok := vars[name]
		return val, ok
	}
	maxPathLen := 1
	for _, tc := range []struct {
		json, yaml string
		want       oid.ExtensionValue
	}{
		{
			json: `{"id": "2.5.29.19", "critical": "${CA_IS_CA}", "content": {"is_ca": "${CA_IS_CA}", "max_path_len": "${CA_LEN}"}}`,
			yaml: `{id: 2.5.29.19, critical: "${CA_IS_CA}", content: {is_ca: "${CA_IS_CA}", max_path_len: "${CA_LEN}"}}`,
			want: &oid.BasicConstraints{IsCA: true, MaxPathLen: &maxPathLen},
		},
		{
			// the id after the content, and a variable itself
			json: `{"critical": true, "content": {"is_ca": "${CA_IS_CA}", "max_path_len": "${CA_LEN}"}, "id": "${BC}"}`,
			yaml: `{critical: true, content: {is_ca: "${CA_IS_CA}", max_path_len: "${CA_LEN}"}, id: "${BC}"}`,
			want: &oid.BasicConstraints{IsCA: true, MaxPathLen: &maxPathLen},
		},
		{
			json: `{"id": "tn auth list", "critical": true, "content": [{"spc": "${SPC}"}]}`,
			yaml: `{id: tn auth list, critical: true, content: [{spc: "${SPC}"}]}`,
			want: &oid.TNAuthList{{SPC: "1234"}},
		},
		{
			json: `{"id": "tls feature", "critical": true, "content": ["${FEATURE}"]}`,
			yaml: `{id: tls feature, critical: true, content: ["${FEATURE}"]}`,
			want: &oid.TLSFeatures{5},
		},
	} {
		for name, data := range map[string]string{
			"p.json": `{"common_name": "x", "extensions": [` + tc.json + `]}`,
			"p.yaml": "common_name: x\nextensions: [" + tc.yaml + "]\n",
		} {
			res, err := csr.ExpandProfile(name, []byte(data), lookup)
			require.NoError(t, err, data)
			var req csr.CertificateRequest
			require.NoError(t, csr.DecodeProfile(name, res, &req), string(res))
			require.Len(t, req.Extensions, 1)
			assert.True(t, req.Extensions[0].Critical)
			assert.Equal(t, tc.want, req.Extensions[0].Content, string(res))
		}
	}

	// without a type for the content the error is the one of the id
	for id, want := range map[string]string{
		`"1.2.3"`:      "content needs a registered extension type",
		`"bogus"`:      `invalid OID: "bogus"`,
		`5`:            "OID JSON string not wrapped in quotes: 5",
		`"${NOT_SET}"`: "",
	} {
		res, err := csr.ExpandProfile("p.json", []byte(`{"extensions": [{"id": `+id+`, "content": {"is_ca": "${CA_IS_CA}"}}]}`), lookup)
		if want == "" {
			assert.EqualError(t, err, "variables are not set: NOT_SET")
			continue
		}
		require.NoError(t, err, id)
		var req csr.CertificateRequest
		assert.ErrorContains(t, csr.DecodeProfile("p.json", res, &req), want)
	}
}

// TestDecodeProfile_Fixtures decodes the CSR profiles of the module strictly:
// the tests of hsm-tool and authority use them.
func TestDecodeProfile_Fixtures(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob("../authority/testdata/csrprofiles/*")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, file := range files {
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		req := profileDefaults()
		require.NoError(t, csr.DecodeProfile(file, data, &req), file)
		assert.NotEmpty(t, req.CommonName, file)

		if name, ok := strings.CutSuffix(file, ".toml"); ok {
			// a TOML profile is the YAML one of its name
			file = name + ".yaml"
			data, err = os.ReadFile(file)
			require.NoError(t, err)
			want := profileDefaults()
			require.NoError(t, csr.DecodeProfile(file, data, &want), file)
			assert.Equal(t, want, req, file)
		}
	}
}
