package authority_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/effective-security/x/configloader"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// One CA configuration in each format.
var caConfigFormats = map[string]string{
	"ca.json": `{
  "authority": {"issuers": [{
    "label": "CA1",
    "type": "tls",
    "allowed_profiles": ["server"],
    "aia": {
      "issuer_url": "http://ca/cert/${ISSUER_ID}",
      "crl_url": "http://ca/crl/:ISSUER_ID",
      "ocsp_url": "http://ca/ocsp",
      "crl_expiry": "72h",
      "ocsp_expiry": "8h",
      "crl_renewal": "12h"
    }
  }]},
  "profiles": {"server": {
    "expiry": "168h",
    "backdate": "30m",
    "usages": ["signing", "server auth"],
    "allowed_names": "^[a-z]+$",
    "allowed_extensions": ["subject alt name", "1.2.3.4.5"],
    "ca_constraint": {"is_ca": false, "max_path_len": -1},
    "policies": [{"oid": "1.2.3", "qualifiers": [{"type": "id-qt-cps", "value": "http://ca/cps"}]}],
    "allowed_fields": {"subject": true, "dns": true},
    "extensions": [
      {"id": "tn auth list", "critical": true, "content": [{"spc": "0123"}]},
      {"id": "1.2.3.4", "value": "hex:0500"}
    ]
  }}
}`,
	"ca.yaml": `
authority:
  issuers:
    - label: CA1
      type: tls
      allowed_profiles: [server]
      aia:
        issuer_url: http://ca/cert/${ISSUER_ID}
        crl_url: http://ca/crl/:ISSUER_ID
        ocsp_url: http://ca/ocsp
        crl_expiry: 72h
        ocsp_expiry: 8h
        crl_renewal: 12h
profiles:
  server:
    expiry: 168h
    backdate: 30m
    usages: [signing, server auth]
    allowed_names: ^[a-z]+$
    allowed_extensions: [subject alt name, 1.2.3.4.5]
    ca_constraint: {is_ca: false, max_path_len: -1}
    policies:
      - oid: 1.2.3
        qualifiers: [{type: id-qt-cps, value: "http://ca/cps"}]
    allowed_fields: {subject: true, dns: true}
    extensions:
      - id: tn auth list
        critical: true
        content: [{spc: "0123"}]
      - id: 1.2.3.4
        value: hex:0500
`,
	"ca.toml": `
[[authority.issuers]]
label = "CA1"
type = "tls"
allowed_profiles = ["server"]

[authority.issuers.aia]
issuer_url = "http://ca/cert/${ISSUER_ID}"
crl_url = "http://ca/crl/:ISSUER_ID"
ocsp_url = "http://ca/ocsp"
crl_expiry = "72h"
ocsp_expiry = "8h"
crl_renewal = "12h"

[profiles.server]
expiry = "168h"
backdate = "30m"
usages = ["signing", "server auth"]
allowed_names = "^[a-z]+$"
allowed_extensions = ["subject alt name", "1.2.3.4.5"]
ca_constraint = {is_ca = false, max_path_len = -1}
allowed_fields = {subject = true, dns = true}

[[profiles.server.policies]]
oid = "1.2.3"
qualifiers = [{type = "id-qt-cps", value = "http://ca/cps"}]

[[profiles.server.extensions]]
id = "tn auth list"
critical = true
content = [{spc = "0123"}]

[[profiles.server.extensions]]
id = "1.2.3.4"
value = "hex:0500"
`,
}

func TestConfig_Formats(t *testing.T) {
	t.Parallel()

	const reference = "ca.yaml"
	want, err := authority.ParseConfig(reference, []byte(caConfigFormats[reference]), nil)
	require.NoError(t, err)

	for name, data := range caConfigFormats {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg, err := authority.ParseConfig(name, []byte(data), nil)
			require.NoError(t, err)
			assert.Equal(t, want, cfg)

			require.Len(t, cfg.Authority.Issuers, 1)
			iss := cfg.Authority.Issuers[0]
			require.Contains(t, iss.Profiles, "server")
			assert.Equal(t, "CA1", cfg.Profiles["server"].IssuerLabel)
			assert.Equal(t, 72*time.Hour, iss.AIA.CRLExpiry)
			assert.Equal(t, 8*time.Hour, iss.AIA.OCSPExpiry)
			assert.Equal(t, 12*time.Hour, iss.AIA.CRLRenewal)
			assert.Equal(t, csr.Duration(168*time.Hour), cfg.Profiles["server"].Expiry)
			// nothing is expanded
			assert.Equal(t, "http://ca/cert/${ISSUER_ID}", iss.AIA.AiaURL)
			assert.Equal(t, "http://ca/crl/:ISSUER_ID", iss.AIA.CrlURL)

			// a file is expanded, and keeps the template of the issuer
			path := filepath.Join(t.TempDir(), name)
			require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
			loaded, err := authority.LoadConfig(path)
			require.NoError(t, err)
			assert.Equal(t, "http://ca/cert/:ISSUER_ID", loaded.Authority.Issuers[0].AIA.AiaURL)
			loaded.Authority.Issuers[0].AIA.AiaURL = iss.AIA.AiaURL
			assert.Equal(t, want, loaded)
		})
	}
}

// TestLoadConfig_TOML checks the TOML fixtures against the YAML ones.
func TestLoadConfig_TOML(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"dev", "bootstrap", "extensions"} {
		want, err := authority.LoadConfig("testdata/ca-config." + name + ".yaml")
		require.NoError(t, err)
		cfg, err := authority.LoadConfig("testdata/ca-config." + name + ".toml")
		require.NoError(t, err)
		assert.Equal(t, want, cfg, name)
	}
}

func TestParseConfig_Expander(t *testing.T) {
	const doc = `
authority:
  issuers:
    - label: CA
      cert: ${XPKI_TEST_VALUE}
      key: %s
      aia: {issuer_url: "http://ca/${ISSUER_ID}"}
profiles:
  p: {expiry: 1h, usages: [signing]}
`
	t.Setenv("XPKI_TEST_VALUE", "ca.pem")
	secret := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(secret, []byte("from a file\n"), 0o600))
	parse := func(key string, e *configloader.Expander) (*authority.IssuerConfig, error) {
		cfg, err := authority.ParseConfig("c.yaml", []byte(fmt.Sprintf(doc, key)), e)
		if err != nil {
			return nil, err
		}
		return &cfg.Authority.Issuers[0], nil
	}

	// no expander: what the content says
	for _, key := range []string{"file://" + secret, "env://XPKI_TEST_VALUE", "secret://name"} {
		iss, err := parse(key, nil)
		require.NoError(t, err)
		assert.Equal(t, "${XPKI_TEST_VALUE}", iss.CertFile)
		assert.Equal(t, key, iss.KeyFile)
		assert.Equal(t, "http://ca/${ISSUER_ID}", iss.AIA.AiaURL)
	}

	// variables only
	variables := &configloader.Expander{
		ReadFile: configloader.FilesIn(),
	}
	iss, err := parse("key.pem", variables)
	require.NoError(t, err)
	assert.Equal(t, "ca.pem", iss.CertFile)
	assert.Equal(t, "http://ca/:ISSUER_ID", iss.AIA.AiaURL)
	assert.Nil(t, variables.Variables, "the expander is not modified")

	_, err = parse("file://"+secret, variables)
	assert.EqualError(t, err, "failed to unmarshal configuration: file is not in the allowed folders: "+secret)
	_, err = parse("secret://name", variables)
	assert.EqualError(t, err, "failed to unmarshal configuration: secret loader not provided: unable to expand: secret://name")

	// everything, with the end of the line of the file removed
	iss, err = parse("file://"+secret, &configloader.Expander{})
	require.NoError(t, err)
	assert.Equal(t, "from a file", iss.KeyFile)

	// a value for the variable wins
	vars := map[string]string{
		"ISSUER_ID": "fixed",
	}
	iss, err = parse("key.pem", &configloader.Expander{Variables: vars})
	require.NoError(t, err)
	assert.Equal(t, "http://ca/fixed", iss.AIA.AiaURL)
	assert.Len(t, vars, 1)

	t.Setenv("ISSUER_ID", "env")
	iss, err = parse("key.pem", variables)
	require.NoError(t, err)
	assert.Equal(t, "http://ca/env", iss.AIA.AiaURL)
}

func TestParseConfig_Errors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, data, err string
	}{
		{"c.yaml", "", `no "profiles" configuration present`},
		{"c.toml", "", `no "profiles" configuration present`},
		// a profile that is null was a panic
		{"c.yaml", "profiles:\n  p:\n", "empty profile: p"},
		{"c.json", `{"authority": {"issuers": [{"label": "CA"}]}, "profiles": {"p": null}}`, "empty profile: p"},
		{"c.json", `{"authority": {"issuers": [{"aia": {"crl_expiry": "3 days"}}]}}`,
			`failed to unmarshal configuration: unable parse JSON: c.json: time: unknown unit " days" in duration "3 days"`},
		{"c.toml", "[profiles.p]\nexpiry = '1h'\nusages = ['nope']\n", "invalid configuration: invalid p profile: unknown usage: nope"},
		{"c.toml", "[profiles.p\n", "failed to unmarshal configuration: unable parse TOML: c.toml: line 1"},
	} {
		cfg, err := authority.ParseConfig(tc.name, []byte(tc.data), nil)
		require.Error(t, err, tc.data)
		assert.ErrorContains(t, err, tc.err)
		assert.Nil(t, cfg)
	}

	cfg := &authority.Config{
		Profiles: map[string]*authority.CertProfile{
			"p": nil,
		},
	}
	assert.EqualError(t, cfg.Validate(), "empty profile: p")
}

// TestAIAConfig_JSON checks the durations of the JSON form, which encoding/json
// writes as nanoseconds.
func TestAIAConfig_JSON(t *testing.T) {
	t.Parallel()

	for data, want := range map[string]time.Duration{
		`{"crl_expiry": "72h"}`:           72 * time.Hour,
		`{"crl_expiry": 259200000000000}`: 72 * time.Hour,
		`{"crl_expiry": null}`:            0,
		`{}`:                              0,
	} {
		var c authority.AIAConfig
		require.NoError(t, json.Unmarshal([]byte(data), &c), data)
		assert.Equal(t, authority.AIAConfig{CRLExpiry: want}, c, data)
	}

	want := authority.AIAConfig{
		AiaURL:               "aia",
		CRLExpiry:            time.Hour,
		OCSPExpiry:           2 * time.Hour,
		CRLRenewal:           3 * time.Hour,
		DelegatedOCSPKeySize: 256,
	}
	js, err := json.Marshal(want)
	require.NoError(t, err)
	var got authority.AIAConfig
	require.NoError(t, json.Unmarshal(js, &got))
	assert.Equal(t, want, got)

	assert.Error(t, json.Unmarshal([]byte(`{"crl_expiry": true}`), &got))
}

// TestExpandConfig checks that the content with the values is the
// configuration that ParseConfig makes with an expander, and that the values
// of another source stay.
func TestExpandConfig(t *testing.T) {
	t.Parallel()

	vars := map[string]string{
		"L2_EXPIRY": "43800h",
		"CA_HOST":   "ca.example.com",
		"PATH_LEN":  "0",
	}
	lookup := func(name string) (string, bool) {
		val, ok := vars[name]
		return val, ok
	}
	const name = "ca-config.yaml"
	data := []byte(`authority:
  issuers:
    - label: l1
      cert: l1.pem
      key: file://l1.key
      aia:
        issuer_url: http://${CA_HOST}/cert/${ISSUER_ID}
profiles:
  L2_CA:
    expiry: ${L2_EXPIRY}
    usages: [cert sign, crl sign]
    ca_constraint:
      is_ca: true
      max_path_len: ${PATH_LEN}
`)
	res, err := authority.ExpandConfig(name, data, lookup)
	require.NoError(t, err)
	assert.NotContains(t, string(res), "${")

	cfg, err := authority.ParseConfig(name, res, nil)
	require.NoError(t, err)
	iss := cfg.Authority.Issuers[0]
	assert.Equal(t, "http://ca.example.com/cert/:ISSUER_ID", iss.AIA.AiaURL)
	assert.Equal(t, "file://l1.key", iss.KeyFile)
	assert.Equal(t, 43800*time.Hour, cfg.Profiles["L2_CA"].Expiry.TimeDuration())

	// the issuer identifier of the caller
	vars["ISSUER_ID"] = "abc"
	res, err = authority.ExpandConfig(name, data, lookup)
	require.NoError(t, err)
	assert.Contains(t, string(res), `"http://ca.example.com/cert/abc"`)

	delete(vars, "L2_EXPIRY")
	_, err = authority.ExpandConfig(name, data, lookup)
	assert.EqualError(t, err, "variables are not set: L2_EXPIRY")
}

// TestExpandConfig_JSON checks that a variable in JSON has the type of its
// field, in the content of an extension too.
func TestExpandConfig_JSON(t *testing.T) {
	t.Parallel()

	const name = "ca-config.json"
	res, err := authority.ExpandConfig(name, []byte(`{"profiles": {"L2_CA": {
  "expiry": "43800h",
  "usages": ["cert sign"],
  "ca_constraint": {"is_ca": "${ON}", "max_path_len": "${LEN}"},
  "extensions": [{"id": "policy constraints", "critical": true, "content": {"inhibit_policy_mapping": "${LEN}"}}]
}}}`), func(name string) (string, bool) {
		return map[string]string{
			"ON":  "true",
			"LEN": "1",
		}[name], true
	})
	require.NoError(t, err)

	cfg, err := authority.ParseConfig(name, res, nil)
	require.NoError(t, err)
	profile := cfg.Profiles["L2_CA"]
	assert.True(t, profile.CAConstraint.IsCA)
	assert.Equal(t, 1, profile.CAConstraint.MaxPathLen)
	require.Len(t, profile.Extensions, 1)
	inhibit := 1
	assert.Equal(t, &oid.PolicyConstraints{InhibitPolicyMapping: &inhibit}, profile.Extensions[0].Content)
}
