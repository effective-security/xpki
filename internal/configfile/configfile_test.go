package configfile_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/x/configloader"
	"github.com/effective-security/xpki/v2/internal/configfile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type item struct {
	Name string `json:"name" yaml:"name"`
}

type config struct {
	Text  string            `json:"text" yaml:"text"`
	Count int               `json:"count" yaml:"count"`
	Items []item            `json:"items" yaml:"items"`
	Map   map[string]string `json:"map" yaml:"map"`
}

const (
	kind = "test config"

	jsonDoc = `{"text": "0123", "count": 2, "items": [{"name": "a"}, {"name": "b"}], "map": {"K": "yes"}}`
	yamlDoc = "---\ntext: \"0123\"\ncount: 2\nitems:\n  - name: a\n  - name: b\nmap:\n  K: \"yes\"\n"
	tomlDoc = "text = '0123'\ncount = 2\n\n[[items]]\nname = 'a'\n\n[[items]]\nname = 'b'\n\n[map]\nK = 'yes'\n"
)

// TestUnmarshal checks that the formats give the same value, strictly or not,
// and the one configloader gives for a file.
func TestUnmarshal(t *testing.T) {
	t.Parallel()

	want := config{
		Text:  "0123",
		Count: 2,
		Items: []item{
			{Name: "a"},
			{Name: "b"},
		},
		Map: map[string]string{
			"K": "yes",
		},
	}
	for name, doc := range map[string]string{
		"c.json": jsonDoc,
		"c.JSON": jsonDoc,
		"c.yaml": yamlDoc,
		"c.yml":  yamlDoc,
		"c":      yamlDoc,
		"c.toml": tomlDoc,
		"c.TOML": tomlDoc,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var lenient, strict, file config
			require.NoError(t, configfile.Unmarshal(name, []byte(doc), &lenient))
			assert.Equal(t, want, lenient)
			require.NoError(t, configfile.UnmarshalStrict(name, kind, []byte(doc), &strict))
			assert.Equal(t, want, strict)

			path := filepath.Join(t.TempDir(), name)
			require.NoError(t, os.WriteFile(path, []byte(doc), 0o600))
			require.NoError(t, configloader.Unmarshal(path, &file))
			assert.Equal(t, want, file)
		})
	}
	assert.True(t, configfile.IsJSON("a.Json"))
	assert.False(t, configfile.IsJSON("a.json.yaml"))
}

func TestUnmarshal_Lenient(t *testing.T) {
	t.Parallel()

	for name, doc := range map[string]string{
		"c.json": `{"text": "x", "bogus": 1}`,
		"c.yaml": "text: x\nbogus: 1\n",
		"c.toml": "text = 'x'\nbogus = 1\n",
	} {
		var cfg config
		require.NoError(t, configfile.Unmarshal(name, []byte(doc), &cfg), name)
		assert.Equal(t, config{Text: "x"}, cfg, name)
	}
	for _, tc := range []struct {
		name, doc, err string
	}{
		{"c.json", "text: x", "unable parse JSON: c.json: invalid character 'e' in literal true (expecting 'r')"},
		{"c.yaml", "text: [", "unable parse YAML: c.yaml: yaml: line 1: did not find expected node content"},
		{"c.toml", "text = 'x'\ncount", "unable parse TOML: c.toml: line 2, column "},
		{"c.toml", "count = 'x'", "unable parse TOML: c.toml: unmarshal errors:\n  cannot unmarshal !!str `x` into int"},
	} {
		var cfg config
		assert.ErrorContains(t, configfile.Unmarshal(tc.name, []byte(tc.doc), &cfg), tc.err)
	}
}

func TestUnmarshalStrict_Errors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, doc, err string
	}{
		{"c.json", `{"bogus": 1}`, `json: unknown field "bogus"`},
		{"c.yaml", "text: x\nbogus: 1\n", "yaml: unmarshal errors:\n  line 2: field bogus not found in type configfile_test.config"},
		{"c.toml", "text = 'x'\nbogus = 1\n", "unmarshal errors:\n  field bogus not found in type configfile_test.config"},
		{"c.json", " \n", "empty test config"},
		{"c.yaml", "# nothing\n", "empty test config"},
		{"c.toml", "# nothing\n", "empty test config"},
		{"c.json", `{} {}`, "unexpected data after the test config"},
		{"c.yaml", "text: x\n---\ntext: y\n", "line 3: a test config has one YAML document"},
		{"c.yaml", "text: x\n---\n[", "yaml: line 3: did not find expected node content"},
	} {
		var cfg config
		assert.EqualError(t, configfile.UnmarshalStrict(tc.name, kind, []byte(tc.doc), &cfg), tc.err, tc.doc)
	}

	// a key twice is an error of the parser, at the line of the file
	var cfg config
	err := configfile.UnmarshalStrict("c.toml", kind, []byte("text = 'x'\ntext = 'y'\n"), &cfg)
	assert.ErrorContains(t, err, "toml: ")
	// an empty document at the end of a YAML stream
	require.NoError(t, configfile.UnmarshalStrict("c.yaml", kind, []byte("text: x\n---\n# end\n"), &cfg))
}
