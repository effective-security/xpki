package configfile_test

import (
	"strings"
	"testing"

	"github.com/effective-security/xpki/v2/internal/configfile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type expandItem struct {
	Text string `json:"text" yaml:"text"`
	Size int    `json:"size" yaml:"size"`
	On   bool   `json:"on" yaml:"on"`
}

type expandConfig struct {
	Text  string                 `json:"text" yaml:"text"`
	Other string                 `json:"other" yaml:"other"`
	Item  *expandItem            `json:"item" yaml:"item"`
	List  []string               `json:"list" yaml:"list"`
	Map   map[string]*expandItem `json:"map" yaml:"map"`
	Any   any                    `json:"any" yaml:"any"`
}

func lookup(name string) (string, bool) {
	val, ok := map[string]string{
		"CN":      "Example \"Root\" CA: #1 <é>",
		"SIZE":    "3072",
		"ZERO":    "0123",
		"BIG":     "123456789012345678901234567890",
		"TRUE":    "true",
		"NULL":    "null",
		"EMPTY":   "",
		"INJECT":  "x, on: true}",
		"LINES":   "a\nitem: {size: 1}",
		"BINARY":  "a\xffb",
		"NESTED":  "${SIZE}",
		"SECRET_": "top-secret\x00",
	}[name]
	return val, ok
}

// TestExpand checks that a variable gives the same value in every format, and
// the type of the field it is in.
func TestExpand(t *testing.T) {
	t.Parallel()

	want := expandConfig{
		Text:  "Example \"Root\" CA: #1 <é>",
		Other: "3072",
		Item: &expandItem{
			Text: "true",
			Size: 3072,
			On:   true,
		},
		List: []string{"null", "0123", "", "x, on: true}", "a-3072-true"},
		Map: map[string]*expandItem{
			"${SIZE}": {
				Text: "123456789012345678901234567890",
				Size: 3072,
			},
		},
	}
	for name, doc := range map[string]string{
		"c.yaml": `# ${COMMENT} is not a value
text: ${CN}
other: ${SIZE} # ${COMMENT}
item: {text: "${TRUE}", size: '${SIZE}', on: "${TRUE}"}
list:
  - ${NULL}
  - "${ZERO}"
  - ${EMPTY}
  - ${INJECT}
  - 'a-${SIZE}-${TRUE}'
map:
  ${SIZE}:
    text: ${BIG}
    size: ${SIZE}
`,
		"c.json": `{
  "text": "${CN}",
  "other": "${SIZE}",
  "Item": {"text": "${TRUE}", "size": "${SIZE}", "on": "${TRUE}"},
  "list": ["${NULL}", "${ZERO}", "${EMPTY}", "${INJECT}", "a-${SIZE}-${TRUE}"],
  "map": {"${SIZE}": {"text": "${BIG}", "size":"${SIZE}"}}
}`,
		"c.toml": `# ${COMMENT}
text = "${CN}"
other = '${SIZE}'
list = ["${NULL}", "${ZERO}", "${EMPTY}", "${INJECT}", "a-${SIZE}-${TRUE}"]
[item]
text = "${TRUE}"
size = "${SIZE}"
on = "${TRUE}"
[map."${SIZE}"]
text = "${BIG}"
size = "${SIZE}"
`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			res, err := configfile.Expand(name, kind, []byte(doc), &expandConfig{}, lookup)
			require.NoError(t, err)
			var cfg expandConfig
			require.NoError(t, configfile.UnmarshalStrict(name, kind, res, &cfg), string(res))
			assert.Equal(t, want, cfg)
			if name != "c.toml" {
				assert.Equal(t, strings.Count(doc, "\n"), strings.Count(string(res), "\n"))
			}
		})
	}
}

// TestExpand_InPlace checks the text of the result: nothing but the values
// changes.
func TestExpand_InPlace(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, doc, want string
	}{
		{"c.yaml", "\n\n# a ${X}\ntext:   ${SIZE}   # b\n\nother: 'it''s ${SIZE}'\n", "\n\n# a ${X}\ntext:   3072   # b\n\nother: \"it's 3072\"\n"},
		{"c.yaml", "\xef\xbb\xbftext: ${SIZE}\r\nother: ${TRUE}\r\n", "\xef\xbb\xbftext: 3072\r\nother: true\r\n"},
		{"c.yaml", "list: [\"é\U0001F511\", \"\\\"${SIZE}\\\"\", \"${SIZE}\"]", "list: [\"é\U0001F511\", \"\\\"3072\\\"\", 3072]"},
		{"c.yaml", "text: \"a\U00002028b\"\nother: ${SIZE}\n", "text: \"a\U00002028b\"\nother: 3072\n"},
		// once, at the anchor of the list
		{"c.yaml", "list: &l\n  - ${SIZE}\nany: *l\n", "list: &l\n  - 3072\nany: *l\n"},
		{"c.yaml", "text: a\n---\ntext: ${SIZE}\n", "text: a\n---\ntext: 3072\n"},
		{"c.json", "{\"any\" : \"${SIZE}\",\n \"text\":\"\\\"${SIZE}\"}\n", "{\"any\" : \"3072\",\n \"text\":\"\\\"3072\"}\n"},
		// no variable: as it is
		{"c.yaml", "text: $SIZE  # ${SIZE}\n", "text: $SIZE  # ${SIZE}\n"},
		{"c.json", "{ \"text\": \"$SIZE\", \"list\": [null, 1] }", "{ \"text\": \"$SIZE\", \"list\": [null, 1] }"},
		{"c.toml", "text  =  '$SIZE' # ${SIZE}\n", "text  =  '$SIZE' # ${SIZE}\n"},
		{"c.yaml", "", ""},
	} {
		res, err := configfile.Expand(tc.name, kind, []byte(tc.doc), &expandConfig{}, lookup)
		require.NoError(t, err, tc.doc)
		assert.Equal(t, tc.want, string(res))
	}
}

func TestExpand_Errors(t *testing.T) {
	t.Parallel()

	const oneLine = "a value with a variable is on one line, without a tag or an anchor"
	for _, tc := range []struct {
		name, doc, err string
	}{
		{"c.yaml", "text: ${B_B}\nlist: [\"${A_A}\", \"${B_B}\"]\n", "variables are not set: A_A, B_B"},
		{"c.json", `{"text": "${B_B}", "list": ["${A_A}"]}`, "variables are not set: A_A, B_B"},
		{"c.toml", "text = '${B_B}'\nlist = ['${A_A}']\n", "variables are not set: A_A, B_B"},
		{"c.yaml", "\ntext: ${file:///etc/passwd}\n", `line 2: invalid variable in "${file:///etc/passwd}": the form is ${NAME}`},
		{"c.json", `{"text": "${SIZE"}`, `invalid variable in "${SIZE": the form is ${NAME}`},
		{"c.toml", "list = ['${}']", `invalid variable in "${}": the form is ${NAME}`},
		{"c.yaml", "text: ${LINES}\n", "line 1: the value of LINES is not text of one line"},
		{"c.yaml", "text: ${BINARY}\n", "line 1: the value of BINARY is not text of one line"},
		{"c.yaml", "text: ${SECRET_}\n", "line 1: the value of SECRET_ is not text of one line"},
		{"c.yaml", "text: ${NESTED}\n", "line 1: the value of NESTED has a variable"},
		{"c.yaml", "text: |\n  ${SIZE}\n", "line 1: " + oneLine},
		{"c.yaml", "text: a\n  ${SIZE}\n", "line 1: " + oneLine},
		{"c.yaml", "text: \"a\n  ${SIZE}\"\n", "line 1: " + oneLine},
		{"c.yaml", "text: !!str ${SIZE}\n", "line 1: " + oneLine},
		{"c.yaml", "text: &a ${SIZE}\n", "line 1: " + oneLine},
		{"c.yaml", "text: [${SIZE}\n", "yaml: "},
		{"c.json", `{"text": "${SIZE}"} {}`, "unexpected data after the test config"},
		{"c.json", `{"text": "${SIZE}"`, "unexpected EOF"},
		{"c.json", " ", "empty test config"},
		{"c.toml", "text = '${SIZE}'\ncount", "line 2, column "},
	} {
		res, err := configfile.Expand(tc.name, kind, []byte(tc.doc), &expandConfig{}, lookup)
		assert.ErrorContains(t, err, tc.err, tc.doc)
		assert.Nil(t, res)
		if err != nil {
			assert.NotContains(t, err.Error(), "top-secret")
		}
	}
}

// FuzzExpand checks that the result has the structure of the document: a
// variable is never more than a value.
func FuzzExpand(f *testing.F) {
	f.Add("text: ${V}\nlist: [\"${V}\", '${V}']\n", "a: b")
	f.Add("{\"text\": \"x ${V}\"}", "\", \"other\": \"y")
	f.Fuzz(func(t *testing.T, doc, val string) {
		get := func(string) (string, bool) { return val, true }
		for _, name := range []string{"c.yaml", "c.json", "c.toml"} {
			res, err := configfile.Expand(name, kind, []byte(doc), nil, get)
			if err != nil {
				continue
			}
			var before, after any
			if configfile.Unmarshal(name, []byte(doc), &before) != nil {
				continue
			}
			require.NoError(t, configfile.Unmarshal(name, res, &after), string(res))
			sameShape(t, before, after)
		}
	})
}

func sameShape(t *testing.T, before, after any) {
	t.Helper()
	switch before := before.(type) {
	case map[string]any:
		got, ok := after.(map[string]any)
		require.True(t, ok)
		require.Len(t, got, len(before))
		for key, item := range before {
			require.Contains(t, got, key)
			sameShape(t, item, got[key])
		}
	case []any:
		got, ok := after.([]any)
		require.True(t, ok)
		require.Len(t, got, len(before))
		for i, item := range before {
			sameShape(t, item, got[i])
		}
	case string:
		switch after.(type) {
		case map[string]any, map[any]any, []any:
			require.FailNow(t, "a string expanded into a container")
		}
	}
}
