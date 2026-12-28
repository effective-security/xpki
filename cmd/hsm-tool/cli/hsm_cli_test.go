package cli

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/alecthomas/kong"
	"github.com/effective-security/x/ctl"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestContext(t *testing.T) {
	var c Cli

	assert.NotNil(t, c.ErrWriter())
	assert.NotNil(t, c.Writer())
	assert.NotNil(t, c.Reader())

	c.WithErrWriter(os.Stderr)
	c.WithReader(os.Stdin)
	c.WithWriter(os.Stdout)

	assert.NotNil(t, c.Context())
	assert.NotNil(t, c.ErrWriter())
	assert.NotNil(t, c.Writer())
	assert.NotNil(t, c.Reader())

	out := bytes.NewBuffer([]byte{})
	c.WithWriter(out)
	c.WriteJSON(struct{}{})
	assert.Equal(t, "{}\n", out.String())
}

// TestParse builds a fresh parser and destination for every case (XPKI-101):
// kong keeps the flags it has already seen, so a shared parser gives a later
// invocation without --cfg the value of an earlier one.
func TestParse(t *testing.T) {
	type app struct {
		Cli

		Cmd struct {
			Ptr *bool `help:"test bool ptr"`
		} `kong:"cmd"`
	}
	ptr := func(b bool) *bool { return &b }

	for _, tc := range []struct {
		name string
		args []string
		ptr  *bool
		err  string
		cfg  string
	}{
		{
			name: "bool ptr false",
			args: []string{"--cfg=hsm.cfg", "cmd", "--ptr=false", "-D"},
			ptr:  ptr(false),
			cfg:  "hsm.cfg",
		},
		{
			name: "bool ptr true with log level",
			args: []string{"--cfg=hsm.cfg", "cmd", "--ptr=true", "-l=W"},
			ptr:  ptr(true),
			cfg:  "hsm.cfg",
		},
		{
			name: "invalid log level",
			args: []string{"--cfg=hsm.cfg", "cmd", "--ptr=false", "-l=123"},
			err:  "unable to parse log level: 123",
		},
		{
			name: "missing cfg",
			args: []string{"cmd", "--ptr=true"},
			ptr:  ptr(true),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cl app
			p := mustNew(t, &cl)
			ctx, err := p.Parse(tc.args)
			if tc.err != "" {
				require.EqualError(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, "cmd", ctx.Command())
			assert.Equal(t, tc.cfg, cl.Cfg)
			if assert.NotNil(t, cl.Cmd.Ptr) {
				assert.Equal(t, *tc.ptr, *cl.Cmd.Ptr)
			}
		})
	}
}

func mustNew(t *testing.T, cli any, options ...kong.Option) *kong.Kong {
	t.Helper()
	options = append([]kong.Option{
		kong.Name("test"),
		kong.Exit(func(int) {
			t.Helper()
			t.Fatalf("unexpected exit()")
		}),
		ctl.BoolPtrMapper,
	}, options...)
	parser, err := kong.New(cli, options...)
	require.NoError(t, err)

	return parser
}

// TestCryptoProv checks that a missing or bad --cfg is an error of the
// command, not a panic (XPKI-084).
func TestCryptoProv(t *testing.T) {
	t.Run("missing cfg", func(t *testing.T) {
		c := &Cli{}
		crypto, def, err := c.CryptoProv()
		assert.EqualError(t, err, "use --cfg flag to specify PKCS11 config file")
		assert.Nil(t, crypto)
		assert.Nil(t, def)

		err = (&HsmLsKeyCmd{}).Run(c)
		assert.EqualError(t, err, "use --cfg flag to specify PKCS11 config file")
	})
	t.Run("missing file", func(t *testing.T) {
		cfg := filepath.Join(t.TempDir(), "missing.yaml")
		c := &Cli{Cfg: cfg, Crypto: []string{"extra.yaml"}}
		crypto, def, err := c.CryptoProv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unable to initialize crypto providers: "+cfg+", [extra.yaml]: ")
		assert.ErrorIs(t, err, fs.ErrNotExist)
		assert.Nil(t, crypto)
		assert.Nil(t, def)

		err = (&HsmKeyInfoCmd{ID: "1"}).Run(c)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unable to initialize crypto providers")
	})
	t.Run("invalid file", func(t *testing.T) {
		cfg := filepath.Join(t.TempDir(), "invalid.yaml")
		require.NoError(t, os.WriteFile(cfg, []byte("{"), 0600))
		c := &Cli{Cfg: cfg}
		_, _, err := c.CryptoProv()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unable to initialize crypto providers: "+cfg)
	})
	t.Run("inmem", func(t *testing.T) {
		c := &Cli{Cfg: "inmem"}
		crypto, def, err := c.CryptoProv()
		require.NoError(t, err)
		require.NotNil(t, crypto)
		assert.Same(t, crypto.Default(), def)

		crypto2, def2, err := c.CryptoProv()
		require.NoError(t, err)
		assert.Same(t, crypto, crypto2)
		assert.Same(t, def, def2)
	})
	t.Run("plain key", func(t *testing.T) {
		c := &Cli{Cfg: "plain", PlainKey: true}
		crypto, def, err := c.CryptoProv()
		require.NoError(t, err)
		require.NotNil(t, crypto)
		require.NotNil(t, def)
		assert.NotSame(t, crypto.Default(), def)
	})
}

// TestGenerateMLDSAKeyInmem is the CLI acceptance check for post-quantum
// keys: "hsm key generate --algo ML-DSA --size 65" on the in-memory provider
// prints a PKCS#8 key that parses as ML-DSA-65, and an invalid parameter
// set is rejected.
func TestGenerateMLDSAKeyInmem(t *testing.T) {
	var out bytes.Buffer
	c := &Cli{Cfg: "inmem"}
	c.WithWriter(&out).WithErrWriter(&out)

	cmd := HsmGenKeyCmd{
		Algo:    "ML-DSA",
		Size:    65,
		Purpose: "sign",
		Label:   "pq",
	}
	require.NoError(t, cmd.Run(c))

	var printed map[string]string
	require.NoError(t, json.Unmarshal(out.Bytes(), &printed))
	require.Contains(t, printed["key"], "-----BEGIN PRIVATE KEY-----")
	signer, err := certutil.ParsePrivateKeyPEM([]byte(printed["key"]))
	require.NoError(t, err)
	key, ok := signer.(*mldsa.PrivateKey)
	require.True(t, ok, "%T", signer)
	assert.Equal(t, mldsa.MLDSA65(), key.PublicKey().Parameters())

	cmd.Size = 128
	err = cmd.Run(c)
	require.EqualError(t, err, "validate ML-DSA key: invalid ML-DSA parameter set (expected 44, 65 or 87): 128")
}
