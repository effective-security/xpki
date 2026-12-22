package cryptoprov_test

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	// registers the in-memory loader, which takes no credentials
	_ "github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
)

const (
	credentialsManufacturer = "credentials-test"
	secretValue             = "s3cr3t-value"
	testRole                = "arn:aws:iam::123456789012:role/kms"
	testAccount             = "kms@org.iam.gserviceaccount.com"
)

func awsKeys() *cryptoprov.Credentials {
	return &cryptoprov.Credentials{
		AWS: &cryptoprov.AWSCredentials{
			AccessKeyID:     "AKIDORG",
			SecretAccessKey: secretValue,
		},
	}
}

func TestCredentialsValidate(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		creds *cryptoprov.Credentials
		err   string
	}{
		{name: "nil", err: "no credentials"},
		{name: "empty", creds: &cryptoprov.Credentials{}, err: "no credentials"},
		{
			name: "two clouds",
			creds: &cryptoprov.Credentials{
				AWS: &cryptoprov.AWSCredentials{},
				GCP: &cryptoprov.GCPCredentials{},
			},
			err: "credentials of more than one cloud",
		},
		{name: "aws keys", creds: awsKeys()},
		{
			name:  "aws empty",
			creds: &cryptoprov.Credentials{AWS: &cryptoprov.AWSCredentials{}},
			err:   "aws: an access key or a role is required",
		},
		{
			name:  "aws no secret",
			creds: &cryptoprov.Credentials{AWS: &cryptoprov.AWSCredentials{AccessKeyID: "AKID", RoleARN: testRole, ExternalID: "org"}},
			err:   "aws: an access key needs its ID and its secret",
		},
		{
			name:  "aws no key id",
			creds: &cryptoprov.Credentials{AWS: &cryptoprov.AWSCredentials{SecretAccessKey: secretValue}},
			err:   "aws: an access key needs its ID and its secret",
		},
		{
			name:  "aws session token alone",
			creds: &cryptoprov.Credentials{AWS: &cryptoprov.AWSCredentials{SessionToken: secretValue, RoleARN: testRole, ExternalID: "org"}},
			err:   "aws: a session token needs an access key",
		},
		{
			name:  "aws role of the process without external id",
			creds: &cryptoprov.Credentials{AWS: &cryptoprov.AWSCredentials{RoleARN: testRole}},
			err:   "aws: a role assumed with the identity of the process needs an external ID",
		},
		{
			name:  "aws role of the process",
			creds: &cryptoprov.Credentials{AWS: &cryptoprov.AWSCredentials{RoleARN: testRole, ExternalID: "org"}},
		},
		{
			name: "aws role with keys",
			creds: &cryptoprov.Credentials{AWS: &cryptoprov.AWSCredentials{
				AccessKeyID:     "AKID",
				SecretAccessKey: secretValue,
				RoleARN:         testRole,
			}},
		},
		{
			name: "aws external id without role",
			creds: &cryptoprov.Credentials{AWS: &cryptoprov.AWSCredentials{
				AccessKeyID:     "AKID",
				SecretAccessKey: secretValue,
				ExternalID:      "org",
			}},
			err: "aws: an external ID needs a role",
		},
		{
			name:  "gcp empty",
			creds: &cryptoprov.Credentials{GCP: &cryptoprov.GCPCredentials{}},
			err:   "gcp: a service account key or a service account to impersonate is required",
		},
		{
			name:  "gcp key",
			creds: &cryptoprov.Credentials{GCP: &cryptoprov.GCPCredentials{ServiceAccountKey: "{}"}},
		},
		{
			name:  "gcp impersonation",
			creds: &cryptoprov.Credentials{GCP: &cryptoprov.GCPCredentials{ImpersonateServiceAccount: testAccount, Delegates: []string{testAccount}}},
		},
		{
			name:  "gcp delegates alone",
			creds: &cryptoprov.Credentials{GCP: &cryptoprov.GCPCredentials{ServiceAccountKey: "{}", Delegates: []string{testAccount}}},
			err:   "gcp: delegates need a service account to impersonate",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.creds.Validate()
			if tc.err == "" {
				require.NoError(t, err)
				return
			}
			assertIs(t, err, cryptoprov.ErrInvalidCredentials)
			assert.EqualError(t, err, tc.err+": invalid provider credentials")
			assert.NotContains(t, fmt.Sprintf("%+v", err), secretValue)
		})
	}
}

// TestCredentialsRedacted checks that no fmt verb prints a secret, for the
// values and the pointers, and that the encodings an application stores have
// everything.
func TestCredentialsRedacted(t *testing.T) {
	t.Parallel()

	aws := cryptoprov.AWSCredentials{
		AccessKeyID:     "AKIDORG",
		SecretAccessKey: secretValue,
		SessionToken:    secretValue,
		RoleARN:         testRole,
		ExternalID:      secretValue,
	}
	gcp := cryptoprov.GCPCredentials{
		ServiceAccountKey:         secretValue,
		ImpersonateServiceAccount: testAccount,
		Delegates:                 []string{"delegate@p.iam.gserviceaccount.com"},
	}
	both := cryptoprov.Credentials{AWS: &aws, GCP: &gcp}

	for _, v := range []any{aws, &aws, gcp, &gcp, both, &both, []any{both}, struct{ C *cryptoprov.Credentials }{&both}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "% x", "%t", "%f", "%c", "%z", "%200v", "%.300s"} {
			got := fmt.Sprintf(verb, v)
			assert.NotContains(t, got, secretValue, "%T %s", v, verb)
			assert.NotContains(t, strings.ToLower(strings.ReplaceAll(got, " ", "")), hex.EncodeToString([]byte(secretValue)), "%T %s", v, verb)
		}
	}
	assert.Equal(t, "aws{access_key_id: AKIDORG, secret_access_key: ***, session_token: ***, role_arn: "+testRole+", external_id: ***}", aws.String())
	assert.Equal(t, "gcp{service_account_key: ***, impersonate_service_account: "+testAccount+", delegates: delegate@p.iam.gserviceaccount.com}", gcp.String())
	assert.Equal(t, "aws{access_key_id: AKIDORG, secret_access_key: ***}", awsKeys().String())
	assert.Equal(t, "none", (&cryptoprov.Credentials{}).String())
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		assert.Equal(t, aws.String(), fmt.Sprintf(verb, &aws), verb)
	}
	assert.Equal(t, "%!d(string=none)", fmt.Sprintf("%d", cryptoprov.Credentials{}))
	assert.Equal(t, "<nil>", fmt.Sprintf("%v", (*cryptoprov.Credentials)(nil)))

	data, err := json.Marshal(both)
	require.NoError(t, err)
	var fromJSON cryptoprov.Credentials
	require.NoError(t, json.Unmarshal(data, &fromJSON))
	assert.Equal(t, both, fromJSON)

	data, err = yaml.Marshal(both)
	require.NoError(t, err)
	var fromYAML cryptoprov.Credentials
	require.NoError(t, yaml.Unmarshal(data, &fromYAML))
	assert.Equal(t, both, fromYAML)
}

// decoders are the two forms an application stores credentials in. JSON is
// YAML too, so a record is given to both.
var decoders = map[string]func([]byte, any) error{
	"json": json.Unmarshal,
	"yaml": yaml.Unmarshal,
}

// TestCredentialsDecode decodes a record of each form that a provider takes.
func TestCredentialsDecode(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		record string
		want   cryptoprov.Credentials
	}{
		"aws key": {
			record: `{"aws": {"access_key_id": "AKID", "secret_access_key": "s", "session_token": "t"}}`,
			want: cryptoprov.Credentials{AWS: &cryptoprov.AWSCredentials{
				AccessKeyID:     "AKID",
				SecretAccessKey: "s",
				SessionToken:    "t",
			}},
		},
		"aws role with the key": {
			record: `{"aws": {"access_key_id": "AKID", "secret_access_key": "s", "role_arn": "` + testRole + `"}}`,
			want: cryptoprov.Credentials{AWS: &cryptoprov.AWSCredentials{
				AccessKeyID:     "AKID",
				SecretAccessKey: "s",
				RoleARN:         testRole,
			}},
		},
		"aws role of the process": {
			record: `{"aws": {"role_arn": "` + testRole + `", "external_id": "org"}}`,
			want: cryptoprov.Credentials{AWS: &cryptoprov.AWSCredentials{
				RoleARN:    testRole,
				ExternalID: "org",
			}},
		},
		"gcp key": {
			record: `{"gcp": {"service_account_key": "{}"}}`,
			want:   cryptoprov.Credentials{GCP: &cryptoprov.GCPCredentials{ServiceAccountKey: "{}"}},
		},
		"gcp impersonation with the key": {
			record: `{"gcp": {"service_account_key": "{}", "impersonate_service_account": "` + testAccount + `"}}`,
			want: cryptoprov.Credentials{GCP: &cryptoprov.GCPCredentials{
				ServiceAccountKey:         "{}",
				ImpersonateServiceAccount: testAccount,
			}},
		},
		"gcp impersonation by the process": {
			record: `{"gcp": {"impersonate_service_account": "` + testAccount + `", "delegates": ["` + testAccount + `"]}}`,
			want: cryptoprov.Credentials{GCP: &cryptoprov.GCPCredentials{
				ImpersonateServiceAccount: testAccount,
				Delegates:                 []string{testAccount},
			}},
		},
	} {
		for format, decode := range decoders {
			t.Run(name+"/"+format, func(t *testing.T) {
				t.Parallel()
				// what the variable had is not mixed with the record
				got := *awsKeys()
				got.GCP = &cryptoprov.GCPCredentials{ServiceAccountKey: "old"}
				require.NoError(t, decode([]byte(tc.record), &got))
				assert.Equal(t, tc.want, got)
				require.NoError(t, got.Validate())
			})
		}
	}
}

// TestCredentialsDecode_Refused checks that a record is refused when a field
// of it would be dropped: without the field the rest can be valid credentials
// of another identity, such as that of the process.
func TestCredentialsDecode_Refused(t *testing.T) {
	t.Parallel()

	const (
		target = `"impersonate_service_account": "` + testAccount + `"`
		keys   = `"access_key_id": "AKID", "secret_access_key": "` + secretValue + `"`
	)
	for name, tc := range map[string]struct {
		record string
		err    string
		// yamlErr is the error for YAML when it is another one
		yamlErr string
	}{
		"gcp misspelled key":  {record: `{"gcp": {` + target + `, "serviceAccountKey": "` + secretValue + `"}}`, err: `gcp: unknown field "serviceAccountKey"`},
		"gcp key in capitals": {record: `{"gcp": {` + target + `, "SERVICE_ACCOUNT_KEY": "` + secretValue + `"}}`, err: `gcp: unknown field "SERVICE_ACCOUNT_KEY"`},
		"gcp empty key":       {record: `{"gcp": {` + target + `, "service_account_key": ""}}`, err: `gcp: the field "service_account_key" is empty`},
		"gcp null key":        {record: `{"gcp": {` + target + `, "service_account_key": null}}`, err: `gcp: the field "service_account_key" is empty`},
		"gcp key not encoded": {record: `{"gcp": {` + target + `, "service_account_key": {"private_key": "` + secretValue + `"}}}`, err: "gcp: malformed credentials"},
		"gcp no delegates":    {record: `{"gcp": {` + target + `, "delegates": []}}`, err: `gcp: the field "delegates" is empty`},
		"gcp delegate a string": {
			record: `{"gcp": {` + target + `, "delegates": "` + secretValue + `"}}`,
			err:    "gcp: malformed credentials",
		},
		"gcp repeated key": {
			record:  `{"gcp": {` + target + `, "service_account_key": "` + secretValue + `", "service_account_key": ""}}`,
			err:     `gcp: the field "service_account_key" is repeated`,
			yamlErr: "malformed credentials",
		},
		"repeated cloud": {
			record:  `{"gcp": {"service_account_key": "` + secretValue + `"}, "gcp": {` + target + `}}`,
			err:     `the field "gcp" is repeated`,
			yamlErr: "malformed credentials",
		},
		"aws misspelled role": {record: `{"aws": {` + keys + `, "roleArn": "` + testRole + `"}}`, err: `aws: unknown field "roleArn"`},
		"aws empty role":      {record: `{"aws": {` + keys + `, "role_arn": ""}}`, err: `aws: the field "role_arn" is empty`},
		"aws null keys": {
			record: `{"aws": {"access_key_id": null, "role_arn": "` + testRole + `", "external_id": "org"}}`,
			err:    `aws: the field "access_key_id" is empty`,
		},
		"aws empty external id": {record: `{"aws": {` + keys + `, "role_arn": "` + testRole + `", "external_id": ""}}`, err: `aws: the field "external_id" is empty`},
		"null cloud":            {record: `{"aws": {` + keys + `}, "gcp": null}`, err: `the field "gcp" is empty`},
		"unknown cloud":         {record: `{"aws": {` + keys + `}, "azure": {}}`, err: `unknown field "azure"`},
		"a list":                {record: `["` + secretValue + `"]`, err: "malformed credentials"},
		"a cloud that is text":  {record: `{"aws": "` + secretValue + `"}`, err: "aws: malformed credentials"},
	} {
		for format, decode := range decoders {
			t.Run(name+"/"+format, func(t *testing.T) {
				t.Parallel()
				want := tc.err
				if format == "yaml" && tc.yamlErr != "" {
					want = tc.yamlErr
				}
				var creds cryptoprov.Credentials
				err := decode([]byte(tc.record), &creds)
				assertIs(t, err, cryptoprov.ErrInvalidCredentials)
				assert.ErrorContains(t, err, want+": invalid provider credentials")
				assert.NotContains(t, fmt.Sprintf("%+v", err), secretValue)
				assert.Equal(t, cryptoprov.Credentials{}, creds, "nothing of the record is kept")
			})
		}
	}
}

func registerCredentialsLoader(t *testing.T, loader cryptoprov.CredentialsLoader) {
	t.Helper()
	require.NoError(t, cryptoprov.Register(credentialsManufacturer, func(cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		t.Error("the loader without credentials was called")
		return nil, errors.New("unexpected")
	}))
	require.NoError(t, cryptoprov.RegisterWithCredentials(credentialsManufacturer, loader))
	t.Cleanup(func() {
		_, err := cryptoprov.Unregister(credentialsManufacturer)
		assert.NoError(t, err)
	})
}

func credentialsConfig(t *testing.T, model string) cryptoprov.TokenConfig {
	t.Helper()
	cfg, err := cryptoprov.ParseTokenConfig("row.yaml", []byte("manufacturer: "+credentialsManufacturer+"\nmodel: "+model+"\n"))
	require.NoError(t, err)
	return cfg
}

func TestLoadProviderWithCredentials(t *testing.T) {
	cfg := credentialsConfig(t, "a")
	creds := awsKeys()

	_, err := cryptoprov.LoadProviderWithCredentials(cfg, creds)
	require.EqualError(t, err, "provider not registered: "+credentialsManufacturer)

	calls := 0
	registerCredentialsLoader(t, func(tc cryptoprov.TokenConfig, c *cryptoprov.Credentials) (cryptoprov.Provider, error) {
		calls++
		assert.Same(t, cfg, tc)
		assert.Same(t, creds, c)
		return newNamedProvider(tc.Manufacturer(), tc.Model()), nil
	})
	err = cryptoprov.RegisterWithCredentials(credentialsManufacturer, nil)
	assertIs(t, err, cryptoprov.ErrDuplicateProvider)

	p, err := cryptoprov.LoadProviderWithCredentials(cfg, creds)
	require.NoError(t, err)
	assert.Equal(t, "a", p.Model())
	assert.Equal(t, 1, calls)

	// nothing below reaches a loader, the one without credentials included
	for _, bad := range []*cryptoprov.Credentials{nil, {}, {AWS: &cryptoprov.AWSCredentials{}}} {
		p, err = cryptoprov.LoadProviderWithCredentials(cfg, bad)
		assertIs(t, err, cryptoprov.ErrInvalidCredentials)
		assert.Nil(t, p)
	}
	for _, nilCfg := range []cryptoprov.TokenConfig{nil, (*pinConfig)(nil)} {
		p, err = cryptoprov.LoadProviderWithCredentials(nilCfg, creds)
		assert.EqualError(t, err, "nil token configuration")
		assert.Nil(t, p)
	}
	assert.Equal(t, 1, calls)
}

// TestLoadProviderWithCredentials_NotSupported checks that a provider that
// takes no credentials is refused and not loaded without them.
func TestLoadProviderWithCredentials_NotSupported(t *testing.T) {
	t.Parallel()

	inmem, err := cryptoprov.LoadTokenConfig("inmem")
	require.NoError(t, err)
	p, err := cryptoprov.LoadProviderWithCredentials(inmem, awsKeys())
	assertIs(t, err, cryptoprov.ErrNotSupported)
	assert.EqualError(t, err, "credentials for provider inmem: not supported by the provider")
	assert.Nil(t, p)
}

func TestLoadProviderWithCredentials_LoaderError(t *testing.T) {
	failure := errors.New("refused")
	registerCredentialsLoader(t, func(cryptoprov.TokenConfig, *cryptoprov.Credentials) (cryptoprov.Provider, error) {
		return nil, failure
	})
	p, err := cryptoprov.LoadProviderWithCredentials(credentialsConfig(t, "a"), awsKeys())
	assert.Same(t, failure, err)
	assert.Nil(t, p)
}

// TestRegisterWithCredentials_Refused checks that a nil loader, and a loader
// of a manufacturer without a ProviderLoader, are not registered.
func TestRegisterWithCredentials_Refused(t *testing.T) {
	t.Parallel()

	const name = "credentials-test-refused"
	cfg, err := cryptoprov.ParseTokenConfig("row.yaml", []byte("manufacturer: "+name+"\n"))
	require.NoError(t, err)
	loader := func(cryptoprov.TokenConfig, *cryptoprov.Credentials) (cryptoprov.Provider, error) {
		return nil, errors.New("unexpected")
	}

	err = cryptoprov.RegisterWithCredentials(name, loader)
	require.EqualError(t, err, "provider not registered: "+name)
	_, err = cryptoprov.LoadProviderWithCredentials(cfg, awsKeys())
	require.EqualError(t, err, "provider not registered: "+name)

	require.NoError(t, cryptoprov.Register(name, func(cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
		return nil, errors.New("unexpected")
	}))
	t.Cleanup(func() {
		_, err := cryptoprov.Unregister(name)
		assert.NoError(t, err)
	})
	err = cryptoprov.RegisterWithCredentials(name, nil)
	require.EqualError(t, err, "nil credentials loader: "+name)
	_, err = cryptoprov.LoadProviderWithCredentials(cfg, awsKeys())
	assertIs(t, err, cryptoprov.ErrNotSupported)
}

func TestRegisterWithCredentials_Unregister(t *testing.T) {
	registerCredentialsLoader(t, func(cryptoprov.TokenConfig, *cryptoprov.Credentials) (cryptoprov.Provider, error) {
		return nil, errors.New("unexpected")
	})
	plain, err := cryptoprov.Unregister(credentialsManufacturer)
	require.NoError(t, err)
	_, err = cryptoprov.LoadProviderWithCredentials(credentialsConfig(t, "a"), awsKeys())
	require.EqualError(t, err, "provider not registered: "+credentialsManufacturer)
	// for the cleanup of registerCredentialsLoader
	require.NoError(t, cryptoprov.Register(credentialsManufacturer, plain))
}

// TestLoadProviderWithCredentials_Concurrent overlaps loads of several orgs
// with a registration of another name.
func TestLoadProviderWithCredentials_Concurrent(t *testing.T) {
	registerCredentialsLoader(t, func(tc cryptoprov.TokenConfig, c *cryptoprov.Credentials) (cryptoprov.Provider, error) {
		return newNamedProvider(tc.Manufacturer(), c.AWS.AccessKeyID), nil
	})
	cfg := credentialsConfig(t, "a")

	const orgs = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range orgs {
		wg.Go(func() {
			<-start
			creds := awsKeys()
			creds.AWS.AccessKeyID = fmt.Sprintf("AKID%d", i)
			p, err := cryptoprov.LoadProviderWithCredentials(cfg, creds)
			if assert.NoError(t, err) {
				assert.Equal(t, creds.AWS.AccessKeyID, p.Model())
			}
		})
		wg.Go(func() {
			<-start
			name := fmt.Sprintf("%s-%d", credentialsManufacturer, i)
			assert.NoError(t, cryptoprov.Register(name, func(cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
				return nil, errors.New("unexpected")
			}))
			assert.NoError(t, cryptoprov.RegisterWithCredentials(name, func(cryptoprov.TokenConfig, *cryptoprov.Credentials) (cryptoprov.Provider, error) {
				return nil, errors.New("unexpected")
			}))
			_, err := cryptoprov.Unregister(name)
			assert.NoError(t, err)
		})
	}
	close(start)
	wg.Wait()
}

func TestParseTokenConfig(t *testing.T) {
	t.Parallel()

	for _, ext := range []string{"json", "yaml", "toml"} {
		path := "testdata/inmem_testprov." + ext
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		// the PIN of these files is in another file, which is not read
		c, err := cryptoprov.ParseTokenConfig(path, data)
		assert.EqualError(t, err, "a PIN from a file is not supported: "+path)
		assert.Nil(t, c)
	}

	for name, data := range map[string]string{
		"row.json": `{"Manufacturer": "AWSKMS", "Model": "org", "Pin": "a${HOME}", "Attributes": "Region=eu-west-1"}`,
		"row":      "manufacturer: AWSKMS\nmodel: org\npin: a${HOME}\nattributes: Region=eu-west-1\n",
		"row.toml": "manufacturer = 'AWSKMS'\nmodel = 'org'\npin = 'a${HOME}'\nattributes = 'Region=eu-west-1'\n",
	} {
		c, err := cryptoprov.ParseTokenConfig(name, []byte(data))
		require.NoError(t, err, name)
		assert.Equal(t, "AWSKMS", c.Manufacturer(), name)
		assert.Equal(t, "org", c.Model(), name)
		assert.Equal(t, "a${HOME}", c.Pin(), "%s: a value is not expanded", name)
		assert.Equal(t, "Region=eu-west-1", c.Attributes(), name)
	}

	for _, tc := range []struct {
		name, data, err string
	}{
		{"empty.yaml", "", "empty token configuration: empty.yaml"},
		{"empty.json", "{}", "empty token configuration: empty.json"},
		{"other.yaml", "other: 1\n", "empty token configuration: other.yaml"},
		{"bad.json", "{", "failed to decode token configuration: unable parse JSON: bad.json"},
		{"bad.yaml", "pin: [", "failed to decode token configuration: unable parse YAML: bad.yaml"},
	} {
		c, err := cryptoprov.ParseTokenConfig(tc.name, []byte(tc.data))
		assert.ErrorContains(t, err, tc.err, tc.name)
		assert.Nil(t, c, tc.name)
	}

	// the name is not a location
	c, err := cryptoprov.ParseTokenConfig(filepath.Join(t.TempDir(), "missing.yaml"), []byte("manufacturer: x\n"))
	require.NoError(t, err)
	assert.Equal(t, "x", c.Manufacturer())
}
