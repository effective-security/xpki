package oauth2client_test

import (
	"testing"

	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Config(t *testing.T) {
	_, err := oauth2client.LoadConfig("testdata/missing.yaml")
	require.Error(t, err)
	assert.Equal(t, "unable to read file: open testdata/missing.yaml: no such file or directory", err.Error())

	_, err = oauth2client.LoadConfig("testdata/oauth_corrupted.1.yaml")
	require.Error(t, err)
	assert.Equal(t, `unable parse YAML: testdata/oauth_corrupted.1.yaml: yaml: line 2: mapping values are not allowed in this context`, err.Error())

	_, err = oauth2client.LoadConfig("testdata/oauth_corrupted.2.yaml")
	require.Error(t, err)
	assert.Equal(t, `unable parse YAML: testdata/oauth_corrupted.2.yaml: yaml: line 5: did not find expected key`, err.Error())

	cfg, err := oauth2client.LoadConfig("testdata/oauth.yaml")
	require.NoError(t, err)
	require.NotNil(t, cfg)
	require.Len(t, cfg.Clients, 2)
	cliCfg := cfg.Clients[0]
	assert.Equal(t, 2, len(cliCfg.Scopes))
	assert.Equal(t, "github", cliCfg.ProviderID)
	assert.Equal(t, "client5678", cliCfg.ClientID)
	assert.Equal(t, "secret6789", cliCfg.ClientSecret)
	assert.Equal(t, "https://github.com/login/oauth/authorize", cliCfg.AuthURL)

	cfgTOML, err := oauth2client.LoadConfig("testdata/oauth.toml")
	require.NoError(t, err)
	assert.Equal(t, cfg, cfgTOML)

	p, err := oauth2client.New(&oauth2client.ClientConfig{})
	require.NoError(t, err)
	assert.NotNil(t, p.Config())
	p.SetPubKey(nil)
	p.SetClientSecret("foo")

	_, err = oauth2client.New(&oauth2client.ClientConfig{
		PubKey: "invalid",
	})
	require.Error(t, err)
	assert.Equal(t, `unable to parse Public Key: "invalid": key must be PEM encoded`, err.Error())
}

func Test_Load(t *testing.T) {
	_, err := oauth2client.Load("testdata/missing.yaml")
	require.Error(t, err)
	assert.Equal(t, "unable to read file: open testdata/missing.yaml: no such file or directory", err.Error())

	_, err = oauth2client.Load("testdata/oauth_corrupted.1.yaml")
	require.Error(t, err)

	_, err = oauth2client.Load("testdata/oauth_corrupted.2.yaml")
	require.Error(t, err)

	_, err = oauth2client.Load("testdata/oauth.yaml")
	require.NoError(t, err)

	_, err = oauth2client.Load("")
	require.NoError(t, err)
}

func Test_LoadClient(t *testing.T) {
	_, err := oauth2client.LoadClient("testdata/missing.yaml")
	assert.EqualError(t, err, "unable to read file: open testdata/missing.yaml: no such file or directory")

	c, err := oauth2client.LoadClient("testdata/client.yaml")
	require.NoError(t, err)
	assert.Equal(t, "github", c.Config().ProviderID)
}

func TestProvider(t *testing.T) {
	p, err := oauth2client.LoadProvider("testdata/oauth.yaml")
	require.NoError(t, err)

	assert.Len(t, p.ClientNames(), 1)
	assert.Len(t, p.Domains(), 1)

	for _, c := range p.ClientNames() {
		assert.NotEmpty(t, p.Client(c))
	}
	for _, c := range p.Domains() {
		assert.NotEmpty(t, p.ClientForDomain(c))
	}
	assert.NotNil(t, p.ClientForDomain("custom.com"))
	assert.Nil(t, p.ClientForDomain("foo.com"))

	cfg, err := oauth2client.LoadConfig("testdata/oauth.yaml")
	require.NoError(t, err)

	p, err = oauth2client.NewProvider(cfg)
	require.NoError(t, err)

	assert.Len(t, p.ClientNames(), 1)
	assert.Len(t, p.Domains(), 1)
	assert.Len(t, p.Emails(), 1)

	for _, c := range p.ClientNames() {
		assert.NotEmpty(t, p.Client(c))
	}
	for _, c := range p.Domains() {
		assert.NotEmpty(t, p.ClientForDomain(c))
	}
	for _, c := range p.Emails() {
		assert.NotEmpty(t, p.ClientForEmail(c))
	}
	cl := p.ClientForDomain("custom.com")
	require.NotNil(t, cl)
	cl = p.ClientForEmail("denis@custom.com")
	require.NotNil(t, cl)
	cl = p.ClientForEmail("denis@customalias.com")
	require.NotNil(t, cl)

	// XPKI-082: values that are not local@domain addresses must not be
	// looked up as a domain
	for _, invalid := range []string{"", "custom.com", "@custom.com", "denis@", "@", "denis", "a@b@custom.com", "denis@custom.com@"} {
		assert.Nil(t, p.ClientForEmail(invalid), "email=%q", invalid)
	}
	assert.Nil(t, p.ClientForEmail("denis@unknown.com"))
	clcfg := cl.Config()
	require.NotNil(t, clcfg)
	assert.Equal(t, "consent", clcfg.Prompt)
}
