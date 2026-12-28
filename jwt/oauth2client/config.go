package oauth2client

import (
	"slices"

	"github.com/effective-security/x/configloader"
	"golang.org/x/oauth2"
)

// Config provides OAuth2 configuration for supported clients
type Config struct {
	// Clients provides a list of supported clients
	Clients []*ClientConfig `json:"clients" yaml:"clients"`
}

// AuthStyle is how a provider takes the client ID and secret at its token
// endpoint. The empty value leaves it to golang.org/x/oauth2 to find out: it
// sends them in the header and, after any error, sends the whole request again
// with them in the body. An authorization code can be used once, so the answer
// to the second request may hide why the first one failed. Set the style of a
// provider that is known.
type AuthStyle string

const (
	// AuthStyleHeader sends the client ID and secret with HTTP Basic
	// authentication (client_secret_basic of OpenID Connect)
	AuthStyleHeader AuthStyle = "header"
	// AuthStyleParams sends the client ID and secret in the body of the
	// request (client_secret_post of OpenID Connect)
	AuthStyleParams AuthStyle = "params"
)

// oauth2Style returns the value of golang.org/x/oauth2 for s, and false for a
// style that is not supported.
func (s AuthStyle) oauth2Style() (oauth2.AuthStyle, bool) {
	switch s {
	case "":
		return oauth2.AuthStyleAutoDetect, true
	case AuthStyleHeader:
		return oauth2.AuthStyleInHeader, true
	case AuthStyleParams:
		return oauth2.AuthStyleInParams, true
	default:
		return oauth2.AuthStyleAutoDetect, false
	}
}

// ClientConfig provides OAuth2 configuration
type ClientConfig struct {
	// Disabled specifies if the client is disabled
	Disabled bool `json:"disabled" yaml:"disabled"`
	// ProviderID specifies Auth.Provider ID
	ProviderID string `json:"provider_id" yaml:"provider_id"`
	// ClientID specifies client ID
	ClientID string `json:"client_id" yaml:"client_id"`
	// ClientSecret specifies client secret
	ClientSecret string `json:"client_secret" yaml:"client_secret"`
	// Scopes specifies the list of scopes
	Scopes []string `json:"scopes" yaml:"scopes"`
	// ResponseType specifies the response type, default is "code"
	ResponseType string `json:"response_type" yaml:"response_type"`
	// JwksURL specifies the JWKS URL of the JWT issuer. This package does
	// not fetch it; it is kept for callers that verify the issuer's tokens,
	// for example with jwt.NewParser and ParserConfig.JWKSURI
	JwksURL string `json:"jwks_url" yaml:"jwks_url"`
	// AuthURL specifies auth URL
	AuthURL string `json:"auth_url" yaml:"auth_url"`
	// TokenURL specifies token URL
	TokenURL string `json:"token_url"  yaml:"token_url"`
	// AuthStyle specifies how the client ID and secret are sent to TokenURL:
	// header or params. When it is empty, golang.org/x/oauth2 tries both, and
	// sends a request that fails twice. New refuses any other value
	AuthStyle AuthStyle `json:"auth_style" yaml:"auth_style"`
	// UserinfoURL specifies userinfo URL
	UserinfoURL string `json:"userinfo_url"  yaml:"userinfo_url"`
	// WellknownURL specifies URL for wellknown info
	WellknownURL string `json:"wellknown"  yaml:"wellknown"`
	// RedirectURL specifies redirect URL
	RedirectURL string `json:"redirect_url"  yaml:"redirect_url"`
	// PubKey specifies PEM encoded RSA Public Key of the JWT issuer. New
	// parses it and Client.PublicKey returns it; this package does not
	// verify tokens with it
	PubKey string `json:"pubkey" yaml:"pubkey"`
	// Prompt parameter, such as `consent`
	Prompt string `json:"prompt" yaml:"prompt"`
	// Audience of JWT token
	Audience string `json:"audience" yaml:"audience"`
	// Issuer of JWT token
	Issuer string `json:"issuer" yaml:"issuer"`
	// IDPParam specifies the IDP parameters
	IDPParam *IDPParam `json:"idp_param" yaml:"idp_param"`
	// Domains specifies the list of domains to filter by
	Domains []string `json:"domains" yaml:"domains"`
	// Emails specifies the list of emails to filter by
	Emails []string `json:"emails" yaml:"emails"`
}

// IDPParam is a struct for IDP parameter
type IDPParam struct {
	// Name specifies the name of the IDP parameter: idpuser.email|identity_provider
	Name string `json:"name" yaml:"name"`
	// Value specifies the value the IDP parameter: email|domain|{value}
	Value string `json:"value" yaml:"value"`
}

// clone returns a deep copy of the configuration, so that a Client and its
// callers never share slices or the IDPParam with each other.
func (c *ClientConfig) clone() *ClientConfig {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Scopes = slices.Clone(c.Scopes)
	cp.Domains = slices.Clone(c.Domains)
	cp.Emails = slices.Clone(c.Emails)
	if c.IDPParam != nil {
		idp := *c.IDPParam
		cp.IDPParam = &idp
	}
	return &cp
}

// LoadConfig returns configuration loaded from a file
func LoadConfig(file string) (*Config, error) {
	config := new(Config)
	if file == "" {
		return config, nil
	}
	err := configloader.UnmarshalAndExpand(file, config)
	if err != nil {
		return nil, err
	}
	return config, nil
}

// Load returns new Provider
func Load(cfgfile string) ([]*Client, error) {
	cfg, err := LoadConfig(cfgfile)
	if err != nil {
		return nil, err
	}

	list := make([]*Client, 0, len(cfg.Clients))
	for _, c := range cfg.Clients {
		if c.Disabled {
			continue
		}
		client, err := New(c)
		if err != nil {
			return nil, err
		}
		list = append(list, client)
	}

	return list, nil
}

// LoadClient returns a single `Client` loaded from config
func LoadClient(file string) (*Client, error) {
	config := new(ClientConfig)
	err := configloader.UnmarshalAndExpand(file, config)
	if err != nil {
		return nil, err
	}
	return New(config)
}
