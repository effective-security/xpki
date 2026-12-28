// Package oauth2client holds the configuration model and registry for OAuth2
// and OpenID Connect identity-provider clients, looked up by provider id,
// email or email domain, and a helper to build token-endpoint requests. It
// does not run the authorization-code flow itself: Client.Endpoint gives
// golang.org/x/oauth2 the URLs and the auth style of the provider.
//
//	cfg := client.Config()
//	conf := &oauth2.Config{
//		ClientID:     cfg.ClientID,
//		ClientSecret: cfg.ClientSecret,
//		RedirectURL:  cfg.RedirectURL,
//		Scopes:       cfg.Scopes,
//		Endpoint:     client.Endpoint(),
//	}
//	// an http.Client with a timeout; the default one has none
//	ctx = context.WithValue(ctx, oauth2.HTTPClient, httpClient)
//	token, err := conf.Exchange(ctx, code)
package oauth2client
