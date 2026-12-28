package oauth2client_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"golang.org/x/oauth2"
)

// The sample of doc.go, with a token endpoint that takes the client secret in
// the body of the request.
func ExampleClient_Endpoint() {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.PostFormValue("client_secret") != "secret6789" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"token-of-user","token_type":"Bearer"}`))
	}))
	defer srv.Close()

	client, err := oauth2client.New(&oauth2client.ClientConfig{
		ProviderID:   "github",
		ClientID:     "client5678",
		ClientSecret: "secret6789",
		TokenURL:     srv.URL,
		AuthStyle:    oauth2client.AuthStyleParams,
	})
	if err != nil {
		fmt.Println(err)
		return
	}

	cfg := client.Config()
	conf := &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURL:  cfg.RedirectURL,
		Scopes:       cfg.Scopes,
		Endpoint:     client.Endpoint(),
	}
	httpClient := &http.Client{
		Timeout: 10 * time.Second,
	}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, httpClient)
	token, err := conf.Exchange(ctx, "code")
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(token.AccessToken)
	// Output: token-of-user
}
