package oauth2client_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func TestClientEndpoint(t *testing.T) {
	t.Parallel()

	const authURL = "https://issuer.example.test/authorize"
	const tokenURL = "https://issuer.example.test/token"

	for _, tc := range []struct {
		name  string
		style oauth2client.AuthStyle
		want  oauth2.AuthStyle
	}{
		{
			name:  "not set",
			style: "",
			want:  oauth2.AuthStyleAutoDetect,
		},
		{
			name:  "header",
			style: "header",
			want:  oauth2.AuthStyleInHeader,
		},
		{
			name:  "params",
			style: "params",
			want:  oauth2.AuthStyleInParams,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client, err := oauth2client.New(&oauth2client.ClientConfig{
				AuthURL:   authURL,
				TokenURL:  tokenURL,
				AuthStyle: tc.style,
			})
			require.NoError(t, err)
			assert.Equal(t, oauth2.Endpoint{
				AuthURL:   authURL,
				TokenURL:  tokenURL,
				AuthStyle: tc.want,
			}, client.Endpoint())
			assert.Equal(t, tc.style, client.Config().AuthStyle)
		})
	}
}

func TestAuthStyleNotSupported(t *testing.T) {
	t.Parallel()

	for _, style := range []oauth2client.AuthStyle{"Header", "body", " params", "1"} {
		cfg := &oauth2client.ClientConfig{
			ProviderID: "github",
			AuthStyle:  style,
		}
		want := `OAuth client "github": unsupported auth_style "` + string(style) + `": expected "header" or "params"`

		_, err := oauth2client.New(cfg)
		require.EqualError(t, err, want)

		_, err = oauth2client.NewProvider(&oauth2client.Config{
			Clients: []*oauth2client.ClientConfig{cfg},
		})
		require.EqualError(t, err, want)
	}
}

func TestAuthStyleFromFile(t *testing.T) {
	t.Parallel()

	for _, file := range []string{"testdata/oauth.yaml", "testdata/oauth.toml"} {
		p, err := oauth2client.LoadProvider(file)
		require.NoError(t, err)
		assert.Equal(t, oauth2.AuthStyleAutoDetect, p.ClientForProvider("github").Endpoint().AuthStyle, file)
		assert.Equal(t, oauth2.AuthStyleInParams, p.ClientForProvider("custom").Endpoint().AuthStyle, file)
	}
}

// A code can be used once, so an exchange that fails must not be sent again:
// the second answer would hide the first. golang.org/x/oauth2 sends it again
// when it is not told the auth style.
func TestAuthStyleRequestsOfFailedExchange(t *testing.T) {
	t.Parallel()

	const clientID = "client5678"
	const clientSecret = "secret6789"

	for _, tc := range []struct {
		name  string
		style oauth2client.AuthStyle
		// wantCode is the error of the answer the caller gets
		wantCode     string
		wantRequests int32
		wantHeader   bool
	}{
		{
			name:         "not set",
			style:        "",
			wantCode:     "invalid_grant",
			wantRequests: 2,
			wantHeader:   true,
		},
		{
			name:         "header",
			style:        oauth2client.AuthStyleHeader,
			wantCode:     "server_error",
			wantRequests: 1,
			wantHeader:   true,
		},
		{
			name:         "params",
			style:        oauth2client.AuthStyleParams,
			wantCode:     "server_error",
			wantRequests: 1,
			wantHeader:   false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// fails with the code spent, then refuses the spent code
			var requests atomic.Int32
			var firstInHeader, firstInParams atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if requests.Add(1) > 1 {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
					return
				}
				id, secret, ok := r.BasicAuth()
				firstInHeader.Store(ok && id == clientID && secret == clientSecret)
				firstInParams.Store(r.PostFormValue("client_id") == clientID &&
					r.PostFormValue("client_secret") == clientSecret)
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"error":"server_error"}`))
			}))
			t.Cleanup(srv.Close)

			client, err := oauth2client.New(&oauth2client.ClientConfig{
				ClientID:     clientID,
				ClientSecret: clientSecret,
				TokenURL:     srv.URL,
				AuthStyle:    tc.style,
			})
			require.NoError(t, err)

			conf := &oauth2.Config{
				ClientID:     clientID,
				ClientSecret: clientSecret,
				Endpoint:     client.Endpoint(),
			}
			_, err = conf.Exchange(t.Context(), "code")
			var answer *oauth2.RetrieveError
			require.ErrorAs(t, err, &answer)
			assert.Equal(t, tc.wantCode, answer.ErrorCode)
			assert.Equal(t, tc.wantRequests, requests.Load())
			assert.Equal(t, tc.wantHeader, firstInHeader.Load())
			assert.Equal(t, !tc.wantHeader, firstInParams.Load())
		})
	}
}
