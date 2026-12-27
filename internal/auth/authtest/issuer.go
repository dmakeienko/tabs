// Package authtest is an in-process OIDC issuer for tests.
package authtest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type Issuer struct {
	URL string
	// Claims are added to the ID token and override the defaults.
	Claims map[string]any

	challenge string
	nonce     string
}

func New(t *testing.T) *Issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	i := &Issuer{}
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{
			"issuer":                 i.URL,
			"authorization_endpoint": i.URL + "/authorize",
			"token_endpoint":         i.URL + "/token",
			"jwks_uri":               i.URL + "/keys",
			"end_session_endpoint":   i.URL + "/logout",
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != i.challenge {
			http.Error(w, "invalid verifier", http.StatusBadRequest)
			return
		}
		claims := map[string]any{
			"iss": i.URL, "aud": "tabs", "sub": "1", "nonce": i.nonce,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		}
		maps.Copy(claims, i.Claims)
		payload, _ := json.Marshal(claims)
		signed, err := signer.Sign(payload)
		if err != nil {
			t.Error(err)
			return
		}
		token, _ := signed.CompactSerialize()
		reply(w, map[string]any{"access_token": "a", "token_type": "Bearer", "id_token": token})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	i.URL = srv.URL
	return i
}

// Authorize plays the sign-in page: it takes the redirect to the authorization
// endpoint and returns the callback path.
func (i *Issuer) Authorize(t *testing.T, location string) string {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("nonce") == "" {
		t.Fatalf("weak authorization request: %s", location)
	}
	i.challenge, i.nonce = q.Get("code_challenge"), q.Get("nonce")
	return "/auth/callback?code=c&state=" + url.QueryEscape(q.Get("state"))
}
