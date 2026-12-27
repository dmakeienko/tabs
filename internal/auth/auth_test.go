package auth

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dmakeienko/tabs/internal/auth/authtest"
	"github.com/dmakeienko/tabs/internal/config"
)

func TestCallback(t *testing.T) {
	issuer := authtest.New(t)
	issuer.Claims = map[string]any{"email": "a@example.com", "realm_access": map[string]any{"roles": []string{"sre", "/x"}}}
	a, err := New(&config.Config{
		Server:      config.Server{ExternalURL: "http://localhost", SessionTTL: time.Hour},
		OIDC:        config.OIDC{Issuer: issuer.URL, ClientID: "tabs", GroupsClaim: "realm_access.roles"},
		AdminGroups: []string{"sre"},
	})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		tamper func(path string, cookie []string) (string, []string)
		ok     bool
	}{
		{"valid", func(p string, c []string) (string, []string) { return p, c }, true},
		{"wrong state", func(p string, c []string) (string, []string) { return p + "x", c }, false},
		{"wrong nonce", func(p string, c []string) (string, []string) { c[1] = "x"; return p, c }, false},
		{"wrong verifier", func(p string, c []string) (string, []string) { c[2] = strings.Repeat("x", 43); return p, c }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			a.Login(w, httptest.NewRequest(http.MethodGet, "/login", nil))
			login := w.Result().Cookies()[0]
			path, parts := tt.tamper(issuer.Authorize(t, w.Header().Get("Location")), strings.Split(login.Value, "."))
			login.Value = strings.Join(parts, ".")

			r := httptest.NewRequest(http.MethodGet, path, nil)
			r.AddCookie(login)
			w = httptest.NewRecorder()
			a.Callback(w, r)

			i := slices.IndexFunc(w.Result().Cookies(), func(c *http.Cookie) bool { return c.Name == sessionCookie })
			if !tt.ok {
				if w.Code != http.StatusUnauthorized || i >= 0 {
					t.Fatalf("code = %d, session cookie at %d", w.Code, i)
				}
				return
			}
			if i < 0 {
				t.Fatalf("no session: %d %s", w.Code, w.Body)
			}
			c := w.Result().Cookies()[i]
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
				t.Errorf("weak cookie: %v", c)
			}
			r = httptest.NewRequest(http.MethodGet, "/", nil)
			r.AddCookie(c)
			s := a.session(r)
			if s == nil || s.User != "a@example.com" || !s.Admin || !a.SlashGroups.Load() {
				t.Errorf("session = %+v", s)
			}
		})
	}
}

func TestGroups(t *testing.T) {
	claims := map[string]any{"https://x.io/groups": []any{"a"}, "one": "b"}
	for path, want := range map[string][]string{"https://x.io/groups": {"a"}, "one": {"b"}, "missing.path": nil} {
		if got := groups(claims, path); !slices.Equal(got, want) {
			t.Errorf("groups(%q) = %v, want %v", path, got, want)
		}
	}
}
