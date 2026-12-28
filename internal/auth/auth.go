// Package auth signs users in with OIDC and keeps their sessions in memory.
package auth

import (
	"cmp"
	"context"
	"crypto/rand"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/dmakeienko/tabs/internal/access"
	"github.com/dmakeienko/tabs/internal/config"
)

const (
	sessionCookie = "__Host-tabs_session"
	loginCookie   = "__Host-tabs_login"
	loginTTL      = 10 * time.Minute
)

type Session struct {
	ID     string // the subject, which stays the same when the email changes
	User   string
	Groups []string
	Admin  bool
	Flash  atomic.Pointer[string]

	idToken string
	expires time.Time
}

type Auth struct {
	cfg    *config.Config
	secret string
	client *http.Client

	providerMu sync.Mutex
	provider   *oidc.Provider

	mu       sync.Mutex
	sessions map[string]*Session

	// SlashGroups is set when the provider sends full group paths.
	SlashGroups atomic.Bool
}

func New(cfg *config.Config) (*Auth, error) {
	a := &Auth{
		cfg:      cfg,
		client:   &http.Client{Timeout: 10 * time.Second},
		sessions: map[string]*Session{},
	}
	if ref := cfg.OIDC.ClientSecret; ref != "" {
		var err error
		if a.secret, err = config.ResolveRef(ref, cfg.Server.SecretsDir); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// discover runs on first use, so Tabs starts while the provider is down.
func (a *Auth) discover() (*oidc.Provider, oauth2.Config, error) {
	a.providerMu.Lock()
	defer a.providerMu.Unlock()
	if a.provider == nil {
		p, err := oidc.NewProvider(oidc.ClientContext(context.Background(), a.client), a.cfg.OIDC.Issuer)
		if err != nil {
			return nil, oauth2.Config{}, err
		}
		a.provider = p
	}
	return a.provider, oauth2.Config{
		ClientID:     a.cfg.OIDC.ClientID,
		ClientSecret: a.secret,
		Endpoint:     a.provider.Endpoint(),
		RedirectURL:  a.cfg.Server.ExternalURL + "/auth/callback",
		Scopes:       a.cfg.OIDC.Scopes,
	}, nil
}

func (a *Auth) Login(w http.ResponseWriter, r *http.Request) {
	_, oauth, err := a.discover()
	if err != nil {
		slog.Error("OIDC discovery failed", "error", err)
		http.Error(w, "The sign-in provider is unavailable.", http.StatusBadGateway)
		return
	}
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	setCookie(w, loginCookie, state+"."+nonce+"."+verifier, loginTTL)
	http.Redirect(w, r, oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusSeeOther)
}

func (a *Auth) Callback(w http.ResponseWriter, r *http.Request) {
	fail := func(reason string, err error) {
		slog.Warn("sign-in failed", "reason", reason, "error", err)
		http.Error(w, "Sign-in failed. Go to /login to try again.", http.StatusUnauthorized)
	}
	var parts []string
	if c, err := r.Cookie(loginCookie); err == nil {
		parts = strings.Split(c.Value, ".")
	}
	setCookie(w, loginCookie, "", -1)
	if len(parts) != 3 || parts[0] == "" || r.URL.Query().Get("state") != parts[0] {
		fail("state mismatch", nil)
		return
	}
	provider, oauth, err := a.discover()
	if err != nil {
		fail("discovery", err)
		return
	}
	ctx := oidc.ClientContext(r.Context(), a.client)
	token, err := oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(parts[2]))
	if err != nil {
		fail("code exchange", err)
		return
	}
	raw, _ := token.Extra("id_token").(string)
	idToken, err := provider.Verifier(&oidc.Config{ClientID: oauth.ClientID}).Verify(ctx, raw)
	if err != nil {
		fail("ID token", err)
		return
	}
	if idToken.Nonce != parts[1] {
		fail("nonce mismatch", nil)
		return
	}
	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		fail("claims", err)
		return
	}

	email, _ := claims["email"].(string)
	username, _ := claims["preferred_username"].(string)
	s := &Session{
		ID:      idToken.Subject,
		User:    cmp.Or(email, username, idToken.Subject),
		Groups:  groups(claims, a.cfg.OIDC.GroupsClaim),
		idToken: raw,
		expires: time.Now().Add(a.cfg.Server.SessionTTL),
	}
	s.Admin = access.Intersects(s.Groups, a.cfg.AdminGroups)
	if slices.ContainsFunc(s.Groups, func(g string) bool { return strings.HasPrefix(g, "/") }) {
		a.SlashGroups.Store(true)
		slog.Warn("group names start with \"/\"; turn off full group paths in the provider", "user", s.User)
	}

	id := rand.Text()
	a.mu.Lock()
	for k, old := range a.sessions {
		if time.Now().After(old.expires) {
			delete(a.sessions, k)
		}
	}
	a.sessions[id] = s
	a.mu.Unlock()
	setCookie(w, sessionCookie, id, a.cfg.Server.SessionTTL)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	s := a.session(r)
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	setCookie(w, sessionCookie, "", -1)
	target := "/signed-out"
	if s != nil && a.cfg.OIDC.EndSession {
		if u := a.endSessionURL(s.idToken); u != "" {
			target = u
		}
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (a *Auth) endSessionURL(idToken string) string {
	provider, oauth, err := a.discover()
	if err != nil {
		return ""
	}
	var metadata struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if provider.Claims(&metadata) != nil || metadata.EndSession == "" {
		return ""
	}
	u, err := url.Parse(metadata.EndSession)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("client_id", oauth.ClientID)
	q.Set("id_token_hint", idToken)
	q.Set("post_logout_redirect_uri", a.cfg.Server.ExternalURL+"/signed-out")
	u.RawQuery = q.Encode()
	return u.String()
}

// Require passes the session to next, or sends the browser to sign in.
func (a *Auth) Require(next func(http.ResponseWriter, *http.Request, *Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s := a.session(r); s != nil {
			next(w, r, s)
			return
		}
		if r.Header.Get("HX-Request") != "" {
			w.Header().Set("HX-Redirect", "/login")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	}
}

// RequireAsset is Require for images and the like. It does not redirect, because
// that would start a sign-in for every asset of an expired session.
func (a *Auth) RequireAsset(next func(http.ResponseWriter, *http.Request, *Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := a.session(r)
		if s == nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next(w, r, s)
	}
}

func (a *Auth) session(r *http.Request) *Session {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions[c.Value]
	if s == nil || time.Now().After(s.expires) {
		return nil
	}
	return s
}

// groups reads a claim by name, or by a dotted path such as realm_access.roles.
func groups(claims map[string]any, path string) []string {
	value, ok := claims[path]
	if !ok {
		value = claims
		for key := range strings.SplitSeq(path, ".") {
			m, _ := value.(map[string]any)
			value = m[key]
		}
	}
	var out []string
	switch v := value.(type) {
	case string:
		out = []string{v}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func setCookie(w http.ResponseWriter, name, value string, ttl time.Duration) {
	maxAge := int(ttl.Seconds())
	if ttl < 0 {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}
