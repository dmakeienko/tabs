// Package web serves the homepage and the admin area.
package web

import (
	"bytes"
	"embed"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/dmakeienko/tabs/internal/auth"
	"github.com/dmakeienko/tabs/internal/config"
	"github.com/dmakeienko/tabs/internal/discovery"
	"github.com/dmakeienko/tabs/internal/store"
)

//go:embed templates static
var files embed.FS

// Version is the released version, set at build time with
// -ldflags "-X github.com/dmakeienko/tabs/internal/web.Version=1.2.3".
var Version = "dev"

var templates = template.Must(template.New("").Funcs(template.FuncMap{
	"join":    strings.Join,
	"initial": initial,
	"version": version,
}).ParseFS(files, "templates/*.html"))

// version names the build in the footer.
func version() string {
	if Version == "dev" {
		return Version
	}
	return "v" + Version
}

// initial stands in for a tool that has no icon.
func initial(name string) string {
	r, size := utf8.DecodeRuneInString(name)
	if size == 0 {
		return ""
	}
	return string(unicode.ToUpper(r))
}

type server struct {
	config *config.Config
	store  *store.Store
	engine *discovery.Engine
	auth   *auth.Auth

	favicons *favicons
}

type view struct {
	Title       string
	User        *auth.Session
	Notice      string
	Error       string
	FileError   string
	SlashGroups bool
	Background  background
	Data        any
}

func New(cfg *config.Config, st *store.Store, engine *discovery.Engine, a *auth.Auth) http.Handler {
	s := &server{config: cfg, store: st, engine: engine, auth: a, favicons: newFavicons()}
	mux := http.NewServeMux()

	mux.Handle("GET /static/", http.FileServerFS(files))
	ok := func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") }
	mux.HandleFunc("GET /healthz", ok)
	mux.HandleFunc("GET /readyz", ok)
	mux.HandleFunc("GET /login", a.Login)
	mux.HandleFunc("GET /auth/callback", a.Callback)
	mux.HandleFunc("POST /logout", a.Logout)
	// Public, because the sign-in page shows it too.
	mux.HandleFunc("GET /background", s.backgroundImage)
	mux.HandleFunc("GET /signed-out", func(w http.ResponseWriter, _ *http.Request) {
		s.render(w, "signedout", view{Title: "Signed out"})
	})
	mux.HandleFunc("GET /{$}", a.Require(s.home))
	mux.HandleFunc("POST /favorites", a.Require(s.favorite))
	mux.HandleFunc("GET /account", a.Require(s.account))
	mux.HandleFunc("GET /favicons/{id}", a.RequireAsset(s.favicon))
	mux.HandleFunc("GET /category-icons", a.RequireAsset(s.categoryIcon))

	admin := func(pattern string, h func(http.ResponseWriter, *http.Request, *auth.Session)) {
		mux.HandleFunc(pattern, a.Require(func(w http.ResponseWriter, r *http.Request, u *auth.Session) {
			if !u.Admin {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			h(w, r, u)
		}))
	}
	admin("GET /admin", func(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
		http.Redirect(w, r, "/admin/links", http.StatusSeeOther)
	})
	admin("GET /admin/links", s.links)
	admin("POST /admin/links", s.saveLink)
	admin("POST /admin/links/delete", s.deleteLink)
	admin("POST /admin/links/reset", s.resetLink)
	admin("GET /admin/providers", s.providers)
	admin("POST /admin/providers", s.saveProvider)
	admin("POST /admin/providers/delete", s.deleteProvider)
	admin("POST /admin/providers/run", s.runProvider)
	admin("GET /admin/rules", s.rules)
	admin("POST /admin/rules", s.saveRule)
	admin("POST /admin/rules/delete", s.deleteRule)
	admin("GET /admin/categories", s.categories)
	admin("POST /admin/categories", s.saveCategory)
	admin("POST /admin/categories/delete", s.deleteCategory)
	admin("GET /admin/access", s.access)
	admin("POST /admin/access", s.saveAccess)
	admin("POST /admin/access/delete", s.deleteAccess)
	admin("GET /admin/appearance", s.appearance)
	admin("POST /admin/appearance", s.saveBackground)

	return secure(cfg, http.MaxBytesHandler(http.NewCrossOriginProtection().Handler(mux), 1<<20))
}

func secure(cfg *config.Config, next http.Handler) http.Handler {
	formAction := "'self'"
	// Signing out of the provider redirects a form submission to it.
	if u, err := url.Parse(cfg.OIDC.Issuer); err == nil && cfg.OIDC.EndSession {
		formAction += " " + u.Scheme + "://" + u.Host
	}
	csp := "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action " + formAction
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) render(w http.ResponseWriter, page string, v view) {
	v.Background = backgroundOf(s.store.Snapshot())
	if v.User != nil {
		if notice := v.User.Flash.Swap(nil); notice != nil {
			v.Notice = *notice
		}
		if v.User.Admin {
			v.SlashGroups = s.auth.SlashGroups.Load()
			if err := s.store.Err(); err != nil {
				v.FileError = err.Error()
			}
		}
	}
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, page, v); err != nil {
		slog.Error("render failed", "page", page, "error", err)
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if v.Error != "" {
		w.WriteHeader(http.StatusUnprocessableEntity)
	}
	_, _ = buf.WriteTo(w)
}

// change applies an admin edit and records who made it.
func (s *server) change(u *auth.Session, action, target string, fn func(*store.Data) error) error {
	if err := s.store.Update(fn); err != nil {
		return err
	}
	slog.Info("admin change", "user", u.User, "action", action, "target", target)
	return nil
}

func done(w http.ResponseWriter, r *http.Request, u *auth.Session, page, notice string) {
	u.Flash.Store(&notice)
	http.Redirect(w, r, page, http.StatusSeeOther)
}
