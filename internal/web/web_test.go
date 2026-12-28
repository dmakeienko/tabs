package web

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/dmakeienko/tabs/internal/auth"
	"github.com/dmakeienko/tabs/internal/auth/authtest"
	"github.com/dmakeienko/tabs/internal/config"
	"github.com/dmakeienko/tabs/internal/discovery"
	"github.com/dmakeienko/tabs/internal/store"
)

type fake []discovery.Record

func (f fake) Records(context.Context) ([]discovery.Record, error) { return f, nil }

type app struct {
	t       *testing.T
	config  string
	handler http.Handler
	store   *store.Store
	issuer  *authtest.Issuer
}

type client struct {
	app     *app
	cookies []*http.Cookie
}

func newApp(t *testing.T) *app {
	t.Helper()
	issuer := authtest.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `version: 1
server: {externalURL: "http://localhost", dataDir: "` + dir + `"}
oidc: {issuer: "` + issuer.URL + `", clientID: tabs, clientSecret: env:TABS_SECRET_OIDC}
adminGroups: [sre]
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TABS_SECRET_OIDC", "oidc-secret")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	a, err := auth.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	engine := discovery.New(st, func(config.Provider, string) discovery.Provider {
		return fake{{Name: "pay.apps.example.com"}}
	})
	return &app{t: t, config: path, handler: New(cfg, st, engine, a), store: st, issuer: issuer}
}

func (c *client) do(method, path string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range c.cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	c.app.handler.ServeHTTP(w, r)
	return w
}

func (a *app) signIn(groups ...string) *client {
	a.t.Helper()
	a.issuer.Claims = map[string]any{"email": "u@example.com", "groups": groups}
	c := &client{app: a}
	w := c.do(http.MethodGet, "/login", nil)
	c.cookies = w.Result().Cookies()
	w = c.do(http.MethodGet, a.issuer.Authorize(a.t, w.Header().Get("Location")), nil)
	c.cookies = w.Result().Cookies()
	if w.Code != http.StatusSeeOther {
		a.t.Fatalf("sign-in: %d %s", w.Code, w.Body)
	}
	return c
}

func (c *client) post(path string, form url.Values) *httptest.ResponseRecorder {
	c.app.t.Helper()
	w := c.do(http.MethodPost, path, form)
	if w.Code != http.StatusSeeOther {
		c.app.t.Fatalf("POST %s: %d %s", path, w.Code, w.Body)
	}
	return w
}

func (c *client) addCategories(names ...string) {
	c.app.t.Helper()
	for _, name := range names {
		c.post("/admin/categories", url.Values{"name": {name}})
	}
}

func (c *client) page(path string) string {
	c.app.t.Helper()
	w := c.do(http.MethodGet, path, nil)
	if w.Code != http.StatusOK {
		c.app.t.Fatalf("GET %s: %d %s", path, w.Code, w.Body)
	}
	return w.Body.String()
}

func TestAdminRoutesAreProtected(t *testing.T) {
	a := newApp(t)
	user, anonymous := a.signIn("developers"), &client{app: a}
	routes := []string{
		"GET /admin", "GET /admin/categories", "POST /admin/categories", "POST /admin/categories/delete", "GET /admin/links", "POST /admin/links", "POST /admin/links/delete", "POST /admin/links/reset",
		"GET /admin/providers", "POST /admin/providers", "POST /admin/providers/delete", "POST /admin/providers/run",
		"GET /admin/rules", "POST /admin/rules", "POST /admin/rules/delete",
		"GET /admin/access", "POST /admin/access", "POST /admin/access/delete",
	}
	for _, route := range routes {
		method, path, _ := strings.Cut(route, " ")
		if code := user.do(method, path, nil).Code; code != http.StatusForbidden {
			t.Errorf("%s as user: %d", route, code)
		}
		if w := anonymous.do(method, path, nil); w.Header().Get("Location") != "/login" {
			t.Errorf("%s anonymous: %d", route, w.Code)
		}
	}
}

func TestCrossOriginPostIsRejected(t *testing.T) {
	a := newApp(t)
	admin := a.signIn("sre")
	r := httptest.NewRequest(http.MethodPost, "/admin/access", strings.NewReader("label=x"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	for _, cookie := range admin.cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	a.handler.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("code = %d", w.Code)
	}
}

func TestRestrictedLinksStayHidden(t *testing.T) {
	a := newApp(t)
	admin, user := a.signIn("sre"), a.signIn("developers")
	admin.addCategories("Monitoring", "Secrets")
	admin.post("/admin/links", url.Values{"name": {"Grafana"}, "url": {"https://grafana.example.com"}, "labels": {"infra"}, "category": {"Monitoring"}})
	admin.post("/admin/links", url.Values{"name": {"Vault"}, "url": {"https://vault.example.com"}, "labels": {"env:prod"}, "category": {"Secrets"}})
	admin.post("/admin/access", url.Values{"label": {"env:*"}, "groups": {"sre"}})

	for _, path := range []string{"/", "/?q=vault", "/?q=prod", "/?q=secrets", "/?group=none"} {
		body := user.page(path)
		if strings.Contains(body, "vault.example.com") || strings.Contains(body, "env:prod") || strings.Contains(body, "<h2>Secrets</h2>") {
			t.Errorf("%s leaks the restricted link", path)
		}
	}
	if body := user.page("/?q=monitor"); !strings.Contains(body, "grafana.example.com") || !strings.Contains(body, "<h2>Monitoring</h2>") {
		t.Errorf("search: %s", body)
	}
	if body := admin.page("/"); !strings.Contains(body, "vault.example.com") || !strings.Contains(body, "<h2>Secrets</h2>") {
		t.Errorf("admin homepage: %s", body)
	}

	id := a.store.Snapshot().Manual.Links[1].ID
	admin.post("/admin/links", url.Values{"id": {id}, "name": {"Vault"}, "url": {"https://vault.example.com"}})
	if body := admin.page("/admin/links"); !strings.Contains(body, "restricted label env:prod was removed") {
		t.Error("no warning for the removed label")
	}
	if w := admin.do(http.MethodPost, "/admin/links", url.Values{"name": {"x"}, "url": {"javascript:alert(1)"}}); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("javascript URL: %d", w.Code)
	}
}

func TestHomeGroupsByCategory(t *testing.T) {
	a := newApp(t)
	admin := a.signIn("sre")
	admin.addCategories("delivery", "Monitoring")
	for name, category := range map[string]string{"Argo": "delivery", "Grafana": "Monitoring", "Wiki": ""} {
		admin.post("/admin/links", url.Values{"name": {name}, "url": {"https://" + name + ".example.com"},
			"labels": {"infra, env:prod, env:test"}, "category": {category}})
	}
	// An unknown grouping, as in an old bookmark, falls back to categories.
	for _, path := range []string{"/", "/?group=key:env"} {
		body := admin.page(path)
		if n := strings.Count(body, `class="card"`); n != 3 {
			t.Errorf("%s: %d cards for 3 links", path, n)
		}
		delivery, monitoring, other := strings.Index(body, "<h2>delivery</h2>"),
			strings.Index(body, "<h2>Monitoring</h2>"), strings.Index(body, "<h2>Other</h2>")
		if delivery < 0 || monitoring < delivery || other < monitoring {
			t.Errorf("%s: headings at %d, %d, %d", path, delivery, monitoring, other)
		}
	}
	if body := admin.page("/?group=none"); strings.Contains(body, "<h2>") || !strings.Contains(body, "Monitoring") {
		t.Errorf("flat list: %s", body)
	}
}

func TestFavorites(t *testing.T) {
	a := newApp(t)
	admin, user := a.signIn("sre"), a.signIn("developers")
	admin.addCategories("Monitoring")
	admin.post("/admin/links", url.Values{"name": {"Grafana"}, "url": {"https://grafana.example.com"}, "category": {"Monitoring"}})
	admin.post("/admin/links", url.Values{"name": {"Wiki"}, "url": {"https://wiki.example.com"}})
	admin.post("/admin/links", url.Values{"name": {"Vault"}, "url": {"https://vault.example.com"}, "labels": {"env:prod"}})
	admin.post("/admin/access", url.Values{"label": {"env:prod"}, "groups": {"sre"}})
	links := a.store.Snapshot().Manual.Links
	wiki, vault := links[1].ID, links[2].ID

	if strings.Contains(user.page("/"), "<h2>Favorites</h2>") {
		t.Error("Favorites heading without a favorite")
	}
	w := user.post("/favorites", url.Values{"id": {wiki}, "on": {"true"}, "q": {"a b"}})
	if got := w.Header().Get("Location"); got != "/?q=a+b" {
		t.Errorf("redirect to %q", got)
	}
	for _, path := range []string{"/", "/?group=label", "/?group=none", "/?order=desc"} {
		body := user.page(path)
		favorites, other := strings.Index(body, "<h2>Favorites</h2>"), strings.Index(body, "grafana.example.com")
		if favorites < 0 || other < favorites || strings.Index(body, "wiki.example.com") > other {
			t.Errorf("%s: favorite is not on top", path)
		}
		if n := strings.Count(body, `class="card"`); n != 2 {
			t.Errorf("%s: %d cards for 2 links", path, n)
		}
	}

	// A link the user cannot see cannot be starred.
	user.post("/favorites", url.Values{"id": {vault}, "on": {"true"}})
	users := a.store.Snapshot().Favorites.Users
	if got := users["1"]; len(got) != 1 || got[0] != wiki {
		t.Errorf("favorites = %v", users)
	}

	user.post("/favorites", url.Values{"id": {wiki}, "on": {"false"}})
	if strings.Contains(user.page("/"), "<h2>Favorites</h2>") || len(a.store.Snapshot().Favorites.Users) != 0 {
		t.Error("favorite was not removed")
	}
}

func TestHomeGroupsByLabel(t *testing.T) {
	a := newApp(t)
	admin := a.signIn("sre")
	admin.addCategories("infra")
	for name, labels := range map[string]string{"Argo": "infra, Apps", "Grafana": "infra", "Wiki": ""} {
		admin.post("/admin/links", url.Values{"name": {name}, "url": {"https://" + name + ".example.com"},
			"labels": {labels}, "category": {"infra"}})
	}
	body := admin.page("/?group=label")
	apps, infra, other := strings.Index(body, "<h2>Apps</h2>"),
		strings.Index(body, "<h2>infra</h2>"), strings.Index(body, "<h2>Other</h2>")
	if apps < 0 || infra < apps || other < infra {
		t.Fatalf("headings at %d, %d, %d", apps, infra, other)
	}
	// Argo is listed under both of its labels, and cards keep their category badge.
	for _, got := range []struct {
		section string
		cards   int
	}{{body[apps:infra], 1}, {body[infra:other], 2}, {body[other:], 1}} {
		if n := strings.Count(got.section, `class="card"`); n != got.cards {
			t.Errorf("%d cards, want %d: %s", n, got.cards, got.section)
		}
	}
	if n := strings.Count(body, `class="badge category"`); n != 4 {
		t.Errorf("%d category badges, want 4", n)
	}
}

func TestDiscoveredLinkOverrideHideReset(t *testing.T) {
	a := newApp(t)
	admin := a.signIn("sre")
	admin.post("/admin/providers", url.Values{
		"id": {"ad"}, "address": {"ldaps://dc.example.com"}, "bindDN": {"cn=x"}, "password": {"hunter2"}, "zones": {"example.com"},
	})
	admin.post("/admin/rules", url.Values{
		"provider": {"ad"}, "op": {"is"}, "type": {"suffix"}, "value": {".apps.example.com"}, "labels": {"apps"},
	})
	if body := admin.do(http.MethodPost, "/admin/providers/run", url.Values{"id": {"ad"}}).Body.String(); !strings.Contains(body, "1 added") {
		t.Fatalf("run: %s", body)
	}
	id := store.LinkID("https://pay.apps.example.com")

	admin.post("/admin/links", url.Values{
		"id": {id}, "discovered": {"1"}, "name": {"Payments"}, "url": {"https://pay.apps.example.com"}, "labels": {"team:pay"},
	})
	o, _ := a.store.Snapshot().Override(id)
	if o.Name != "Payments" || o.URL != "" || len(o.AddLabels) != 1 || len(o.RemoveLabels) != 1 {
		t.Fatalf("override = %+v", o)
	}
	admin.post("/admin/links/delete", url.Values{"id": {id}})
	if strings.Contains(admin.page("/"), "pay.apps.example.com") {
		t.Error("deleted discovered link is still shown")
	}
	admin.post("/admin/links/reset", url.Values{"id": {id}})
	if body := admin.page("/"); !strings.Contains(body, "<strong>pay.apps.example.com</strong>") {
		t.Error("reset link is not back to discovery")
	}
}

func TestAddProvider(t *testing.T) {
	admin := newApp(t).signIn("sre")
	const field = `name="bindDN"`
	list := admin.do(http.MethodGet, "/admin/providers", nil).Body.String()
	if !strings.Contains(list, "Add Provider") || strings.Contains(list, field) {
		t.Error("the list must offer the button and no form")
	}
	choose := admin.do(http.MethodGet, "/admin/providers?add=choose", nil).Body.String()
	if !strings.Contains(choose, "?add=activedirectory") || strings.Contains(choose, field) {
		t.Error("the button must open the choice of providers")
	}
	if body := admin.do(http.MethodGet, "/admin/providers?add=activedirectory", nil).Body.String(); !strings.Contains(body, field) {
		t.Error("choosing a type must show its form")
	}
	w := admin.do(http.MethodPost, "/admin/providers", url.Values{"id": {"ad"}})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), field) {
		t.Errorf("a failed save must keep the form, got %d", w.Code)
	}
}

func TestAddLink(t *testing.T) {
	admin := newApp(t).signIn("sre")
	const field = `name="url"`
	if body := admin.page("/admin/links"); !strings.Contains(body, "Add Link") || strings.Contains(body, field) {
		t.Error("the list must offer the button and no form")
	}
	if body := admin.page("/admin/links?add"); !strings.Contains(body, field) {
		t.Error("the button must open the form")
	}
	w := admin.do(http.MethodPost, "/admin/links", url.Values{"name": {"x"}, "url": {"javascript:alert(1)"}})
	if !strings.Contains(w.Body.String(), field) {
		t.Error("a failed save must keep the form")
	}
}

func TestAddRule(t *testing.T) {
	admin := newApp(t).signIn("sre")
	const field = `name="value"`
	if body := admin.page("/admin/rules"); !strings.Contains(body, "Add Rule") || strings.Contains(body, field) {
		t.Error("the list must offer the button and no form")
	}
	if body := admin.page("/admin/rules?add"); !strings.Contains(body, field) {
		t.Error("the button must open the form")
	}
	for _, form := range []url.Values{{}, {"preview": {"1"}}, {"port": {"x"}}} {
		if body := admin.do(http.MethodPost, "/admin/rules", form).Body.String(); !strings.Contains(body, field) {
			t.Errorf("%v: a failed save or preview must keep the form", form)
		}
	}
}

func TestProviderSecrets(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	a := newApp(t)
	admin := a.signIn("sre")
	form := url.Values{"id": {"ad"}, "address": {"ldaps://dc.example.com"}, "bindDN": {"cn=x"}, "password": {"hunter2"}, "zones": {"example.com"}}
	admin.post("/admin/providers", form)
	if a.store.Snapshot().Secrets.Secrets["ad"] != "hunter2" {
		t.Fatal("secret not stored")
	}
	for _, path := range []string{"/admin/providers", "/admin/providers?edit=ad"} {
		if strings.Contains(admin.page(path), "hunter2") {
			t.Errorf("%s shows the secret", path)
		}
	}

	form.Set("edit", "ad")
	form.Set("password", "")
	form.Set("bindDN", "cn=y")
	admin.post("/admin/providers", form)
	form.Set("address", "ldaps://evil.example.com")
	if w := admin.do(http.MethodPost, "/admin/providers", form); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("address change kept the secret: %d", w.Code)
	}
	operator, err := os.OpenFile(a.config, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = operator.WriteString("providers: [{id: corp, type: activedirectory, address: \"ldaps://corp\", bindDN: x, zones: [z], password: env:TABS_SECRET_CORP}]\n")
	if err := errors.Join(err, operator.Close()); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"env:HOME", "file:../etc/passwd", "env:TABS_SECRET_OIDC", "env:TABS_SECRET_CORP"} {
		form.Set("password", ref)
		if w := admin.do(http.MethodPost, "/admin/providers", form); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("reference %s accepted: %d", ref, w.Code)
		}
	}
	form.Set("password", "env:TABS_SECRET_AD")
	admin.post("/admin/providers", form)
	if _, ok := a.store.Snapshot().Secrets.Secrets["ad"]; ok {
		t.Error("old secret kept next to the reference")
	}
	if strings.Contains(logs.String(), "hunter2") {
		t.Error("secret was logged")
	}
}

func TestConfirmRemoval(t *testing.T) {
	a := newApp(t)
	admin := a.signIn("sre")
	admin.post("/admin/providers", url.Values{
		"id": {"ad"}, "address": {"ldaps://dc.example.com"}, "bindDN": {"cn=x"}, "password": {"p"}, "zones": {"example.com"},
	})
	admin.post("/admin/rules", url.Values{"provider": {"ad"}, "op": {"is"}, "type": {"suffix"}, "value": {".apps.example.com"}})
	run := func(confirm string) string {
		return admin.do(http.MethodPost, "/admin/providers/run", url.Values{"id": {"ad"}, "confirm": {confirm}}).Body.String()
	}
	run("")
	admin.post("/admin/rules/delete", url.Values{"id": {a.store.Snapshot().Settings.Rules[0].ID}})

	approval := regexp.MustCompile(`name="confirm" value="([0-9a-f]+)"`).FindStringSubmatch(run(""))
	if approval == nil {
		t.Fatal("a paused run offers no confirmation")
	}
	if body := run("outdated"); !strings.Contains(body, "The list changed") {
		t.Errorf("outdated confirmation: %s", body)
	}
	if body := run(approval[1]); !strings.Contains(body, "1 removed") {
		t.Errorf("confirmation: %s", body)
	}
}

func TestCategories(t *testing.T) {
	a := newApp(t)
	admin := a.signIn("sre")
	admin.addCategories("Billing", "Unused")
	admin.post("/admin/categories", url.Values{"name": {"Money"}, "iconURL": {"https://example.com/money.svg"}})
	for _, name := range []string{"", "money", "Money", "other"} {
		if w := admin.do(http.MethodPost, "/admin/categories", url.Values{"name": {name}}); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("name %q: %d", name, w.Code)
		}
	}

	// The other forms only offer the categories, and take no other ones.
	for _, path := range []string{"/admin/rules?add", "/admin/links?add"} {
		body := admin.page(path)
		if !strings.Contains(body, `<option value="Money">`) || strings.Contains(body, "iconFile") {
			t.Errorf("%s: %s", path, body)
		}
	}
	admin.post("/admin/providers", url.Values{
		"id": {"ad"}, "address": {"ldaps://dc.example.com"}, "bindDN": {"cn=x"}, "password": {"p"}, "zones": {"example.com"},
	})
	// The page links to the copy that Tabs serves, not to the address.
	const shown = `src="/category-icons?name=Money&amp;`
	rule := url.Values{"provider": {"ad"}, "op": {"is"}, "type": {"suffix"}, "value": {".apps.example.com"}, "category": {"Nope"}}
	link := url.Values{"name": {"Wiki"}, "url": {"https://wiki.example.com"}, "category": {"Nope"}}
	for path, form := range map[string]url.Values{"/admin/rules": rule, "/admin/links": link} {
		if w := admin.do(http.MethodPost, path, form); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("unknown category on %s: %d", path, w.Code)
		}
	}
	rule.Set("category", "Money")
	admin.post("/admin/rules", rule)
	admin.do(http.MethodPost, "/admin/providers/run", url.Values{"id": {"ad"}})
	if body := admin.page("/"); !strings.Contains(body, shown) || !strings.Contains(body, "<h2>Money</h2>") {
		t.Errorf("home: %s", body)
	}

	// A discovered link can move to another category, and back to its rule's.
	id := a.store.Snapshot().Discovered()[0].ID
	link = url.Values{"id": {id}, "name": {"pay.apps.example.com"}, "url": {"https://pay.apps.example.com"},
		"category": {"Billing"}, "discovered": {"1"}}
	admin.post("/admin/links", link)
	if body := admin.page("/"); !strings.Contains(body, "<h2>Billing</h2>") {
		t.Errorf("override: %s", body)
	}
	link.Set("category", "")
	admin.post("/admin/links", link)
	if body := admin.page("/"); !strings.Contains(body, "<h2>Money</h2>") {
		t.Errorf("back to the rule: %s", body)
	}

	// Saving again keeps the icon until it is removed.
	admin.post("/admin/categories", url.Values{"name": {"Money"}, "edit": {"1"}})
	if body := admin.page("/admin/categories"); !strings.Contains(body, shown) {
		t.Errorf("icon lost: %s", body)
	}
	admin.post("/admin/categories", url.Values{"name": {"Money"}, "edit": {"1"}, "removeIcon": {"1"}})
	if body := admin.page("/admin/categories"); strings.Contains(body, shown) {
		t.Errorf("icon not removed: %s", body)
	}

	if w := admin.do(http.MethodPost, "/admin/categories/delete", url.Values{"name": {"Money"}}); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("deleted a category in use: %d", w.Code)
	}
	admin.post("/admin/categories/delete", url.Values{"name": {"Unused"}})
	if names := categoryNames(a.store.Snapshot()); strings.Join(names, ",") != "Billing,Money" {
		t.Errorf("categories: %v", names)
	}
}

func TestAccountListsOwnGroups(t *testing.T) {
	a := newApp(t)
	user := a.signIn("qa", "developers")
	body := user.page("/account")
	first, second := strings.Index(body, "<td>developers</td>"), strings.Index(body, "<td>qa</td>")
	if first < 0 || second < first {
		t.Errorf("groups missing or unsorted: %s", body)
	}
	if !strings.Contains(body, `href="/account" aria-current="page"`) || strings.Contains(body, `href="/admin/`) {
		t.Error("a user's navigation must have My Account and no admin tabs")
	}
	if body := a.signIn("sre").page("/account"); !strings.Contains(body, "<td>sre</td>") || !strings.Contains(body, `href="/admin/links"`) {
		t.Errorf("admin account page: %s", body)
	}
	if body := a.signIn().page("/account"); !strings.Contains(body, "You are not in any groups.") {
		t.Errorf("no groups: %s", body)
	}
	if w := (&client{app: a}).do(http.MethodGet, "/account", nil); w.Header().Get("Location") != "/login" {
		t.Errorf("anonymous: %d", w.Code)
	}
}

func TestFooterShowsVersionAndChangelog(t *testing.T) {
	a := newApp(t)
	previous := Version
	t.Cleanup(func() { Version = previous })
	for set, shown := range map[string]string{"dev": "Tabs dev<", "1.2.3": "Tabs v1.2.3<"} {
		Version = set
		page := a.signIn("developers").page("/account")
		for _, want := range []string{shown, "https://github.com/dmakeienko/tabs/blob/main/CHANGELOG.md"} {
			if !strings.Contains(page, want) {
				t.Errorf("version %q: page lacks %q", set, want)
			}
		}
	}
}
