package web

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// allowLoopback lets a test reach its httptest servers.
func allowLoopback(t *testing.T) {
	t.Helper()
	old := iconAddressAllowed
	iconAddressAllowed = func(netip.Addr) bool { return true }
	t.Cleanup(func() { iconAddressAllowed = old })
}

func TestIconAddressAllowed(t *testing.T) {
	for address, want := range map[string]bool{
		"10.1.2.3": true, "192.168.0.5": true, "93.184.216.34": true, "fd00::1": true,
		"127.0.0.1": false, "::1": false, "169.254.169.254": false, "fe80::1": false, "0.0.0.0": false,
	} {
		if got := iconAddressAllowed(netip.MustParseAddr(address)); got != want {
			t.Errorf("iconAddressAllowed(%s) = %v", address, got)
		}
	}
}

func TestFaviconSkipsLoopback(t *testing.T) {
	var hits atomic.Int32
	tool := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer tool.Close()
	if _, _, err := newFavicons().download(t.Context(), tool.URL); err == nil || hits.Load() != 0 {
		t.Errorf("reached loopback: err = %v, hits = %d", err, hits.Load())
	}
}

func TestFavicons(t *testing.T) {
	allowLoopback(t)
	png := "\x89PNG\r\n\x1a\n"
	tests := []struct {
		name string
		tool http.HandlerFunc
		code int
	}{
		{"icon", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(png)) }, http.StatusOK},
		{"missing", http.NotFound, http.StatusNotFound},
		{"not an image", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, http.StatusNotFound},
		{"sign-in redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://idp.invalid/auth", http.StatusFound)
		}, http.StatusNotFound},
		{"slow", func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(3 * faviconTimeout):
			}
		}, http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var hits atomic.Int32
			tool := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				tt.tool(w, r)
			}))
			defer tool.Close()
			a := newApp(t)
			c := a.signIn("sre")
			c.do(http.MethodPost, "/admin/links", url.Values{"name": {"Tool"}, "url": {tool.URL + "/app"}})
			path := "/favicons/" + a.store.Snapshot().Manual.Links[0].ID

			start := time.Now()
			for range 2 {
				if w := c.do(http.MethodGet, path, nil); w.Code != tt.code {
					t.Fatalf("code = %d, want %d", w.Code, tt.code)
				}
			}
			if n := hits.Load(); n != 1 {
				t.Errorf("the tool was asked %d times", n)
			}
			if d := time.Since(start); d > 2*faviconTimeout {
				t.Errorf("took %v", d)
			}
		})
	}
}

func TestFaviconNeedsAccess(t *testing.T) {
	a := newApp(t)
	admin := a.signIn("sre")
	admin.do(http.MethodPost, "/admin/links", url.Values{"name": {"Tool"}, "url": {"http://tool.invalid"}, "labels": {"prod"}})
	admin.do(http.MethodPost, "/admin/access", url.Values{"label": {"prod"}, "groups": {"sre"}})
	path := "/favicons/" + a.store.Snapshot().Manual.Links[0].ID

	if w := a.signIn("dev").do(http.MethodGet, path, nil); w.Code != http.StatusNotFound || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("hidden link: %d %v", w.Code, w.Header())
	}
	anonymous := &client{app: a}
	if w := anonymous.do(http.MethodGet, path, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("anonymous: %d", w.Code)
	}
}

func TestCategoryIcon(t *testing.T) {
	allowLoopback(t)
	var hits atomic.Int32
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("\x89PNG\r\n\x1a\n"))
	}))
	defer host.Close()
	a := newApp(t)
	admin := a.signIn("sre")
	admin.do(http.MethodPost, "/admin/categories", url.Values{"name": {"CI & CD"}, "iconURL": {host.URL + "/icon.png"}})

	source := string(icons(a.store.Snapshot())["CI & CD"])
	if !strings.HasPrefix(source, "/category-icons?") {
		t.Fatalf("source = %q", source)
	}
	for range 2 {
		if w := admin.do(http.MethodGet, source, nil); w.Code != http.StatusOK || w.Header().Get("Content-Type") != "image/png" {
			t.Fatalf("admin: %d %v", w.Code, w.Header())
		}
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("the address was asked %d times", n)
	}

	user := a.signIn("dev")
	if w := user.do(http.MethodGet, source, nil); w.Code != http.StatusNotFound {
		t.Errorf("category without a visible link: %d", w.Code)
	}
	admin.do(http.MethodPost, "/admin/links", url.Values{"name": {"Tool"}, "url": {"http://tool.invalid"}, "category": {"CI & CD"}})
	if w := user.do(http.MethodGet, source, nil); w.Code != http.StatusOK {
		t.Errorf("category with a visible link: %d", w.Code)
	}
}
