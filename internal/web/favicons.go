package web

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dmakeienko/tabs/internal/access"
	"github.com/dmakeienko/tabs/internal/auth"
	"github.com/dmakeienko/tabs/internal/store"
)

const (
	faviconTimeout = 2 * time.Second
	faviconTTL     = 24 * time.Hour
	// A tool without an icon, or one that was down, is asked again sooner.
	faviconMissTTL = time.Hour
	maxFaviconSize = 256 << 10
)

type favicon struct {
	ready   chan struct{} // closed when the fields below are set
	content []byte        // empty if the tool has no usable icon
	kind    string
	expires time.Time
}

// favicons fetches the icon at each address once per TTL, for all users.
type favicons struct {
	client *http.Client

	mu    sync.Mutex
	byURL map[string]*favicon
}

// iconAddressAllowed keeps link addresses from reaching the server itself or
// cloud metadata. Private networks are allowed, as that is where tools are.
// Tests replace it to use loopback servers.
var iconAddressAllowed = func(ip netip.Addr) bool {
	return !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsMulticast() && !ip.IsUnspecified()
}

// checkDial sees the resolved address of every connection, redirects included.
func checkDial(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !iconAddressAllowed(ap.Addr().Unmap()) {
		return errors.New("address not allowed")
	}
	return nil
}

func newFavicons() *favicons {
	// No proxy: the address check would see the proxy instead of the tool.
	transport := &http.Transport{
		DialContext:       (&net.Dialer{Control: checkDial}).DialContext,
		ForceAttemptHTTP2: true,
		IdleConnTimeout:   time.Minute,
	}
	return &favicons{byURL: map[string]*favicon{}, client: &http.Client{
		Transport: transport,
		// Anything but the same address, or its https form, is not the icon.
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			from := via[0].URL
			same := r.URL.Scheme == from.Scheme && r.URL.Host == from.Host
			upgrade := from.Scheme == "http" && r.URL.Scheme == "https" && r.URL.Hostname() == from.Hostname() && r.URL.Port() == ""
			if (!same && !upgrade) || len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}}
}

// faviconURL is where a tool usually keeps its icon.
func faviconURL(link string) string {
	u, err := url.Parse(link)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return u.Scheme + "://" + u.Host + "/favicon.ico"
}

// get returns the cached icon at address. Concurrent calls share one fetch.
func (f *favicons) get(ctx context.Context, address string) *favicon {
	f.mu.Lock()
	icon := f.byURL[address]
	if icon == nil || icon.expired() {
		icon = &favicon{ready: make(chan struct{})}
		f.byURL[address] = icon
		// A caller that leaves must not cache a failure for the others.
		go f.fetch(context.WithoutCancel(ctx), address, icon)
	}
	f.mu.Unlock()
	select {
	case <-icon.ready:
		return icon
	case <-ctx.Done():
		return &favicon{}
	}
}

func (i *favicon) expired() bool {
	select {
	case <-i.ready:
		return time.Now().After(i.expires)
	default:
		return false
	}
}

func (f *favicons) fetch(ctx context.Context, address string, icon *favicon) {
	defer close(icon.ready)
	ctx, cancel := context.WithTimeout(ctx, faviconTimeout)
	defer cancel()
	content, kind, err := f.download(ctx, address)
	if err != nil {
		icon.expires = time.Now().Add(faviconMissTTL)
		return
	}
	icon.content, icon.kind, icon.expires = content, kind, time.Now().Add(faviconTTL)
}

func (f *favicons) download(ctx context.Context, address string) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, "", err
	}
	res, err := f.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, "", errors.New(res.Status)
	}
	content, err := io.ReadAll(io.LimitReader(res.Body, maxFaviconSize+1))
	if err != nil {
		return nil, "", err
	}
	if len(content) > maxFaviconSize {
		return nil, "", errors.New("the icon is too large")
	}
	kind := http.DetectContentType(content)
	// An SVG is text to the detection.
	if strings.HasPrefix(res.Header.Get("Content-Type"), "image/svg+xml") && bytes.Contains(content, []byte("<svg")) {
		kind = "image/svg+xml"
	}
	if !strings.HasPrefix(kind, "image/") {
		return nil, "", errors.New("not an image")
	}
	return content, kind, nil
}

// favicon serves the icon of a link the user can see. Taking a link ID, not an
// address, keeps users from making the server fetch whatever they like.
func (s *server) favicon(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	d := s.store.Snapshot()
	cards := d.Home()
	i := slices.IndexFunc(cards, func(c store.Card) bool { return c.ID == r.PathValue("id") })
	if i < 0 || !access.Allowed(d.Access(), cards[i].Labels, u.Groups) {
		http.NotFound(w, r)
		return
	}
	s.serveIcon(w, r, faviconURL(cards[i].URL))
}

// categoryIcon serves a category icon that was given as an address, to admins
// and to users who can see a link of the category.
func (s *server) categoryIcon(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	d := s.store.Snapshot()
	name := r.URL.Query().Get("name")
	address := d.Settings.Categories[name]
	rules := d.Access()
	visible := u.Admin || slices.ContainsFunc(d.Home(), func(c store.Card) bool {
		return c.Category == name && access.Allowed(rules, c.Labels, u.Groups)
	})
	if _, err := store.NormalizeURL(address); err != nil || !visible {
		http.NotFound(w, r)
		return
	}
	s.serveIcon(w, r, address)
}

// serveIcon answers with the cached image at address.
func (s *server) serveIcon(w http.ResponseWriter, r *http.Request, address string) {
	icon := s.favicons.get(r.Context(), address)
	if len(icon.content) == 0 {
		w.Header().Set("Cache-Control", "private, max-age=3600")
		http.Error(w, "No icon", http.StatusNotFound)
		return
	}
	h := w.Header()
	h.Set("Cache-Control", "private, max-age=86400")
	h.Set("Content-Type", icon.kind)
	// The content comes from another server: an SVG opened directly must not run scripts.
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	_, _ = w.Write(icon.content)
}
