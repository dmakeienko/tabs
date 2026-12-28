package store

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/dmakeienko/tabs/internal/config"
)

type Link struct {
	ID          string   `yaml:"id,omitempty"`
	Name        string   `yaml:"name"`
	Description string   `yaml:"description,omitempty"`
	URL         string   `yaml:"url"`
	Labels      []string `yaml:"labels"`
	Category    string   `yaml:"category,omitempty"` // see Settings.Categories
}

// Override holds the changed fields of a discovered link.
type Override struct {
	ID           string   `yaml:"id"`
	Name         string   `yaml:"name,omitempty"`
	Description  string   `yaml:"description,omitempty"`
	URL          string   `yaml:"url,omitempty"`
	AddLabels    []string `yaml:"addLabels,omitempty"`
	Category     string   `yaml:"category,omitempty"`
	RemoveLabels []string `yaml:"removeLabels,omitempty"`
	Hidden       bool     `yaml:"hidden,omitempty"`
}

type Settings struct {
	Version   int               `yaml:"version"`
	Providers []config.Provider `yaml:"providers"`
	Rules     []config.Rule     `yaml:"rules"`
	Access    []config.Access   `yaml:"access"`
	// Categories maps a category to its icon: an address, a data URI or nothing.
	Categories map[string]string `yaml:"categories,omitempty"`
	// Background is nothing, one of BackgroundPresets or an uploaded image as a data URI.
	Background string `yaml:"background,omitempty"`
}

// BackgroundPresets are the built-in page backgrounds, painted by style.css.
var BackgroundPresets = []string{"dots", "grid", "blue", "violet", "emerald"}

type Secrets struct {
	Version int               `yaml:"version"`
	Secrets map[string]string `yaml:"secrets"`
}

type Manual struct {
	Version   int        `yaml:"version"`
	Links     []Link     `yaml:"links"`
	Overrides []Override `yaml:"overrides"`
}

// Favorites maps a user to the IDs of the links they starred.
type Favorites struct {
	Version int                 `yaml:"version"`
	Users   map[string][]string `yaml:"users"`
}

type Discovery struct {
	Version   int               `yaml:"version"`
	Providers map[string][]Link `yaml:"providers"`
}

type Data struct {
	Config    *config.Config
	Settings  Settings
	Secrets   Secrets
	Manual    Manual
	Discovery Discovery
	Favorites Favorites
}

// Card is a link with where it came from.
type Card struct {
	Link
	Host       string
	Manual     bool
	Discovered bool
	Overridden bool
	Hidden     bool
	Orphaned   bool
}

func (d Data) Providers() []config.Provider {
	return slices.Concat(d.Config.Providers, d.Settings.Providers)
}

func (d Data) Provider(id string) (config.Provider, bool) {
	for _, p := range d.Providers() {
		if p.ID == id {
			return p, true
		}
	}
	return config.Provider{}, false
}

func (d Data) Rules() []config.Rule {
	return slices.Concat(d.Config.Rules, d.Settings.Rules)
}

func (d Data) Access() []config.Access {
	return slices.Concat(d.Config.Access, d.Settings.Access)
}

// Discovered returns the links of all current providers, joined by ID.
func (d Data) Discovered() []Link {
	ids := []string{}
	for _, p := range d.Providers() {
		ids = append(ids, p.ID)
	}
	slices.Sort(ids)

	var links []Link
	index := map[string]int{}
	for _, id := range ids {
		for _, l := range d.Discovery.Providers[id] {
			l.ID = LinkID(l.URL)
			if i, ok := index[l.ID]; ok {
				links[i].Labels = Union(links[i].Labels, l.Labels)
				links[i].Category = cmp.Or(links[i].Category, l.Category)
				continue
			}
			index[l.ID] = len(links)
			links = append(links, l)
		}
	}
	return links
}

func (d Data) Override(id string) (Override, bool) {
	i := slices.IndexFunc(d.Manual.Overrides, func(o Override) bool { return o.ID == id })
	if i < 0 {
		return Override{}, false
	}
	return d.Manual.Overrides[i], true
}

func (o Override) apply(l Link) Link {
	if o.Name != "" {
		l.Name = o.Name
	}
	if o.Description != "" {
		l.Description = o.Description
	}
	if o.URL != "" {
		l.URL = o.URL
	}
	l.Category = cmp.Or(o.Category, l.Category)
	l.Labels = slices.DeleteFunc(Union(l.Labels, o.AddLabels), func(s string) bool {
		return slices.Contains(o.RemoveLabels, s)
	})
	return l
}

// Cards lists every manual link, discovered link and orphaned override.
func (d Data) Cards() []Card {
	var cards []Card
	for _, l := range d.Manual.Links {
		cards = append(cards, Card{Link: l, Host: host(l.URL), Manual: true})
	}
	seen := map[string]bool{}
	for _, l := range d.Discovered() {
		seen[l.ID] = true
		o, overridden := d.Override(l.ID)
		l = o.apply(l)
		cards = append(cards, Card{Link: l, Host: host(l.URL), Discovered: true, Overridden: overridden, Hidden: o.Hidden})
	}
	for _, o := range d.Manual.Overrides {
		if !seen[o.ID] {
			l := o.apply(Link{ID: o.ID})
			cards = append(cards, Card{Link: l, Host: host(l.URL), Orphaned: true, Hidden: o.Hidden})
		}
	}
	return cards
}

// Home lists the cards shown on the homepage, before access filtering. A
// discovered link with the same URL as manual links is not listed itself; every
// one of those manual links gets its labels too.
func (d Data) Home() []Card {
	var home []Card
	manual := map[string][]int{}
	for _, c := range d.Cards() {
		key, _ := NormalizeURL(c.URL)
		switch {
		case c.Orphaned:
			continue
		case c.Manual:
			manual[key] = append(manual[key], len(home))
		default:
			if same := manual[key]; len(same) > 0 {
				for _, i := range same {
					home[i].Labels = Union(home[i].Labels, c.Labels)
					home[i].Category = cmp.Or(home[i].Category, c.Category)
				}
				continue
			}
			if c.Hidden {
				continue
			}
		}
		home = append(home, c)
	}
	return home
}

// SetFavorite stars or unstars a link for a user. It replaces the map and the
// slice instead of changing them, so earlier snapshots stay as they were.
func (d *Data) SetFavorite(user, id string, on bool) {
	ids := slices.DeleteFunc(slices.Clone(d.Favorites.Users[user]), func(v string) bool { return v == id })
	if on {
		ids = append(ids, id)
	}
	users := maps.Clone(d.Favorites.Users)
	if users == nil {
		users = map[string][]string{}
	}
	if len(ids) == 0 {
		delete(users, user)
	} else {
		users[user] = ids
	}
	d.Favorites.Users = users
}

// Union returns the labels of a and b without duplicates, in a new slice.
func Union(a, b []string) []string {
	out := []string{}
	for _, v := range slices.Concat(a, b) {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// CheckIcon accepts an http or https address, or an uploaded image.
func CheckIcon(icon string) error {
	if strings.HasPrefix(icon, "data:image/") {
		return nil
	}
	if _, err := NormalizeURL(icon); err != nil {
		return errors.New("icon must be an http or https address, or an image")
	}
	return nil
}

// NormalizeURL accepts http and https URLs only.
func NormalizeURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", errors.New("URL must be a valid http or https address")
	}
	u.Host = strings.ToLower(u.Host)
	if port := u.Port(); port == "" || (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		u.Host = strings.TrimSuffix(u.Host, ":"+port)
	}
	if u.Path == "/" {
		u.Path, u.RawPath = "", ""
	}
	return u.String(), nil
}

// LinkID is stable for the same normalized URL.
func LinkID(rawURL string) string {
	n, err := NormalizeURL(rawURL)
	if err != nil {
		n = rawURL
	}
	return hash(n)
}

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func host(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}
