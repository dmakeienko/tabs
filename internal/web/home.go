package web

import (
	"cmp"
	"errors"
	"html/template"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/dmakeienko/tabs/internal/access"
	"github.com/dmakeienko/tabs/internal/auth"
	"github.com/dmakeienko/tabs/internal/store"
)

const (
	viewCookie = "tabs_view"
	// uncategorized heads the links that have no category or no label.
	uncategorized = "Other"
)

type group struct {
	Name      string
	Favorites bool
	Cards     []store.Card
}

type homeData struct {
	Query, Group, Order string
	Groups              []group
	Icons               map[string]template.URL
	Starred             map[string]bool
}

func (s *server) home(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	q := r.URL.Query()
	data := homeData{Query: q.Get("q"), Group: q.Get("group"), Order: q.Get("order")}
	if q.Has("group") || q.Has("order") {
		http.SetCookie(w, &http.Cookie{
			Name: viewCookie, Value: url.Values{"group": {data.Group}, "order": {data.Order}}.Encode(),
			Path: "/", MaxAge: 365 * 24 * 60 * 60, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
	} else if c, err := r.Cookie(viewCookie); err == nil {
		saved, _ := url.ParseQuery(c.Value)
		data.Group, data.Order = saved.Get("group"), saved.Get("order")
	}
	if data.Group = cmp.Or(data.Group, s.config.UI.DefaultGroup); data.Group != "none" && data.Group != "label" {
		data.Group = "category"
	}

	d := s.store.Snapshot()
	rules := d.Access()
	visible := slices.DeleteFunc(d.Home(), func(c store.Card) bool {
		return !access.Allowed(rules, c.Labels, u.Groups)
	})
	data.Icons = icons(d)

	cards := slices.DeleteFunc(visible, func(c store.Card) bool { return !matches(c, data.Query) })
	slices.SortStableFunc(cards, func(a, b store.Card) int {
		n := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		if data.Order == "desc" {
			return -n
		}
		return n
	})
	data.Starred = map[string]bool{}
	for _, id := range d.Favorites.Users[u.ID] {
		data.Starred[id] = true
	}
	data.Groups = arrange(cards, data.Starred, data.Group)
	s.render(w, "home", view{Title: "Home", User: u, Data: data})
}

// favorite stars or unstars a link for the signed-in user.
func (s *server) favorite(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	id, on := r.PostFormValue("id"), r.PostFormValue("on") == "true"
	err := s.store.Update(func(d *store.Data) error {
		// Only a link the user can see can be starred. Unstarring always works.
		if on && !slices.ContainsFunc(d.Home(), func(c store.Card) bool {
			return c.ID == id && access.Allowed(d.Access(), c.Labels, u.Groups)
		}) {
			return errors.New("this link no longer exists")
		}
		d.SetFavorite(u.ID, id, on)
		return nil
	})
	if err != nil {
		slog.Warn("saving a favorite failed", "user", u.User, "error", err)
		notice := "The favorite could not be saved."
		u.Flash.Store(&notice)
		// htmx swaps only the links, so load the whole page to show the notice.
		if r.Header.Get("HX-Request") != "" {
			w.Header().Set("HX-Redirect", "/")
			return
		}
	}
	target := "/"
	if q := r.PostFormValue("q"); q != "" {
		target += "?" + url.Values{"q": {q}}.Encode()
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// arrange puts the starred cards in their own group on top, whatever the
// grouping, and groups the others as usual.
func arrange(cards []store.Card, starred map[string]bool, by string) []group {
	var favorites, others []store.Card
	for _, c := range cards {
		if starred[c.ID] {
			favorites = append(favorites, c)
		} else {
			others = append(others, c)
		}
	}
	if len(favorites) == 0 {
		return groupCards(cards, by)
	}
	groups := []group{{Name: "Favorites", Favorites: true, Cards: favorites}}
	if len(others) == 0 {
		return groups
	}
	rest := groupCards(others, by)
	// Without a heading the other cards would look like favorites.
	if rest[0].Name == "" {
		rest[0].Name = uncategorized
	}
	return append(groups, rest...)
}

func matches(c store.Card, query string) bool {
	text := strings.ToLower(strings.Join(append([]string{c.Name, c.Host, c.Category}, c.Labels...), "\n"))
	return strings.Contains(text, strings.ToLower(strings.TrimSpace(query)))
}

// groupCards lists each card under its category, or under each of its labels.
// The list stays ungrouped if grouping is off or no card has a category or label.
func groupCards(cards []store.Card, by string) []group {
	named := map[string][]store.Card{}
	for _, c := range cards {
		names := []string{c.Category}
		if by == "label" {
			names = slices.Compact(slices.Sorted(slices.Values(c.Labels)))
		}
		if len(names) == 0 {
			names = []string{""}
		}
		for _, name := range names {
			name = cmp.Or(name, uncategorized)
			named[name] = append(named[name], c)
		}
	}
	if by == "none" || len(named) == 0 || (len(named) == 1 && named[uncategorized] != nil) {
		return []group{{Cards: cards}}
	}
	// "Other" comes last; the rest are ordered by name, ignoring case.
	names := slices.SortedFunc(maps.Keys(named), func(a, b string) int {
		switch uncategorized {
		case a:
			return 1
		case b:
			return -1
		}
		return compareNames(a, b)
	})
	groups := make([]group, 0, len(names))
	for _, name := range names {
		groups = append(groups, group{Name: name, Cards: named[name]})
	}
	return groups
}
