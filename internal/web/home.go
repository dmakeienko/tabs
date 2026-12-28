package web

import (
	"cmp"
	"html/template"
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
	Name  string
	Cards []store.Card
}

type homeData struct {
	Query, Group, Order string
	Groups              []group
	Icons               map[string]template.URL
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
	data.Groups = groupCards(cards, data.Group)
	s.render(w, "home", view{Title: "Home", User: u, Data: data})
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
