package web

import (
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/dmakeienko/tabs/internal/access"
	"github.com/dmakeienko/tabs/internal/auth"
	"github.com/dmakeienko/tabs/internal/store"
)

type linkForm struct {
	ID, Name, Description, URL, Labels string
	Category                           string
	Discovered, Hidden                 bool
	// Open shows the page with the form in place of the list.
	Open bool
}

func (s *server) links(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	form := linkForm{Open: r.URL.Query().Has("add")}
	if id := r.URL.Query().Get("edit"); id != "" {
		if c, ok := card(s.store.Snapshot(), id); ok && !c.Orphaned {
			form = linkForm{Open: true, ID: c.ID, Name: c.Name, Description: c.Description, URL: c.URL,
				Labels: strings.Join(c.Labels, ", "), Discovered: c.Discovered, Hidden: c.Hidden, Category: c.Category}
		}
	}
	s.linksPage(w, u, form, nil)
}

func (s *server) linksPage(w http.ResponseWriter, u *auth.Session, form linkForm, err error) {
	d := s.store.Snapshot()
	v := view{Title: "Links", User: u, Data: map[string]any{"Cards": d.Cards(), "Form": form,
		"Icons": icons(d), "Categories": categoryNames(d)}}
	if err != nil {
		v.Error = err.Error()
	}
	s.render(w, "links", v)
}

func (s *server) saveLink(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	form := linkForm{
		Open:        true,
		ID:          r.PostFormValue("id"),
		Name:        strings.TrimSpace(r.PostFormValue("name")),
		Description: strings.TrimSpace(r.PostFormValue("description")),
		URL:         strings.TrimSpace(r.PostFormValue("url")),
		Labels:      r.PostFormValue("labels"),
		Discovered:  r.PostFormValue("discovered") != "",
		Hidden:      r.PostFormValue("hidden") != "",
		Category:    strings.TrimSpace(r.PostFormValue("category")),
	}
	labels := store.Union(splitList(form.Labels), nil)
	var warning string
	err := s.change(u, "save link", form.URL, func(d *store.Data) error {
		if _, err := store.NormalizeURL(form.URL); err != nil {
			return err
		}
		if err := checkCategory(*d, form.Category); err != nil {
			return err
		}
		before := restrictedLabels(*d, form.ID)
		link := store.Link{ID: form.ID, Name: form.Name, Description: form.Description, URL: form.URL, Labels: labels, Category: form.Category}
		i := slices.IndexFunc(d.Manual.Links, func(l store.Link) bool { return l.ID == form.ID })
		switch {
		case form.ID == "":
			link.ID = rand.Text()
			d.Manual.Links = append(d.Manual.Links, link)
		case i >= 0:
			d.Manual.Links[i] = link
		default:
			if err := overrideLink(d, link, form.Hidden); err != nil {
				return err
			}
		}
		warning = removedWarning(before, restrictedLabels(*d, form.ID))
		return nil
	})
	if err != nil {
		s.linksPage(w, u, form, err)
		return
	}
	done(w, r, u, "/admin/links", "Link saved."+warning)
}

// overrideLink stores how link differs from the discovered one with its ID.
func overrideLink(d *store.Data, link store.Link, hidden bool) error {
	discovered := d.Discovered()
	i := slices.IndexFunc(discovered, func(l store.Link) bool { return l.ID == link.ID })
	if i < 0 {
		return errors.New("this link no longer exists")
	}
	base := discovered[i]
	old, _ := d.Override(link.ID)
	o := store.Override{ID: link.ID, Hidden: hidden}
	if link.Name != base.Name {
		o.Name = link.Name
	}
	if link.Description != base.Description {
		o.Description = link.Description
	}
	if link.Category != base.Category {
		o.Category = link.Category
	}
	if store.LinkID(link.URL) != base.ID {
		o.URL = link.URL
	}
	for _, l := range link.Labels {
		if !slices.Contains(base.Labels, l) || slices.Contains(old.AddLabels, l) {
			o.AddLabels = append(o.AddLabels, l)
		}
	}
	for _, l := range base.Labels {
		if !slices.Contains(link.Labels, l) {
			o.RemoveLabels = append(o.RemoveLabels, l)
		}
	}
	setOverride(d, o)
	return nil
}

// setOverride replaces the override with the same ID, dropping an empty one.
func setOverride(d *store.Data, o store.Override) {
	d.Manual.Overrides = slices.DeleteFunc(d.Manual.Overrides, func(v store.Override) bool { return v.ID == o.ID })
	if o.Name != "" || o.Description != "" || o.URL != "" || o.Category != "" || len(o.AddLabels) > 0 || len(o.RemoveLabels) > 0 || o.Hidden {
		d.Manual.Overrides = append(d.Manual.Overrides, o)
	}
}

func (s *server) deleteLink(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	id := r.PostFormValue("id")
	err := s.change(u, "delete link", id, func(d *store.Data) error {
		c, ok := card(*d, id)
		switch {
		case !ok || c.Orphaned:
			return errors.New("this link no longer exists")
		case c.Manual:
			d.Manual.Links = slices.DeleteFunc(d.Manual.Links, func(l store.Link) bool { return l.ID == id })
		default:
			o, _ := d.Override(id)
			o.ID, o.Hidden = id, true
			setOverride(d, o)
		}
		return nil
	})
	if err != nil {
		s.linksPage(w, u, linkForm{}, err)
		return
	}
	done(w, r, u, "/admin/links", "Link deleted.")
}

func (s *server) resetLink(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	id := r.PostFormValue("id")
	var warning string
	err := s.change(u, "reset link", id, func(d *store.Data) error {
		before := restrictedLabels(*d, id)
		setOverride(d, store.Override{ID: id})
		if _, ok := card(*d, id); ok {
			warning = removedWarning(before, restrictedLabels(*d, id))
		}
		return nil
	})
	if err != nil {
		s.linksPage(w, u, linkForm{}, err)
		return
	}
	done(w, r, u, "/admin/links", "Override removed."+warning)
}

func card(d store.Data, id string) (store.Card, bool) {
	cards := d.Cards()
	i := slices.IndexFunc(cards, func(c store.Card) bool { return c.ID == id })
	if i < 0 {
		return store.Card{}, false
	}
	return cards[i], true
}

func restrictedLabels(d store.Data, id string) []string {
	c, _ := card(d, id)
	return slices.DeleteFunc(slices.Clone(c.Labels), func(l string) bool { return !access.Restricted(d.Access(), l) })
}

func removedWarning(before, after []string) string {
	removed := slices.DeleteFunc(before, func(l string) bool { return slices.Contains(after, l) })
	if len(removed) == 0 {
		return ""
	}
	return " Warning: restricted label " + strings.Join(removed, ", ") + " was removed, so more users may see this link."
}

func splitList(s string) []string {
	out := []string{}
	for v := range strings.SplitSeq(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
