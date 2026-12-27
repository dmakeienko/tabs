package web

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/dmakeienko/tabs/internal/auth"
	"github.com/dmakeienko/tabs/internal/store"
)

type categoryForm struct {
	Name, IconURL string
	Edit          bool
}

type categoryRow struct {
	Name         string
	Rules, Links int
}

func (s *server) categories(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	var form categoryForm
	if name := r.URL.Query().Get("edit"); slices.Contains(categoryNames(s.store.Snapshot()), name) {
		form = categoryForm{Name: name, Edit: true}
	}
	s.categoriesPage(w, u, form, nil)
}

func (s *server) categoriesPage(w http.ResponseWriter, u *auth.Session, form categoryForm, err error) {
	d := s.store.Snapshot()
	var rows []categoryRow
	for _, name := range categoryNames(d) {
		rows = append(rows, categoryUse(d, name))
	}
	v := view{Title: "Categories", User: u, Data: map[string]any{"Rows": rows, "Form": form, "Icons": icons(d)}}
	if err != nil {
		v.Error = err.Error()
	}
	s.render(w, "categories", v)
}

// saveCategory adds a category or changes its icon. An edit without a new icon
// keeps the old one.
func (s *server) saveCategory(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	form := categoryForm{
		Name:    strings.TrimSpace(r.PostFormValue("name")),
		IconURL: strings.TrimSpace(r.PostFormValue("iconURL")),
		Edit:    r.PostFormValue("edit") != "",
	}
	remove := r.PostFormValue("removeIcon") != ""
	icon, err := submittedIcon(r, form.IconURL)
	if err == nil {
		err = s.change(u, "save category", form.Name, func(d *store.Data) error {
			if !form.Edit {
				if err := checkNewCategory(*d, form.Name); err != nil {
					return err
				}
			} else if err := checkCategory(*d, form.Name); err != nil || form.Name == "" {
				return errors.New("this category no longer exists")
			}
			if d.Settings.Categories == nil {
				d.Settings.Categories = map[string]string{}
			}
			old := d.Settings.Categories[form.Name]
			if remove {
				old = ""
			}
			d.Settings.Categories[form.Name] = cmp.Or(icon, old)
			return nil
		})
	}
	if err != nil {
		s.categoriesPage(w, u, form, err)
		return
	}
	done(w, r, u, "/admin/categories", "Category saved.")
}

func (s *server) deleteCategory(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	name := r.PostFormValue("name")
	err := s.change(u, "delete category", name, func(d *store.Data) error {
		if use := categoryUse(*d, name); use.Rules > 0 || use.Links > 0 {
			return errors.New("move its rules and links to another category first")
		}
		delete(d.Settings.Categories, name)
		return nil
	})
	if err != nil {
		s.categoriesPage(w, u, categoryForm{}, err)
		return
	}
	done(w, r, u, "/admin/categories", "Category deleted.")
}

// categoryNames lists the categories added on their page, and those that rules
// from the config file or hand-edited links name without adding them.
func categoryNames(d store.Data) []string {
	var names []string
	for name := range d.Settings.Categories {
		names = append(names, name)
	}
	for _, r := range d.Rules() {
		names = append(names, r.Category)
	}
	for _, c := range d.Cards() {
		names = append(names, c.Category)
	}
	slices.SortFunc(names, compareNames)
	return slices.DeleteFunc(slices.Compact(names), func(n string) bool { return n == "" })
}

// compareNames orders by name, ignoring case where it can.
func compareNames(a, b string) int {
	return cmp.Or(strings.Compare(strings.ToLower(a), strings.ToLower(b)), strings.Compare(a, b))
}

func categoryUse(d store.Data, name string) categoryRow {
	row := categoryRow{Name: name}
	for _, r := range d.Rules() {
		if r.Category == name {
			row.Rules++
		}
	}
	for _, c := range d.Cards() {
		if c.Category == name {
			row.Links++
		}
	}
	return row
}

// checkCategory accepts no category, or one of the listed ones.
func checkCategory(d store.Data, name string) error {
	if name != "" && !slices.Contains(categoryNames(d), name) {
		return fmt.Errorf("there is no category %q; add it on the Categories page", name)
	}
	return nil
}

// checkNewCategory rejects names that would look like an existing heading.
func checkNewCategory(d store.Data, name string) error {
	if name == "" {
		return errors.New("a category needs a name")
	}
	if strings.EqualFold(name, uncategorized) {
		return fmt.Errorf("%q is the heading for links without a category", uncategorized)
	}
	_, added := d.Settings.Categories[name]
	// A name that is only in use so far may be added, but not in another case.
	if added || slices.ContainsFunc(categoryNames(d), func(n string) bool { return n != name && strings.EqualFold(n, name) }) {
		return errors.New("this category already exists")
	}
	return nil
}
