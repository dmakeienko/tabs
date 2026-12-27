package web

import (
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/dmakeienko/tabs/internal/auth"
	"github.com/dmakeienko/tabs/internal/config"
	"github.com/dmakeienko/tabs/internal/store"
)

type accessForm struct {
	ID, Label, Groups string
}

func (s *server) access(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	var form accessForm
	if id := r.URL.Query().Get("edit"); id != "" {
		for _, a := range s.store.Snapshot().Settings.Access {
			if a.ID == id {
				form = accessForm{ID: a.ID, Label: a.Label, Groups: strings.Join(a.Groups, ", ")}
			}
		}
	}
	s.accessPage(w, u, form, nil)
}

func (s *server) accessPage(w http.ResponseWriter, u *auth.Session, form accessForm, err error) {
	d := s.store.Snapshot()
	v := view{Title: "Access", User: u,
		Data: map[string]any{"Locked": d.Config.Access, "Rows": d.Settings.Access, "Form": form}}
	if err != nil {
		v.Error = err.Error()
	}
	s.render(w, "access", v)
}

func (s *server) saveAccess(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	form := accessForm{
		ID:     r.PostFormValue("id"),
		Label:  strings.TrimSpace(r.PostFormValue("label")),
		Groups: r.PostFormValue("groups"),
	}
	rule := config.Access{ID: form.ID, Label: form.Label, Groups: splitList(form.Groups)}
	err := s.change(u, "save label access", rule.Label, func(d *store.Data) error {
		if rule.ID == "" {
			rule.ID = rand.Text()
			d.Settings.Access = append(d.Settings.Access, rule)
			return nil
		}
		i := slices.IndexFunc(d.Settings.Access, func(v config.Access) bool { return v.ID == rule.ID })
		if i < 0 {
			return errors.New("this entry cannot be edited")
		}
		d.Settings.Access[i] = rule
		return nil
	})
	if err != nil {
		s.accessPage(w, u, form, err)
		return
	}
	done(w, r, u, "/admin/access", "Access saved.")
}

func (s *server) deleteAccess(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	id := r.PostFormValue("id")
	err := s.change(u, "delete label access", id, func(d *store.Data) error {
		n := len(d.Settings.Access)
		d.Settings.Access = slices.DeleteFunc(d.Settings.Access, func(a config.Access) bool { return a.ID == id })
		if len(d.Settings.Access) == n {
			return errors.New("this entry cannot be deleted")
		}
		return nil
	})
	if err != nil {
		s.accessPage(w, u, accessForm{}, err)
		return
	}
	done(w, r, u, "/admin/access", "Access entry deleted.")
}
