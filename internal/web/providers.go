package web

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dmakeienko/tabs/internal/auth"
	"github.com/dmakeienko/tabs/internal/config"
	"github.com/dmakeienko/tabs/internal/discovery"
	"github.com/dmakeienko/tabs/internal/store"
)

// providerForm has no password: secrets are never sent to the browser.
type providerForm struct {
	Edit, ID, Address, BindDN, CACert, Zones, Interval string
	// Add is "choose" on the page that picks a type, then the type being added. Empty shows the list.
	Add string
}

const typeActiveDirectory = "activedirectory"

type providerRow struct {
	config.Provider
	Locked bool
	Links  int
	Status discovery.Status
}

type runResult struct {
	ID     string
	Report discovery.Report
	// Stale means the removals changed after the admin confirmed them.
	Stale bool
}

func (s *server) providers(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	var form providerForm
	if add := r.URL.Query().Get("add"); add == "choose" || add == typeActiveDirectory {
		form.Add = add
	}
	if id := r.URL.Query().Get("edit"); id != "" {
		for _, p := range s.store.Snapshot().Settings.Providers {
			if p.ID == id {
				form = providerForm{Edit: p.ID, ID: p.ID, Address: p.Address, BindDN: p.BindDN, CACert: p.CACert,
					Zones: strings.Join(p.Zones, ", ")}
				if p.Interval != 0 {
					form.Interval = p.Interval.String()
				}
			}
		}
	}
	s.providersPage(w, u, form, nil, nil)
}

func (s *server) providersPage(w http.ResponseWriter, u *auth.Session, form providerForm, run *runResult, err error) {
	d := s.store.Snapshot()
	var rows []providerRow
	for i, p := range d.Providers() {
		rows = append(rows, providerRow{Provider: p, Locked: i < len(d.Config.Providers),
			Links: len(d.Discovery.Providers[p.ID]), Status: s.engine.Status(p.ID)})
	}
	v := view{Title: "Providers", User: u, Data: map[string]any{"Rows": rows, "Form": form, "Run": run}}
	if err != nil {
		v.Error = err.Error()
	}
	s.render(w, "providers", v)
}

func (s *server) saveProvider(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	form := providerForm{
		Edit:    r.PostFormValue("edit"),
		ID:      strings.TrimSpace(r.PostFormValue("id")),
		Address: strings.TrimSpace(r.PostFormValue("address")),
		BindDN:  strings.TrimSpace(r.PostFormValue("bindDN")),
		// Browsers send textarea lines with CRLF.
		CACert:   strings.TrimSpace(strings.ReplaceAll(r.PostFormValue("caCert"), "\r\n", "\n")),
		Zones:    r.PostFormValue("zones"),
		Interval: strings.TrimSpace(r.PostFormValue("interval")),
	}
	if form.Edit != "" {
		form.ID = form.Edit
	} else {
		form.Add = typeActiveDirectory
	}
	password := r.PostFormValue("password")
	err := func() error {
		p := config.Provider{ID: form.ID, Type: typeActiveDirectory, Address: form.Address, BindDN: form.BindDN,
			CACert: form.CACert, Zones: splitList(form.Zones)}
		if form.Interval != "" {
			var err error
			if p.Interval, err = time.ParseDuration(form.Interval); err != nil {
				return fmt.Errorf("interval: %w", err)
			}
		}
		return s.change(u, "save provider", p.ID, func(d *store.Data) error {
			// Using one here would send the operator's secret to any address.
			reserved := func(v config.Provider) bool { return v.Password == password }
			if password != "" && (password == s.config.OIDC.ClientSecret || slices.ContainsFunc(d.Config.Providers, reserved)) {
				return errors.New("this secret reference belongs to the config file and cannot be used here")
			}
			return putProvider(d, p, form.Edit, password)
		})
	}()
	if err != nil {
		s.providersPage(w, u, form, nil, err)
		return
	}
	s.engine.Due(form.ID)
	done(w, r, u, "/admin/providers", "Provider saved.")
}

func putProvider(d *store.Data, p config.Provider, edit, password string) error {
	i := slices.IndexFunc(d.Settings.Providers, func(v config.Provider) bool { return v.ID == edit })
	switch {
	case edit == "":
		if password == "" {
			return errors.New("enter a password or a secret reference")
		}
		d.Settings.Providers = append(d.Settings.Providers, p)
		i = len(d.Settings.Providers) - 1
	case i < 0:
		return errors.New("this provider cannot be edited")
	case password == "":
		old := d.Settings.Providers[i]
		if old.Address != p.Address || old.CACert != p.CACert {
			return errors.New("enter the password again to change the address or CA certificate")
		}
		p.Password = old.Password
	}
	switch {
	case config.IsRef(password):
		p.Password = password
		delete(d.Secrets.Secrets, p.ID)
	case password != "":
		d.Secrets.Secrets[p.ID] = password
	}
	d.Settings.Providers[i] = p
	return nil
}

func (s *server) deleteProvider(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	id := r.PostFormValue("id")
	err := s.change(u, "delete provider", id, func(d *store.Data) error {
		n := len(d.Settings.Providers)
		d.Settings.Providers = slices.DeleteFunc(d.Settings.Providers, func(p config.Provider) bool { return p.ID == id })
		if len(d.Settings.Providers) == n {
			return errors.New("this provider cannot be deleted")
		}
		d.Settings.Rules = slices.DeleteFunc(d.Settings.Rules, func(r config.Rule) bool { return r.Provider == id })
		delete(d.Secrets.Secrets, id)
		delete(d.Discovery.Providers, id)
		return nil
	})
	if err != nil {
		s.providersPage(w, u, providerForm{}, nil, err)
		return
	}
	s.engine.Due(id)
	done(w, r, u, "/admin/providers", "Provider and its rules deleted.")
}

func (s *server) runProvider(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	id := r.PostFormValue("id")
	approval := r.PostFormValue("confirm")
	report, err := s.engine.Discover(r.Context(), id, approval)
	action := "rediscover"
	if approval != "" {
		action = "confirm removal"
	}
	slog.Info("admin change", "user", u.User, "action", action, "target", id)
	var run *runResult
	if err == nil {
		run = &runResult{ID: id, Report: report, Stale: approval != "" && report.Paused}
	}
	s.providersPage(w, u, providerForm{}, run, err)
}
