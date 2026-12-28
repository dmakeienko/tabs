package web

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/dmakeienko/tabs/internal/access"
	"github.com/dmakeienko/tabs/internal/auth"
	"github.com/dmakeienko/tabs/internal/config"
	"github.com/dmakeienko/tabs/internal/discovery"
	"github.com/dmakeienko/tabs/internal/store"
)

const conditionRows = 3

type ruleForm struct {
	ID, Provider, Labels, Scheme, Port, Path string
	Category                                 string
	Conditions                               []config.Condition
	// Open shows the page with the form in place of the list.
	Open bool
}

type ruleRow struct {
	config.Rule
	Locked, Unrestricted bool
}

type preview struct {
	Links        []store.Link
	Unrestricted bool
}

func (s *server) rules(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	form := ruleForm{Open: r.URL.Query().Has("add")}
	if id := r.URL.Query().Get("edit"); id != "" {
		for _, rule := range s.store.Snapshot().Settings.Rules {
			if rule.ID == id {
				form = ruleForm{Open: true, ID: rule.ID, Provider: rule.Provider, Labels: strings.Join(rule.Labels, ", "),
					Scheme: rule.Scheme, Path: rule.Path, Category: rule.Category, Conditions: rule.Match}
				if rule.Port != 0 {
					form.Port = strconv.Itoa(rule.Port)
				}
			}
		}
	}
	s.rulesPage(w, u, form, nil, nil)
}

func (s *server) rulesPage(w http.ResponseWriter, u *auth.Session, form ruleForm, p *preview, err error) {
	d := s.store.Snapshot()
	var rows []ruleRow
	for i, r := range d.Rules() {
		rows = append(rows, ruleRow{Rule: r, Locked: i < len(d.Config.Rules), Unrestricted: unrestricted(d, r)})
	}
	form.Conditions = slices.Clone(form.Conditions)
	for len(form.Conditions) < conditionRows || form.Conditions[len(form.Conditions)-1].Value != "" {
		form.Conditions = append(form.Conditions, config.Condition{})
	}
	v := view{Title: "Rules", User: u,
		Data: map[string]any{"Rows": rows, "Providers": d.Providers(), "Form": form, "Preview": p,
			"Icons": icons(d), "Categories": categoryNames(d)}}
	if err != nil {
		v.Error = err.Error()
	}
	s.render(w, "rules", v)
}

func unrestricted(d store.Data, r config.Rule) bool {
	return !slices.ContainsFunc(r.Labels, func(l string) bool { return access.Restricted(d.Access(), l) })
}

// saveRule saves the rule, or previews what it matches.
func (s *server) saveRule(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	form := ruleForm{
		Open:     true,
		ID:       r.PostFormValue("id"),
		Provider: r.PostFormValue("provider"),
		Labels:   r.PostFormValue("labels"),
		Scheme:   r.PostFormValue("scheme"),
		Port:     strings.TrimSpace(r.PostFormValue("port")),
		Path:     strings.TrimSpace(r.PostFormValue("path")),
		Category: strings.TrimSpace(r.PostFormValue("category")),
	}
	types, ops, values := r.PostForm["type"], r.PostForm["op"], r.PostForm["value"]
	for i, value := range values {
		if value = strings.TrimSpace(value); value != "" && i < len(types) && i < len(ops) {
			form.Conditions = append(form.Conditions, config.Condition{Type: types[i], Value: value, Not: ops[i] == "not"})
		}
	}
	rule := config.Rule{ID: form.ID, Provider: form.Provider, Match: form.Conditions,
		Labels: store.Union(splitList(form.Labels), nil), Scheme: form.Scheme, Path: form.Path, Category: form.Category}
	if form.Port != "" {
		var err error
		if rule.Port, err = strconv.Atoi(form.Port); err != nil {
			s.rulesPage(w, u, form, nil, fmt.Errorf("port: %w", err))
			return
		}
	}

	if r.PostFormValue("preview") != "" {
		d := s.store.Snapshot()
		err := config.Validate(d.Providers(), []config.Rule{rule}, nil)
		var records []discovery.Record
		if err == nil {
			records, err = s.engine.Records(r.Context(), rule.Provider)
		}
		if err != nil {
			s.rulesPage(w, u, form, nil, err)
			return
		}
		s.rulesPage(w, u, form, &preview{discovery.Links([]config.Rule{rule}, records), unrestricted(d, rule)}, nil)
		return
	}

	var previous string
	err := s.change(u, "save rule", rule.Provider, func(d *store.Data) error {
		if err := checkCategory(*d, rule.Category); err != nil {
			return err
		}
		if rule.ID == "" {
			rule.ID = rand.Text()
			d.Settings.Rules = append(d.Settings.Rules, rule)
			return nil
		}
		i := slices.IndexFunc(d.Settings.Rules, func(v config.Rule) bool { return v.ID == rule.ID })
		if i < 0 {
			return errors.New("this rule cannot be edited")
		}
		previous = d.Settings.Rules[i].Provider
		d.Settings.Rules[i] = rule
		return nil
	})
	if err != nil {
		s.rulesPage(w, u, form, nil, err)
		return
	}
	s.engine.Due(rule.Provider)
	if previous != "" {
		s.engine.Due(previous)
	}
	done(w, r, u, "/admin/rules", "Rule saved. The provider will run again shortly.")
}

func (s *server) deleteRule(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	id := r.PostFormValue("id")
	var provider string
	err := s.change(u, "delete rule", id, func(d *store.Data) error {
		i := slices.IndexFunc(d.Settings.Rules, func(v config.Rule) bool { return v.ID == id })
		if i < 0 {
			return errors.New("this rule cannot be deleted")
		}
		provider = d.Settings.Rules[i].Provider
		d.Settings.Rules = slices.Delete(d.Settings.Rules, i, i+1)
		return nil
	})
	if err != nil {
		s.rulesPage(w, u, ruleForm{}, nil, err)
		return
	}
	s.engine.Due(provider)
	done(w, r, u, "/admin/rules", "Rule deleted. The provider will run again shortly.")
}
