// Package discovery turns DNS records from providers into links.
package discovery

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dmakeienko/tabs/internal/config"
	"github.com/dmakeienko/tabs/internal/store"
)

const (
	defaultInterval = 15 * time.Minute
	runTimeout      = 2 * time.Minute
)

type Record struct {
	Name string
}

// Provider returns the A, AAAA and CNAME records of its zones.
type Provider interface {
	Records(ctx context.Context) ([]Record, error)
}

type Factory func(p config.Provider, password string) Provider

// Report lists the URLs a run changed, or would change if it paused.
type Report struct {
	Added, Changed, Removed []string
	Paused                  bool
}

// Approval identifies the removals of a report, so that a confirmation applies
// only to the list the admin saw.
func (r Report) Approval() string {
	sum := sha256.Sum256([]byte(strings.Join(r.Removed, "\n")))
	return hex.EncodeToString(sum[:])
}

type Status struct {
	LastRun time.Time
	Error   string
	Report  Report
}

type Engine struct {
	store   *store.Store
	factory Factory

	run sync.Mutex

	mu      sync.Mutex
	status  map[string]Status
	records map[string][]Record
	// changes counts the calls of Due, to notice a change made during a run.
	changes map[string]int
}

func New(s *store.Store, factory Factory) *Engine {
	return &Engine{store: s, factory: factory, status: map[string]Status{}, records: map[string][]Record{},
		changes: map[string]int{}}
}

// Schedule runs every provider on its interval until ctx is done.
func (e *Engine) Schedule(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		for _, p := range e.store.Snapshot().Providers() {
			if time.Since(e.Status(p.ID).LastRun) >= cmp.Or(p.Interval, defaultInterval) {
				_, _ = e.Discover(ctx, p.ID, "")
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (e *Engine) Status(id string) Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.status[id]
}

// Due makes the scheduler run the provider again soon, after a change.
func (e *Engine) Due(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.status[id]
	s.LastRun = time.Time{}
	e.status[id] = s
	delete(e.records, id)
	e.changes[id]++
}

func (e *Engine) changeCount(id string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.changes[id]
}

// Discover runs one provider. A run that would remove more than half of the
// provider's links adds and removes nothing, unless approval is that of the same
// removals.
func (e *Engine) Discover(ctx context.Context, id, approval string) (Report, error) {
	e.run.Lock()
	defer e.run.Unlock()

	changes := e.changeCount(id)
	report, err := e.discover(ctx, id, approval)
	status := Status{LastRun: time.Now(), Report: report}
	if err != nil {
		status.Error = err.Error()
		slog.Error("discovery failed", "provider", id, "error", err)
	} else {
		slog.Info("discovery finished", "provider", id, "added", len(report.Added),
			"changed", len(report.Changed), "removed", len(report.Removed), "paused", report.Paused)
	}
	e.mu.Lock()
	if e.changes[id] != changes {
		status.LastRun = time.Time{} // run again with the change
	}
	e.status[id] = status
	e.mu.Unlock()
	return report, err
}

func (e *Engine) discover(ctx context.Context, id, approval string) (Report, error) {
	records, err := e.fetch(ctx, id)
	if err != nil {
		return Report{}, errors.Join(err, e.relabel(id))
	}
	d := e.store.Snapshot()
	links := Links(rulesOf(d, id), records)
	previous := d.Discovery.Providers[id]
	report := diff(previous, links)
	if len(report.Removed)*2 > len(previous) && approval != report.Approval() {
		report.Paused = true
		return report, e.relabel(id)
	}
	return report, e.store.Update(func(d *store.Data) error {
		if _, ok := d.Provider(id); !ok {
			return errors.New("the provider was removed during the run")
		}
		d.Discovery.Providers[id] = links
		return nil
	})
}

// relabel applies the current rules to the stored links, so that a new
// restriction does not wait for a run that saves. It adds and removes no links,
// which keeps the removals awaiting confirmation the same.
func (e *Engine) relabel(id string) error {
	return e.store.Update(func(d *store.Data) error {
		rules := rulesOf(*d, id)
		links := d.Discovery.Providers[id]
		for i, l := range links {
			// A link that no rule matches any more keeps what it had.
			for _, next := range Links(rules, []Record{{Name: l.Name}}) {
				links[i].Labels, links[i].Category = next.Labels, next.Category
			}
		}
		return nil
	})
}

func rulesOf(d store.Data, provider string) []config.Rule {
	var rules []config.Rule
	for _, r := range d.Rules() {
		if r.Provider == provider {
			rules = append(rules, r)
		}
	}
	return rules
}

// Records returns the records of the last run, or reads them now.
func (e *Engine) Records(ctx context.Context, id string) ([]Record, error) {
	e.mu.Lock()
	records, ok := e.records[id]
	e.mu.Unlock()
	if ok {
		return records, nil
	}
	return e.fetch(ctx, id)
}

func (e *Engine) fetch(ctx context.Context, id string) ([]Record, error) {
	changes := e.changeCount(id)
	d := e.store.Snapshot()
	p, ok := d.Provider(id)
	if !ok {
		return nil, errors.New("unknown provider")
	}
	var password string
	if p.Password != "" {
		var err error
		if password, err = config.ResolveRef(p.Password, d.Config.Server.SecretsDir); err != nil {
			return nil, err
		}
	} else {
		password = d.Secrets.Secrets[id]
	}
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	records, err := e.factory(p, password).Records(ctx)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	if e.changes[id] == changes {
		e.records[id] = records
	}
	e.mu.Unlock()
	return records, nil
}

var hostPattern = regexp.MustCompile(`^[\p{L}\p{N}_-]+(\.[\p{L}\p{N}_-]+)*$`)

// Links applies the rules to the records. Records matching no rule are ignored.
// The first matching rule sets the URL and every matching rule adds labels.
func Links(rules []config.Rule, records []Record) []store.Link {
	var hosts []string
	for _, r := range records {
		if host := strings.ToLower(strings.TrimSuffix(r.Name, ".")); hostPattern.MatchString(host) {
			hosts = append(hosts, host)
		}
	}
	slices.Sort(hosts)

	links := []store.Link{}
	for _, host := range slices.Compact(hosts) {
		var link *store.Link
		for _, rule := range rules {
			if !Matches(rule, host) {
				continue
			}
			if link == nil {
				link = &store.Link{Name: host, URL: buildURL(rule, host), Labels: []string{}}
			}
			link.Labels = store.Union(link.Labels, rule.Labels)
			link.Category = cmp.Or(link.Category, rule.Category)
		}
		if link != nil {
			links = append(links, *link)
		}
	}
	return links
}

// Matches reports whether the hostname meets all conditions of the rule.
func Matches(rule config.Rule, host string) bool {
	host = strings.ToLower(host)
	for _, c := range rule.Match {
		value := strings.ToLower(c.Value)
		var ok bool
		switch c.Type {
		case "contains":
			ok = strings.Contains(host, value)
		case "prefix":
			ok = strings.HasPrefix(host, value)
		case "suffix":
			ok = strings.HasSuffix(host, value)
		}
		if ok == c.Not {
			return false
		}
	}
	return len(rule.Match) > 0
}

func buildURL(rule config.Rule, host string) string {
	if rule.Port != 0 {
		host += ":" + strconv.Itoa(rule.Port)
	}
	return cmp.Or(rule.Scheme, "https") + "://" + host + rule.Path
}

func diff(previous, next []store.Link) Report {
	old := map[string]store.Link{}
	for _, l := range previous {
		old[store.LinkID(l.URL)] = l
	}
	var r Report
	for _, l := range next {
		id := store.LinkID(l.URL)
		o, ok := old[id]
		switch {
		case !ok:
			r.Added = append(r.Added, l.URL)
		case o.Name != l.Name || o.Category != l.Category || !slices.Equal(o.Labels, l.Labels):
			r.Changed = append(r.Changed, l.URL)
		}
		delete(old, id)
	}
	for _, l := range old {
		r.Removed = append(r.Removed, l.URL)
	}
	slices.Sort(r.Removed)
	return r
}
