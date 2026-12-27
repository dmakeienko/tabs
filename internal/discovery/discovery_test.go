package discovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/dmakeienko/tabs/internal/config"
	"github.com/dmakeienko/tabs/internal/store"
)

func TestLinks(t *testing.T) {
	rules := []config.Rule{
		{Match: []config.Condition{{Type: "suffix", Value: ".APPS.example.com"}, {Type: "prefix", Value: "test-", Not: true}},
			Labels: []string{"apps"}},
		{Match: []config.Condition{{Type: "contains", Value: "pay"}}, Labels: []string{"apps", "team:pay"},
			Scheme: "http", Port: 8080, Path: "/ui"},
	}
	records := []Record{
		{"Pay.apps.example.com"}, {"pay.apps.example.com."}, {"test-x.apps.example.com"},
		{"other.example.com"}, {"*.apps.example.com"}, {"bad/pay"}, {"test-pay.apps.example.com"},
	}
	got := Links(rules, records)
	want := []store.Link{
		{Name: "pay.apps.example.com", URL: "https://pay.apps.example.com", Labels: []string{"apps", "team:pay"}},
		{Name: "test-pay.apps.example.com", URL: "http://test-pay.apps.example.com:8080/ui", Labels: []string{"apps", "team:pay"}},
	}
	if !slices.EqualFunc(got, want, func(a, b store.Link) bool {
		return a.Name == b.Name && a.URL == b.URL && slices.Equal(a.Labels, b.Labels)
	}) {
		t.Errorf("Links() = %+v", got)
	}
}

type fake struct {
	records []Record
	err     error
	during  func()
}

func (f *fake) Records(context.Context) ([]Record, error) {
	if f.during != nil {
		f.during()
	}
	return f.records, f.err
}

// newEngine has one provider, "ad", with a rule for the zone z.
func newEngine(t *testing.T, f *fake) (*Engine, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	content := `version: 1
server: {externalURL: "http://localhost", dataDir: "` + dir + `"}
oidc: {issuer: "http://localhost", clientID: tabs}
providers: [{id: ad, type: activedirectory, address: "ldaps://dc", bindDN: x, zones: [z], password: env:TABS_SECRET_AD}]
rules: [{provider: ad, match: [{type: suffix, value: .z}], labels: []}]
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TABS_SECRET_AD", "pw")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(cfgPath, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return New(s, func(config.Provider, string) Provider { return f }), s
}

func TestRemovalSafeguard(t *testing.T) {
	all := []Record{{"a.z"}, {"b.z"}, {"c.z"}, {"d.z"}}
	f := &fake{records: all}
	e, s := newEngine(t, f)

	run := func(approval string) (Report, int) {
		report, _ := e.Discover(t.Context(), "ad", approval)
		return report, len(s.Snapshot().Discovery.Providers["ad"])
	}
	if r, n := run(""); len(r.Added) != 4 || n != 4 {
		t.Fatalf("first run: %+v, %d links", r, n)
	}
	f.records = f.records[:2]
	if r, n := run(""); r.Paused || len(r.Removed) != 2 || n != 2 {
		t.Fatalf("removing half: %+v, %d links", r, n)
	}
	f.records = nil
	shown, n := run("")
	if !shown.Paused || len(shown.Removed) != 2 || n != 2 {
		t.Fatalf("removing all: %+v, %d links", shown, n)
	}
	f.err = errors.New("unreachable")
	if _, n := run(shown.Approval()); n != 2 || e.Status("ad").Error != "unreachable" {
		t.Fatalf("failed run: %d links, %+v", n, e.Status("ad"))
	}
	f.err = nil
	if r, n := run(shown.Approval()); r.Paused || n != 0 {
		t.Fatalf("confirmed run: %+v, %d links", r, n)
	}

	f.records = all
	run("")
	f.records = all[:1]
	shown, _ = run("")
	f.records = nil
	again, n := run(shown.Approval())
	if !again.Paused || len(again.Removed) != 4 || n != 4 {
		t.Fatalf("more removals than approved: %+v, %d links", again, n)
	}
	if r, n := run(again.Approval()); r.Paused || n != 0 {
		t.Fatalf("confirmed again: %+v, %d links", r, n)
	}
}

func TestChangeDuringRun(t *testing.T) {
	f := &fake{records: []Record{{"a.z"}}}
	e, _ := newEngine(t, f)
	f.during = func() { e.Due("ad") }
	if _, err := e.Discover(t.Context(), "ad", ""); err != nil {
		t.Fatal(err)
	}
	if !e.Status("ad").LastRun.IsZero() {
		t.Error("the provider is not due again")
	}
	f.during, f.records = nil, []Record{{"b.z"}}
	if got, err := e.Records(t.Context(), "ad"); err != nil || !slices.Equal(got, f.records) {
		t.Errorf("records read before the change are reused: %v, %v", got, err)
	}
}

func TestRuleLabelsApplyWithoutRemovals(t *testing.T) {
	for name, fail := range map[string]error{"paused run": nil, "failed run": errors.New("directory down")} {
		t.Run(name, func(t *testing.T) {
			f := &fake{records: []Record{{"a.z"}, {"b.z"}, {"c.z"}, {"d.z"}}}
			e, s := newEngine(t, f)
			if _, err := e.Discover(t.Context(), "ad", ""); err != nil {
				t.Fatal(err)
			}
			if err := s.Update(func(d *store.Data) error {
				d.Settings.Rules = append(d.Settings.Rules, config.Rule{Provider: "ad", Category: "Ops",
					Match: []config.Condition{{Type: "prefix", Value: "a"}}, Labels: []string{"secret"}})
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			// One new record and three gone: enough to pause.
			f.records, f.err = []Record{{"a.z"}, {"new.z"}}, fail

			// The second run checks that the first left the removals unconfirmed.
			for range 2 {
				report, err := e.Discover(t.Context(), "ad", "")
				if !errors.Is(err, fail) || report.Paused != (fail == nil) {
					t.Fatalf("Discover() = %+v, %v", report, err)
				}
				links := s.Snapshot().Discovery.Providers["ad"]
				if len(links) != 4 {
					t.Fatalf("%d links, want the 4 from before", len(links))
				}
				if !slices.Equal(links[0].Labels, []string{"secret"}) || links[0].Category != "Ops" {
					t.Errorf("a.z = %+v, want the new label and category", links[0])
				}
			}
		})
	}
}
