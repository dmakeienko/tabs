package store

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dmakeienko/tabs/internal/config"
)

const baseConfig = `version: 1
server: {externalURL: "http://localhost:8080"}
oidc: {issuer: "http://localhost:8081/realms/tabs", clientID: tabs}
`

func open(t *testing.T, files map[string]string) (*Store, error) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if _, ok := files["config.yaml"]; !ok {
		write(t, cfgPath, baseConfig)
	}
	for name, content := range files {
		write(t, filepath.Join(dir, name), content)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	cfg.Server.DataDir = dir
	return Open(cfgPath, cfg)
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func providers(ids ...string) string {
	out := "version: 1\nproviders:\n"
	for _, id := range ids {
		out += "  - {id: " + id + ", type: activedirectory, address: \"ldaps://dc\", bindDN: cn=x, zones: [corp.example.com]}\n"
	}
	return out
}

func find(cards []Card, name string) (Card, bool) {
	i := slices.IndexFunc(cards, func(c Card) bool { return c.Name == name })
	if i < 0 {
		return Card{}, false
	}
	return cards[i], true
}

func TestMerge(t *testing.T) {
	payments := LinkID("https://pay.example.com")
	hidden := LinkID("https://hidden.example.com")
	s, err := open(t, map[string]string{
		settingsFile: providers("a", "b"),
		discoveryFile: `version: 1
providers:
  a:
    - {name: pay.example.com, url: "https://pay.example.com", labels: [apps, env:prod]}
    - {name: hidden.example.com, url: "https://hidden.example.com", labels: []}
    - {name: dup.example.com, url: "https://DUP.example.com:443/", labels: [env:prod]}
  b:
    - {name: pay.example.com, url: "https://pay.example.com/", labels: [b]}
  removed:
    - {name: gone.example.com, url: "https://gone.example.com", labels: []}
`,
		manualFile: `version: 1
links:
  - {name: Duplicate, url: "https://dup.example.com", labels: [infra]}
  - {name: Second duplicate, url: "https://dup.example.com/", labels: []}
overrides:
  - {id: ` + payments + `, name: Payments, addLabels: [team:payments], removeLabels: [apps]}
  - {id: ` + hidden + `, hidden: true}
  - {id: 0000000000000000, name: Orphan}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	d := s.Snapshot()
	home := d.Home()
	if len(home) != 3 {
		t.Fatalf("home = %+v", home)
	}
	pay, _ := find(home, "Payments")
	if want := []string{"env:prod", "b", "team:payments"}; !slices.Equal(pay.Labels, want) {
		t.Errorf("payments labels = %v, want %v", pay.Labels, want)
	}
	dup, _ := find(home, "Duplicate")
	if want := []string{"infra", "env:prod"}; !slices.Equal(dup.Labels, want) {
		t.Errorf("duplicate labels = %v, want %v", dup.Labels, want)
	}
	second, _ := find(home, "Second duplicate")
	if want := []string{"env:prod"}; !slices.Equal(second.Labels, want) {
		t.Errorf("second duplicate labels = %v, want %v", second.Labels, want)
	}
	cards := d.Cards()
	if c, ok := find(cards, "Orphan"); !ok || !c.Orphaned {
		t.Error("orphaned override is not listed")
	}
	if c, ok := find(cards, "hidden.example.com"); !ok || !c.Hidden {
		t.Error("hidden link is not listed for admins")
	}
	if _, ok := find(cards, "gone.example.com"); ok {
		t.Error("link of a removed provider is listed")
	}
}

func TestNormalizeURL(t *testing.T) {
	for in, want := range map[string]string{
		"HTTPS://Grafana.Example.com:443/": "https://grafana.example.com",
		"http://a.example.com:80/x?y=1":    "http://a.example.com/x?y=1",
		"https://a.example.com:8443":       "https://a.example.com:8443",
	} {
		if got, err := NormalizeURL(in); err != nil || got != want {
			t.Errorf("NormalizeURL(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"javascript:alert(1)", "data:text/html,x", "ftp://a", "//a", "https://", ""} {
		if _, err := NormalizeURL(in); err == nil {
			t.Errorf("NormalizeURL(%q) accepted", in)
		}
	}
}

func TestOpenRejectsInvalidFiles(t *testing.T) {
	cases := map[string]map[string]string{
		"missing version": {manualFile: "links: []\n"},
		"future version":  {manualFile: "version: 2\n"},
		"unknown field":   {settingsFile: "version: 1\naccess: [{label: a, group: [x]}]\n"},
		"bad scheme":      {manualFile: "version: 1\nlinks: [{name: x, url: \"javascript:alert(1)\"}]\n"},
		"bare wildcard":   {settingsFile: "version: 1\naccess: [{label: \"*\", groups: [x]}]\n"},
		"id in both": {
			"config.yaml": baseConfig + "providers: [{id: a, type: activedirectory, address: \"ldaps://dc\", bindDN: x, zones: [z], password: env:TABS_SECRET_A}]\n",
			settingsFile:  providers("a"),
		},
	}
	for name, files := range cases {
		if _, err := open(t, files); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestUpdateAndReload(t *testing.T) {
	s, err := open(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.dir, manualFile)
	write(t, path, "version: 1\nlinks: [{name: Hand, url: \"https://hand.example.com\"}]\n")

	add := func(d *Data) error {
		d.Manual.Links = append(d.Manual.Links, Link{ID: "ui", Name: "UI", URL: "https://ui.example.com"})
		return nil
	}
	if err := s.Update(add); err != nil {
		t.Fatal(err)
	}
	if n := len(s.Snapshot().Manual.Links); n != 2 {
		t.Fatalf("hand edit lost, %d links", n)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, %v", info.Mode(), err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, secretsFile)); err == nil {
		t.Error("unchanged file was written")
	}

	write(t, path, "version: 1\nlinks: [{name: Broken}]\n")
	if err := s.Reload(); err == nil || s.Err() == nil {
		t.Fatal("invalid file accepted")
	}
	if n := len(s.Snapshot().Manual.Links); n != 2 {
		t.Fatalf("last good state lost, %d links", n)
	}
	if err := s.Update(add); err == nil {
		t.Error("update overwrote an invalid file")
	}

	boom := errors.New("boom")
	write(t, path, "version: 1\n")
	if err := s.Update(func(*Data) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
}

func TestSecretsErrorDoesNotQuoteValues(t *testing.T) {
	_, err := open(t, map[string]string{secretsFile: "version: 1\nsecrets: hunter2\n"})
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("err = %v", err)
	}
}
