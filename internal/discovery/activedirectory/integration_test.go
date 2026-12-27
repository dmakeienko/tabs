//go:build integration

package activedirectory

import (
	"os"
	"slices"
	"testing"

	"github.com/dmakeienko/tabs/internal/config"
)

// Needs the Samba domain controller from deploy/dev/compose.yaml.
func TestSamba(t *testing.T) {
	ca, err := os.ReadFile("../../../deploy/dev/certs/ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	p := config.Provider{
		ID: "ad", Type: "activedirectory", Address: "ldaps://localhost:1636", CACert: string(ca),
		BindDN: "CN=svc-tabs,CN=Users,DC=corp,DC=example,DC=com", Zones: []string{"corp.example.com"},
	}
	records, err := New(p, "Passw0rd!").Records(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range records {
		names = append(names, r.Name)
	}
	for _, want := range []string{"web.apps", "api.apps", "www.apps", "test-web.apps"} {
		if !slices.Contains(names, want+".corp.example.com") {
			t.Errorf("%s is missing from %v", want, names)
		}
	}
	if slices.Contains(names, "*.apps.corp.example.com") {
		t.Error("wildcard record returned")
	}

	if _, err := New(p, "wrong").Records(t.Context()); err == nil {
		t.Error("wrong password accepted")
	}
	p.CACert = ""
	if _, err := New(p, "Passw0rd!").Records(t.Context()); err == nil {
		t.Error("untrusted certificate accepted")
	}
}
