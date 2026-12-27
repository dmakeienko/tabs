package access

import (
	"testing"

	"github.com/dmakeienko/tabs/internal/config"
)

func TestAllowed(t *testing.T) {
	rules := []config.Access{
		{Label: "env:*", Groups: []string{"developers", "sre"}},
		{Label: "env:prod", Groups: []string{"sre"}},
		{Label: "secret", Groups: []string{}},
		{Label: "team:pay*", Groups: []string{"payments"}},
	}
	tests := []struct {
		name   string
		labels []string
		groups []string
		want   bool
	}{
		{"no labels", nil, nil, true},
		{"unrestricted label", []string{"infra"}, nil, true},
		{"one rule, member", []string{"env:dev"}, []string{"developers"}, true},
		{"one rule, outsider", []string{"env:dev"}, []string{"sales"}, false},
		{"overlapping rules need both", []string{"env:prod"}, []string{"developers"}, false},
		{"overlapping rules satisfied", []string{"env:prod"}, []string{"sre"}, true},
		{"several labels, one unmet", []string{"env:dev", "team:payments"}, []string{"sre"}, false},
		{"several labels, all met", []string{"env:dev", "team:payments"}, []string{"sre", "payments"}, true},
		{"empty group list means nobody", []string{"secret"}, []string{"sre", "developers", "payments"}, false},
		{"wildcard is a prefix", []string{"team:pay"}, []string{"sre"}, false},
	}
	for _, tt := range tests {
		if got := Allowed(rules, tt.labels, tt.groups); got != tt.want {
			t.Errorf("%s: Allowed(%v, %v) = %v", tt.name, tt.labels, tt.groups, got)
		}
	}
}
