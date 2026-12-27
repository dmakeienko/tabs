// Package access decides which links a user can see.
package access

import (
	"slices"
	"strings"

	"github.com/dmakeienko/tabs/internal/config"
)

// Allowed reports whether groups satisfy every rule that matches any of the labels.
func Allowed(rules []config.Access, labels, groups []string) bool {
	for _, r := range rules {
		matched := slices.ContainsFunc(labels, func(l string) bool { return match(r.Label, l) })
		if matched && !Intersects(r.Groups, groups) {
			return false
		}
	}
	return true
}

func Restricted(rules []config.Access, label string) bool {
	return slices.ContainsFunc(rules, func(r config.Access) bool { return match(r.Label, label) })
}

func Intersects(a, b []string) bool {
	return slices.ContainsFunc(a, func(v string) bool { return slices.Contains(b, v) })
}

func match(pattern, label string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(label, prefix)
	}
	return pattern == label
}
