// Package config loads and validates the operator configuration and holds the
// types shared with the UI-managed settings.
package config

import (
	"bytes"
	"cmp"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const Version = 1

type Config struct {
	Version     int        `yaml:"version"`
	Server      Server     `yaml:"server"`
	OIDC        OIDC       `yaml:"oidc"`
	UI          UI         `yaml:"ui"`
	AdminGroups []string   `yaml:"adminGroups"`
	Providers   []Provider `yaml:"providers"`
	Rules       []Rule     `yaml:"rules"`
	Access      []Access   `yaml:"access"`
}

type Server struct {
	Listen      string        `yaml:"listen"`
	ExternalURL string        `yaml:"externalURL"`
	DataDir     string        `yaml:"dataDir"`
	SecretsDir  string        `yaml:"secretsDir"`
	SessionTTL  time.Duration `yaml:"sessionTTL"`
}

type OIDC struct {
	Issuer       string   `yaml:"issuer"`
	ClientID     string   `yaml:"clientID"`
	ClientSecret string   `yaml:"clientSecret"`
	Scopes       []string `yaml:"scopes"`
	GroupsClaim  string   `yaml:"groupsClaim"`
	EndSession   bool     `yaml:"endSession"`
}

type UI struct {
	DefaultGroup string `yaml:"defaultGroup"`
}

type Provider struct {
	ID       string        `yaml:"id"`
	Type     string        `yaml:"type"`
	Interval time.Duration `yaml:"interval,omitempty"`
	Address  string        `yaml:"address"`
	BindDN   string        `yaml:"bindDN"`
	Password string        `yaml:"password,omitempty"`
	CACert   string        `yaml:"caCert,omitempty"`
	Zones    []string      `yaml:"zones"`
}

type Rule struct {
	Category string      `yaml:"category,omitempty"`
	ID       string      `yaml:"id,omitempty"`
	Provider string      `yaml:"provider"`
	Match    []Condition `yaml:"match"`
	Labels   []string    `yaml:"labels"`
	Scheme   string      `yaml:"scheme,omitempty"`
	Port     int         `yaml:"port,omitempty"`
	Path     string      `yaml:"path,omitempty"`
}

type Condition struct {
	Type  string `yaml:"type"`
	Value string `yaml:"value"`
	Not   bool   `yaml:"not,omitempty"`
}

type Access struct {
	ID     string   `yaml:"id,omitempty"`
	Label  string   `yaml:"label"`
	Groups []string `yaml:"groups"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the operator chooses the path
	if err != nil {
		return nil, err
	}
	c := &Config{}
	if err := Decode(data, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Server.Listen = cmp.Or(c.Server.Listen, ":8080")
	c.Server.DataDir = cmp.Or(c.Server.DataDir, "data")
	c.Server.SecretsDir = cmp.Or(c.Server.SecretsDir, "/etc/tabs/secrets")
	c.Server.SessionTTL = cmp.Or(c.Server.SessionTTL, 8*time.Hour)
	c.Server.ExternalURL = strings.TrimSuffix(c.Server.ExternalURL, "/")
	c.OIDC.GroupsClaim = cmp.Or(c.OIDC.GroupsClaim, "groups")
	if c.OIDC.Scopes == nil {
		c.OIDC.Scopes = []string{"openid", "profile", "email"}
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func (c *Config) validate() error {
	if c.Version != Version {
		return fmt.Errorf("unsupported version %d", c.Version)
	}
	for name, v := range map[string]string{"server.externalURL": c.Server.ExternalURL, "oidc.issuer": c.OIDC.Issuer} {
		if u, err := url.Parse(v); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%s must be an http or https URL", name)
		}
	}
	if c.OIDC.ClientID == "" {
		return errors.New("oidc.clientID is required")
	}
	if c.OIDC.ClientSecret != "" {
		if err := CheckRef(c.OIDC.ClientSecret); err != nil {
			return fmt.Errorf("oidc.clientSecret: %w", err)
		}
	}
	for _, p := range c.Providers {
		if p.Password == "" {
			return fmt.Errorf("provider %q: password reference is required in the config file", p.ID)
		}
	}
	return nil
}

// Decode parses YAML or JSON, rejecting unknown fields.
func Decode(data []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

var (
	idPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	zonePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)
)

// Validate checks providers, discovery rules and label access as one set.
func Validate(providers []Provider, rules []Rule, access []Access) error {
	ids := map[string]bool{}
	for _, p := range providers {
		if ids[p.ID] {
			return fmt.Errorf("provider id %q is defined twice", p.ID)
		}
		ids[p.ID] = true
		if err := p.validate(); err != nil {
			return fmt.Errorf("provider %q: %w", p.ID, err)
		}
	}
	ruleIDs := map[string]bool{}
	for i, r := range rules {
		if r.ID != "" && ruleIDs[r.ID] {
			return fmt.Errorf("rule id %q is defined twice", r.ID)
		}
		ruleIDs[r.ID] = true
		if !ids[r.Provider] {
			return fmt.Errorf("rule %d: unknown provider %q", i+1, r.Provider)
		}
		if err := r.validate(); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	accessIDs := map[string]bool{}
	for _, a := range access {
		if a.ID != "" && accessIDs[a.ID] {
			return fmt.Errorf("access id %q is defined twice", a.ID)
		}
		accessIDs[a.ID] = true
		if a.Label == "" || a.Label == "*" || strings.Contains(strings.TrimSuffix(a.Label, "*"), "*") {
			return fmt.Errorf("access label %q: \"*\" is only allowed at the end of a label", a.Label)
		}
	}
	return nil
}

func (p Provider) validate() error {
	if !idPattern.MatchString(p.ID) {
		return errors.New("id must contain only lowercase letters, digits and dashes")
	}
	if p.Type != "activedirectory" {
		return fmt.Errorf("unsupported type %q", p.Type)
	}
	if p.Interval != 0 && p.Interval < time.Minute {
		return errors.New("interval must be at least 1m")
	}
	if u, err := url.Parse(p.Address); err != nil || u.Scheme != "ldaps" || u.Hostname() == "" || u.Path != "" || u.User != nil {
		return errors.New("address must look like ldaps://host or ldaps://host:port")
	}
	if p.BindDN == "" {
		return errors.New("bindDN is required")
	}
	if len(p.Zones) == 0 || slices.ContainsFunc(p.Zones, func(z string) bool { return !zonePattern.MatchString(z) }) {
		return errors.New("at least one valid DNS zone is required")
	}
	if p.CACert != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(p.CACert)) {
		return errors.New("caCert is not a PEM certificate")
	}
	if p.Password != "" {
		return CheckRef(p.Password)
	}
	return nil
}

func (r Rule) validate() error {
	if len(r.Match) == 0 {
		return errors.New("at least one condition is required")
	}
	for _, c := range r.Match {
		if !slices.Contains([]string{"contains", "prefix", "suffix"}, c.Type) || c.Value == "" {
			return errors.New("conditions need a type (contains, prefix or suffix) and a value")
		}
	}
	if !slices.Contains([]string{"", "http", "https"}, r.Scheme) {
		return errors.New("scheme must be http or https")
	}
	if r.Port < 0 || r.Port > 65535 {
		return errors.New("port is out of range")
	}
	if r.Path != "" && !strings.HasPrefix(r.Path, "/") {
		return errors.New("path must start with /")
	}
	return CheckLabels(r.Labels)
}

func CheckLabels(labels []string) error {
	for _, l := range labels {
		if l == "" || l != strings.TrimSpace(l) || strings.ContainsAny(l, ",*") {
			return fmt.Errorf("invalid label %q", l)
		}
	}
	return nil
}
