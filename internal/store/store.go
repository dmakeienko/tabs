// Package store keeps the state in YAML files in the data directory.
package store

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/dmakeienko/tabs/internal/config"
)

const (
	settingsFile  = "settings.yaml"
	secretsFile   = "secrets.yaml"
	manualFile    = "manual.yaml"
	discoveryFile = "discovery.yml"
	favoritesFile = "favorites.yaml"
)

type Store struct {
	configPath string
	dir        string

	mu   sync.RWMutex
	data Data
	err  error
}

// Open loads all files. It fails on an invalid file, because starting without
// the label access rules would show restricted links to everyone.
func Open(configPath string, cfg *config.Config) (*Store, error) {
	s := &Store{configPath: configPath, dir: cfg.Server.DataDir}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	data, err := s.read()
	s.data = data
	return s, err
}

// Snapshot returns the current data. Callers must not modify it.
func (s *Store) Snapshot() Data {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data
}

// Err is the reason the files could not be reloaded, if any.
func (s *Store) Err() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.err
}

// Reload picks up hand edits. Invalid files keep the last good state.
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.read()
	s.err = err
	if err == nil {
		s.data = data
	}
	return err
}

// Update re-reads the files, applies fn and writes the files it changed.
func (s *Store) Update(fn func(*Data) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.read()
	if err != nil {
		return err
	}
	before, err := encode(data)
	if err != nil {
		return err
	}
	if err := fn(&data); err != nil {
		return err
	}
	if err := data.validate(); err != nil {
		return err
	}
	after, err := encode(data)
	if err != nil {
		return err
	}
	for name, content := range after {
		if !bytes.Equal(content, before[name]) {
			if err := writeFile(filepath.Join(s.dir, name), content); err != nil {
				return err
			}
		}
	}
	s.data, s.err = data, nil
	return nil
}

func (s *Store) read() (Data, error) {
	cfg, err := config.Load(s.configPath)
	if err != nil {
		return Data{}, err
	}
	d := Data{
		Config:    cfg,
		Settings:  Settings{Version: config.Version},
		Secrets:   Secrets{Version: config.Version},
		Manual:    Manual{Version: config.Version},
		Discovery: Discovery{Version: config.Version},
		Favorites: Favorites{Version: config.Version},
	}
	for name, v := range d.files() {
		content, err := os.ReadFile(filepath.Join(s.dir, name)) //nolint:gosec // fixed names in the data directory
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return Data{}, err
		}
		var header struct {
			Version int `yaml:"version"`
		}
		err = yaml.Unmarshal(content, &header)
		if err == nil && header.Version != config.Version {
			err = fmt.Errorf("unsupported version %d", header.Version)
		}
		if err == nil {
			err = config.Decode(content, v)
		}
		if err != nil {
			// Parse errors can quote values from the file.
			if name == secretsFile {
				err = errors.New("invalid file")
			}
			return Data{}, fmt.Errorf("%s: %w", name, err)
		}
	}
	d.fillIDs()
	if d.Secrets.Secrets == nil {
		d.Secrets.Secrets = map[string]string{}
	}
	if d.Discovery.Providers == nil {
		d.Discovery.Providers = map[string][]Link{}
	}
	return d, d.validate()
}

func (d *Data) files() map[string]any {
	return map[string]any{
		settingsFile:  &d.Settings,
		secretsFile:   &d.Secrets,
		manualFile:    &d.Manual,
		discoveryFile: &d.Discovery,
		favoritesFile: &d.Favorites,
	}
}

// fillIDs derives missing IDs from the content, so they are the same on every read.
func (d *Data) fillIDs() {
	for i, l := range d.Manual.Links {
		if l.ID == "" {
			d.Manual.Links[i].ID = hash("manual\n" + l.Name + "\n" + l.URL)
		}
	}
	for i, r := range d.Settings.Rules {
		if r.ID == "" {
			d.Settings.Rules[i].ID = hash(fmt.Sprintf("rule\n%v", r))
		}
	}
	for i, a := range d.Settings.Access {
		if a.ID == "" {
			d.Settings.Access[i].ID = hash(fmt.Sprintf("access\n%v", a))
		}
	}
}

func (d Data) validate() error {
	if err := config.Validate(d.Providers(), d.Rules(), d.Access()); err != nil {
		return err
	}
	for name, icon := range d.Settings.Categories {
		if icon == "" {
			continue
		}
		if err := CheckIcon(icon); err != nil {
			return fmt.Errorf("category %q: %w", name, err)
		}
	}
	if b := d.Settings.Background; b != "" && !slices.Contains(BackgroundPresets, b) && !strings.HasPrefix(b, "data:image/") {
		return fmt.Errorf("unknown background %q", b)
	}
	ids := map[string]bool{}
	for _, l := range d.Manual.Links {
		if ids[l.ID] {
			return fmt.Errorf("link id %q is defined twice", l.ID)
		}
		ids[l.ID] = true
		if strings.TrimSpace(l.Name) == "" {
			return errors.New("a link needs a name")
		}
		if _, err := NormalizeURL(l.URL); err != nil {
			return fmt.Errorf("link %q: %w", l.Name, err)
		}
		if err := config.CheckLabels(l.Labels); err != nil {
			return fmt.Errorf("link %q: %w", l.Name, err)
		}
	}
	for _, o := range d.Manual.Overrides {
		if o.ID == "" {
			return errors.New("an override needs an id")
		}
		if o.URL != "" {
			if _, err := NormalizeURL(o.URL); err != nil {
				return fmt.Errorf("override %q: %w", o.ID, err)
			}
		}
		if err := config.CheckLabels(o.AddLabels); err != nil {
			return fmt.Errorf("override %q: %w", o.ID, err)
		}
	}
	for _, links := range d.Discovery.Providers {
		for _, l := range links {
			if _, err := NormalizeURL(l.URL); err != nil {
				return fmt.Errorf("discovered link %q: %w", l.Name, err)
			}
		}
	}
	return nil
}

func encode(d Data) (map[string][]byte, error) {
	out := map[string][]byte{}
	for name, v := range d.files() {
		content, err := yaml.Marshal(v)
		if err != nil {
			return nil, err
		}
		out[name] = content
	}
	return out, nil
}

// writeFile replaces path atomically. The new file has mode 0600.
func writeFile(path string, content []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.Write(content)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
