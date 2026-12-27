package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const envPrefix = "TABS_SECRET_"

var errRef = errors.New("secret must be a reference: env:" + envPrefix + "* or file:<name>")

func IsRef(s string) bool {
	return strings.HasPrefix(s, "env:") || strings.HasPrefix(s, "file:")
}

func CheckRef(ref string) error {
	kind, name, _ := strings.Cut(ref, ":")
	switch {
	case kind == "env" && strings.HasPrefix(name, envPrefix):
		return nil
	case kind == "file" && name != "." && filepath.IsLocal(name) && name == filepath.Base(name):
		return nil
	}
	return errRef
}

// ResolveRef reads the secret a reference points to.
func ResolveRef(ref, secretsDir string) (string, error) {
	if err := CheckRef(ref); err != nil {
		return "", err
	}
	kind, name, _ := strings.Cut(ref, ":")
	if kind == "env" {
		if v := os.Getenv(name); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("environment variable %s is not set", name)
	}
	f, err := os.OpenInRoot(secretsDir, name)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(f)
	return strings.TrimRight(string(data), "\r\n"), err
}
