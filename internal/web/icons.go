package web

import (
	"encoding/base64"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/dmakeienko/tabs/internal/store"
)

// Uploaded icons are kept in the settings file, so they have to stay small.
const maxIconSize = 64 << 10

// submittedIcon returns the uploaded image as a data URI, or else the address.
// It returns "" when the form has neither.
func submittedIcon(r *http.Request, address string) (string, error) {
	file, header, err := r.FormFile("iconFile")
	if errors.Is(err, http.ErrMissingFile) || errors.Is(err, http.ErrNotMultipart) {
		if address == "" {
			return "", nil
		}
		return address, store.CheckIcon(address)
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	content, err := io.ReadAll(io.LimitReader(file, maxIconSize+1))
	if err != nil {
		return "", err
	}
	if len(content) > maxIconSize {
		return "", errors.New("the icon file is larger than 64 KB")
	}
	kind := http.DetectContentType(content)
	// An SVG is text to the detection. A script in it does not run in an img element.
	if strings.HasSuffix(strings.ToLower(header.Filename), ".svg") && strings.Contains(string(content), "<svg") {
		kind = "image/svg+xml"
	}
	if !strings.HasPrefix(kind, "image/") {
		return "", errors.New("the icon file is not an image")
	}
	return "data:" + kind + ";base64," + base64.StdEncoding.EncodeToString(content), nil
}

// icons returns the image source of each category icon. An uploaded one is in
// the data itself; one given as an address is served by categoryIcon.
func icons(d store.Data) map[string]template.URL {
	out := map[string]template.URL{}
	for name, icon := range d.Settings.Categories {
		if store.CheckIcon(icon) != nil {
			continue
		}
		if !strings.HasPrefix(icon, "data:") {
			// The hash makes browsers drop their copy when the address changes.
			icon = "/category-icons?" + url.Values{"name": {name}, "v": {store.LinkID(icon)}}.Encode()
		}
		out[name] = template.URL(icon) //nolint:gosec // an uploaded image or a local path, only used as an img source
	}
	return out
}
