package web

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/dmakeienko/tabs/internal/auth"
	"github.com/dmakeienko/tabs/internal/store"
)

// The image is kept in the settings file, and a request is at most 1 MiB.
const maxBackgroundSize = 512 << 10

// uploadedBackground is the form value that keeps the current image.
const uploadedBackground = "image"

// background is how signed-in pages are painted.
type background struct {
	Preset string // "" is the plain page
	Image  string // address of the uploaded image
}

func backgroundOf(d store.Data) background {
	b := d.Settings.Background
	if strings.HasPrefix(b, "data:") {
		// The hash makes browsers drop their copy when the image changes.
		return background{Image: "/background?v=" + store.LinkID(b)}
	}
	return background{Preset: b}
}

func (s *server) appearance(w http.ResponseWriter, _ *http.Request, u *auth.Session) {
	s.appearancePage(w, u, nil)
}

func (s *server) appearancePage(w http.ResponseWriter, u *auth.Session, err error) {
	v := view{Title: "Appearance", User: u, Data: map[string]any{
		"Presets": store.BackgroundPresets,
		"Current": backgroundOf(s.store.Snapshot()),
	}}
	if err != nil {
		v.Error = err.Error()
	}
	s.render(w, "appearance", v)
}

// saveBackground sets the background for everyone. An uploaded file wins over
// the chosen preset.
func (s *server) saveBackground(w http.ResponseWriter, r *http.Request, u *auth.Session) {
	choice := r.PostFormValue("background")
	image, err := submittedBackground(r)
	if err == nil {
		err = s.change(u, "save background", "", func(d *store.Data) error {
			switch {
			case image != "":
				d.Settings.Background = image
			case choice == uploadedBackground:
				if !strings.HasPrefix(d.Settings.Background, "data:") {
					return errors.New("there is no uploaded image any more")
				}
			case choice == "" || slices.Contains(store.BackgroundPresets, choice):
				d.Settings.Background = choice
			default:
				return errors.New("unknown background")
			}
			return nil
		})
	}
	if err != nil {
		s.appearancePage(w, u, err)
		return
	}
	done(w, r, u, "/admin/appearance", "Background saved.")
}

// submittedBackground returns the uploaded image as a data URI, or "" without one.
func submittedBackground(r *http.Request) (string, error) {
	tooLarge := errors.New("the image is larger than 512 KB")
	file, _, err := r.FormFile("imageFile")
	var limit *http.MaxBytesError
	switch {
	case errors.Is(err, http.ErrMissingFile), errors.Is(err, http.ErrNotMultipart):
		return "", nil
	case errors.As(err, &limit):
		return "", tooLarge
	case err != nil:
		return "", err
	}
	defer func() { _ = file.Close() }()
	content, err := io.ReadAll(io.LimitReader(file, maxBackgroundSize+1))
	if err != nil {
		return "", err
	}
	if len(content) > maxBackgroundSize {
		return "", tooLarge
	}
	kind := http.DetectContentType(content)
	if !slices.Contains([]string{"image/png", "image/jpeg", "image/gif", "image/webp"}, kind) {
		return "", errors.New("the file is not a PNG, JPEG, GIF or WebP image")
	}
	return "data:" + kind + ";base64," + base64.StdEncoding.EncodeToString(content), nil
}

// backgroundImage serves the uploaded image.
func (s *server) backgroundImage(w http.ResponseWriter, r *http.Request) {
	meta, data, ok := strings.Cut(s.store.Snapshot().Settings.Background, ";base64,")
	content, err := base64.StdEncoding.DecodeString(data)
	if !ok || err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", strings.TrimPrefix(meta, "data:"))
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(content)
}
