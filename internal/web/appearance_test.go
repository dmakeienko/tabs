package web

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSubmittedBackground(t *testing.T) {
	upload := func(content []byte) *http.Request {
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		part, err := form.CreateFormFile("imageFile", "a.png")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write(content)
		_ = form.Close()
		r := httptest.NewRequest(http.MethodPost, "/", &body)
		r.Header.Set("Content-Type", form.FormDataContentType())
		return r
	}
	png := []byte("\x89PNG\r\n\x1a\n")
	image, err := submittedBackground(upload(png))
	if err != nil || !strings.HasPrefix(image, "data:image/png;base64,") {
		t.Errorf("png: %q, %v", image, err)
	}
	for name, content := range map[string][]byte{
		"page": []byte("<html></html>"),
		"svg":  []byte("<svg/>"),
		"big":  append(png, make([]byte, maxBackgroundSize)...),
	} {
		if _, err := submittedBackground(upload(content)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
