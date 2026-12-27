package web

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSubmittedIcon(t *testing.T) {
	upload := func(name string, content []byte) *http.Request {
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		part, err := form.CreateFormFile("iconFile", name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write(content)
		_ = form.Close()
		r := httptest.NewRequest(http.MethodPost, "/", &body)
		r.Header.Set("Content-Type", form.FormDataContentType())
		return r
	}
	icon, err := submittedIcon(upload("a.svg", []byte("<svg/>")), "")
	if err != nil || !strings.HasPrefix(icon, "data:image/svg+xml;base64,") {
		t.Errorf("svg: %q, %v", icon, err)
	}
	for name, content := range map[string][]byte{
		"page.png": []byte("<html></html>"),
		"big.svg":  append([]byte("<svg>"), make([]byte, maxIconSize)...),
	} {
		if _, err := submittedIcon(upload(name, content), ""); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	plain := httptest.NewRequest(http.MethodPost, "/", nil)
	if _, err := submittedIcon(plain, "javascript:alert(1)"); err == nil {
		t.Error("script address was accepted")
	}
}
