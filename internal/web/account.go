package web

import (
	"net/http"
	"slices"

	"github.com/dmakeienko/tabs/internal/auth"
)

// account shows the signed-in user the groups that decide which links they see.
func (s *server) account(w http.ResponseWriter, _ *http.Request, u *auth.Session) {
	// Sorted copy: other requests read the session's groups at the same time.
	s.render(w, "account", view{Title: "My Account", User: u, Data: slices.Sorted(slices.Values(u.Groups))})
}
