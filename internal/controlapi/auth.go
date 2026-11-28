// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"encoding/json"
	"net/http"
)

// registerAuth mounts the cookie session endpoints on the OUTER mux: login is
// the request that earns the credential, so it cannot sit behind auth(). They
// enforce their own rules instead (see handleAuthLogin).
func (s *Server) registerAuth(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)
}

// handleAuthLogin verifies the submitted token and, on match, sets the session
// cookie. The cookie is scoped to /api, HttpOnly (invisible to page scripts,
// unlike a localStorage token) and SameSite=Strict (never attached to
// cross-site requests, so the API is CSRF-safe). An invalid token is a plain
// 401 -- the same response the protected routes would give -- so the endpoint
// cannot be used to probe the token faster than calling a route.
func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if s.cfg.Token == "" {
		writeErr(w, http.StatusForbidden, "api_token_unconfigured",
			"the control API is enabled without a token; set api.token")
		return
	}
	if body.Token != s.cfg.Token {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "bad token")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     AuthCookieName,
		Value:    s.cfg.Token,
		Path:     AuthCookiePath,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		// A daemon restart with a changed api_token invalidates the session by
		// value mismatch anyway; a long Max-Age just avoids re-login noise.
		MaxAge: 30 * 24 * 3600, // 30 days
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleAuthLogout clears the session cookie.
func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     AuthCookieName,
		Value:    "",
		Path:     AuthCookiePath,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
