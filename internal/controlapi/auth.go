// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"time"
)

// loginLimiter is a fixed-size token bucket per client IP. Login is the one
// unauthenticated mutating endpoint, so without it an attacker can try tokens
// at line rate; 5 attempts then one per 6 seconds makes an online guess
// impractical while a fat-fingered human retries comfortably.
const (
	loginBurst          = 5
	loginRefillInterval = 6 * time.Second // one token per 6s
	loginBucketCap      = 512             // distinct IPs remembered before the oldest is dropped
)

type loginBuckets struct {
	mu      sync.Mutex
	byIP    map[string]float64 // ip -> tokens currently in the bucket
	lastTry map[string]time.Time
}

func newLoginBuckets() *loginBuckets {
	return &loginBuckets{
		byIP:    make(map[string]float64),
		lastTry: make(map[string]time.Time),
	}
}

var loginLimiter = newLoginBuckets()

// tokensLocked returns the current refilled token count for ip without mutating
// the map. Caller must hold l.mu.
func (l *loginBuckets) tokensLocked(ip string, now time.Time) (float64, bool) {
	tokens, exists := l.byIP[ip]
	if !exists {
		return loginBurst, false
	}
	if elapsed := now.Sub(l.lastTry[ip]); elapsed > 0 {
		tokens = min(float64(loginBurst), tokens+float64(elapsed)/float64(loginRefillInterval))
	}
	return tokens, true
}

// hasToken reports whether ip currently has at least 1 token available without
// consuming a token (used to gate credentialed API calls so valid tokens are
// never throttled while brute-force IPs are blocked even on a lucky guess).
func (l *loginBuckets) hasToken(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	tokens, _ := l.tokensLocked(ip, now)
	return tokens >= 1
}

// commitAttempt atomically checks whether ip has at least 1 token available
// and, when valid is false, deducts 1 token under l.mu. It returns true when
// the request may proceed (as authenticated if valid, or 401 if !valid) and
// false when ip is rate-limited (429), closing the TOCTOU burst bypass window
// without throttling concurrent valid requests.
func (l *loginBuckets) commitAttempt(ip string, now time.Time, valid bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	tokens, exists := l.tokensLocked(ip, now)
	if tokens < 1 {
		if exists && now.After(l.lastTry[ip]) {
			l.byIP[ip] = tokens
			l.lastTry[ip] = now
		}
		return false
	}
	if valid {
		return true
	}
	if !exists {
		if len(l.byIP) >= loginBucketCap {
			var oldestIP string
			var oldest time.Time
			for k, t := range l.lastTry {
				if oldestIP == "" || t.Before(oldest) {
					oldestIP, oldest = k, t
				}
			}
			if oldestIP != "" {
				delete(l.byIP, oldestIP)
				delete(l.lastTry, oldestIP)
			}
		}
		tokens = loginBurst
	}
	if !exists || now.After(l.lastTry[ip]) {
		l.lastTry[ip] = now
	}
	l.byIP[ip] = tokens - 1
	return true
}

// allow reports whether this IP may attempt a login now. The map is capped:
// when a new IP arrives at loginBucketCap the oldest entry by lastTry is
// evicted, so an IP spray cannot grow memory unboundedly.
func (l *loginBuckets) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	tokens, exists := l.byIP[ip]
	if !exists {
		if len(l.byIP) >= loginBucketCap {
			var oldestIP string
			var oldest time.Time
			for k, t := range l.lastTry {
				if oldestIP == "" || t.Before(oldest) {
					oldestIP, oldest = k, t
				}
			}
			if oldestIP != "" {
				delete(l.byIP, oldestIP)
				delete(l.lastTry, oldestIP)
			}
		}
		tokens = loginBurst
	} else if elapsed := now.Sub(l.lastTry[ip]); elapsed > 0 {
		tokens = min(float64(loginBurst), tokens+float64(elapsed)/float64(loginRefillInterval))
	}
	if !exists || now.After(l.lastTry[ip]) {
		l.lastTry[ip] = now
	}
	if tokens < 1 {
		l.byIP[ip] = tokens
		return false
	}
	l.byIP[ip] = tokens - 1
	return true
}

// clientIP extracts the requester's IP for rate limiting. X-Forwarded-For is
// intentionally ignored: this API is meant to be reached directly or through
// a trusted LAN reverse proxy, and honoring a client-supplied header would
// let the client rotate fake IPs past the limiter.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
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
	if !s.limiter().allow(clientIP(r), time.Now()) {
		// Fixed delay on denial: flattens timing differences between
		// "rate-limited" and "wrong token" answers.
		time.Sleep(250 * time.Millisecond)
		writeErr(w, http.StatusTooManyRequests, "too_many_attempts",
			"too many login attempts; retry later")
		return
	}
	if !s.matchToken(body.Token) {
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
