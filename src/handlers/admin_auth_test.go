package handlers

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"hubproxy/config"
)

func TestAdminSessionRolesAndCSRF(t *testing.T) {
	router := gin.New()
	RegisterDownloadAuth(router,
		config.DownloadAuthConfig{Username: "reader", Password: "read-pass"},
		config.DownloadAuthConfig{Username: "operator", Password: "admin-pass"})
	router.GET("/download", func(c *gin.Context) {
		if !DownloadAuthenticated(c) || c.Request.Header.Get("Authorization") != "" ||
			strings.Contains(c.Request.Header.Get("Cookie"), downloadSessionCookieName) {
			c.Status(http.StatusUnauthorized)
			return
		}
		c.Status(http.StatusOK)
	})
	admin := router.Group("/admin", AdminOnly, AdminMutationGuard)
	admin.Any("/probe", func(c *gin.Context) { c.Status(http.StatusOK) })
	serve := func(r *http.Request, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return expectDownloadStatus(t, w, status)
	}
	req := func(method, path string, cookie *http.Cookie) *http.Request {
		r := httptest.NewRequest(method, "https://hub.local"+path, nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		return r
	}
	login := func(name, password, location string) *http.Cookie {
		r := newDownloadLoginRequest(name, password)
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Origin", "https://hub.local")
		w := serve(r, http.StatusSeeOther)
		if got := w.Header().Get("Location"); got != location {
			t.Fatalf("redirect = %q; want %q", got, location)
		}
		return downloadSessionFromResponse(t, w)
	}
	serve(req("GET", "/admin/probe", nil), 401)
	reader := login("reader", "read-pass", "/login")
	serve(req("GET", "/admin/probe", reader), 403)
	if w := serve(req("GET", "/login", reader), 200); strings.Contains(w.Body.String(), "/admin/winget") {
		t.Fatal("download user saw the admin link")
	}
	for _, basic := range []struct{ name, password string }{{"reader", "read-pass"}, {"operator", "admin-pass"}} {
		for _, tc := range []struct {
			path   string
			status int
		}{{"/download", 200}, {"/admin/probe", 403}} {
			r := req("GET", tc.path, nil)
			r.SetBasicAuth(basic.name, basic.password)
			serve(r, tc.status)
		}
	}
	plain := newDownloadLoginRequest("operator", "admin-pass")
	plain.Header.Set("X-Forwarded-Proto", "https")
	plain.RemoteAddr = "203.0.113.4:123"
	serve(plain, 403)
	plain = newDownloadLoginRequest("operator", "admin-pass")
	plain.Header.Set("X-Forwarded-Proto", "https")
	plain.RemoteAddr = "127.0.0.1:123"
	serve(plain, 303)
	session := login("operator", "admin-pass", "/admin/winget")
	serve(req("GET", "/download", session), 200)
	serve(req("GET", "/admin/probe", session), 200)
	foreign := req("GET", "/admin/probe", session)
	foreign.Header.Set("Origin", "https://other.example")
	serve(foreign, 403)
	if w := serve(req("GET", "/login", session), 200); !strings.Contains(w.Body.String(), "/admin/winget") {
		t.Fatal("missing admin link")
	}
	for _, tc := range []struct {
		origin, site string
		status       int
	}{
		{"", "", 403}, {"https://evil.test", "", 403}, {"https://hub.local", "same-site", 403},
		{"https://evil.test", "same-origin", 403}, {"http://hub.local", "", 403}, {"null", "", 403},
		{"https://hub.local", "", 200}, {"", "same-origin", 200},
	} {
		r := req("PUT", "/admin/probe", session)
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		if tc.site != "" {
			r.Header.Set("Sec-Fetch-Site", tc.site)
		}
		serve(r, tc.status)
	}
	r := req("POST", "/logout", session)
	r.Header.Set("Origin", "https://hub.local")
	serve(r, 303)
	serve(req("GET", "/admin/probe", session), 401)
}

func TestUnconfiguredAdminIsClosed(t *testing.T) {
	router := gin.New()
	RegisterDownloadAuth(router, config.DownloadAuthConfig{Username: "read", Password: "pass"})
	router.GET("/management", AdminOnly, func(c *gin.Context) { c.Status(200) })
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "https://hub.local/management", nil)
	r.SetBasicAuth("read", "pass")
	router.ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatalf("disabled admin returned %d", w.Code)
	}
}

func TestAdminBasicRequiresHTTPS(t *testing.T) {
	router := gin.New()
	RegisterDownloadAuth(router, config.DownloadAuthConfig{Username: "reader", Password: "read-pass"},
		config.DownloadAuthConfig{Username: "operator", Password: "admin-pass"})
	router.GET("/large-file", func(c *gin.Context) {
		if len(c.Request.Header.Values("Authorization")) != 0 {
			t.Error("local Basic header reached the download handler")
		}
		if !DownloadAuthenticated(c) {
			RequireDownloadLogin(c)
			return
		}
		c.Status(http.StatusOK)
	})
	for _, tc := range []struct {
		name, scheme, peer, forwarded, username, password string
		status                                            int
	}{
		{"plain admin", "http", "203.0.113.4:123", "", "operator", "admin-pass", 401},
		{"untrusted proxy", "http", "203.0.113.4:123", "https", "operator", "admin-pass", 401},
		{"plain behind proxy", "http", "127.0.0.1:123", "http", "operator", "admin-pass", 401},
		{"trusted TLS termination", "http", "127.0.0.1:123", "https", "operator", "admin-pass", 200},
		{"direct TLS", "https", "203.0.113.4:123", "", "operator", "admin-pass", 200},
		{"legacy download account", "http", "203.0.113.4:123", "", "reader", "read-pass", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", tc.scheme+"://hub.local/large-file", nil)
			r.RemoteAddr = tc.peer
			if tc.forwarded != "" {
				r.Header.Set("X-Forwarded-Proto", tc.forwarded)
			}
			r.SetBasicAuth(tc.username, tc.password)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			expectDownloadStatus(t, w, tc.status)
		})
	}
}
