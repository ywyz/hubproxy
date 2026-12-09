package utils

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"hubproxy/config"
)

func TestExtractIPFromAddress(t *testing.T) {
	if got := extractIPFromAddress("127.0.0.1:5000"); got != "127.0.0.1" {
		t.Fatalf("extract IPv4 = %q", got)
	}
	if got := extractIPFromAddress("[2001:db8::1]:5000"); got != "2001:db8::1" {
		t.Fatalf("extract IPv6 = %q", got)
	}
}

func TestNormalizeIPv6ForRateLimit(t *testing.T) {
	if got := normalizeIPForRateLimit("192.168.1.2"); got != "192.168.1.2" {
		t.Fatalf("IPv4 normalized = %q", got)
	}
	if got := normalizeIPForRateLimit("2001:db8::1"); got != "2001:db8::/64" {
		t.Fatalf("IPv6 normalized = %q", got)
	}
}

func TestClientIPIgnoresSpoofedXFFWithoutTrustedProxy(t *testing.T) {
	gin.SetMode(gin.TestMode)

	router := gin.New()
	ConfigureTrustedProxies(router)

	var got string
	router.GET("/", func(c *gin.Context) {
		got = c.ClientIP()
	})

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "203.0.113.50:12345"
	req.Header.Set("X-Forwarded-For", "127.0.0.1")

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if got != "203.0.113.50" {
		t.Fatalf("ClientIP() = %q, want 203.0.113.50", got)
	}
}

func TestClientIPTrustsXFFFromTrustedProxy(t *testing.T) {
	gin.SetMode(gin.TestMode)

	router := gin.New()
	if err := router.SetTrustedProxies([]string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}

	var got string
	router.GET("/", func(c *gin.Context) {
		got = c.ClientIP()
	})

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("X-Forwarded-For", "203.0.113.50")

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if got != "203.0.113.50" {
		t.Fatalf("ClientIP() = %q, want 203.0.113.50", got)
	}
}

func rateLimitTestURLs() (latest, releases, asset string) {
	return "/https://api.github.com/repos/acme/tool/releases/latest",
		"/https://api.github.com/repos/acme/tool/releases?per_page=1",
		"/https://github.com/acme/tool/releases/download/v1.2.3/tool.exe"
}

func newRateLimitTestLimiter(t *testing.T, body string) *IPRateLimiter {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_PATH", path)
	if err := config.LoadConfig(); err != nil {
		t.Fatal(err)
	}
	return InitGlobalLimiter()
}

func newRateLimitTestRouter(limiter *IPRateLimiter) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(RateLimitMiddleware(limiter))
	router.NoRoute(func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})
	return router
}

func serveRateLimitTestRequest(router *gin.Engine, method, target, remoteIP string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = net.JoinHostPort(remoteIP, "12345")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)
	return recorder
}

func updateRateLimitTestConfig(limit int) string {
	return fmt.Sprintf(`
[rateLimit]
requestLimit = %d
periodHours = 3.0
updateRepository = "acme/tool"
updateAsset = "tool.exe"
`, limit)
}

func TestUpdateRateLimitDoesNotConsumeOrdinaryBucket(t *testing.T) {
	latest, _, _ := rateLimitTestURLs()
	limiter := newRateLimitTestLimiter(t, updateRateLimitTestConfig(1))
	router := newRateLimitTestRouter(limiter)
	const client = "203.0.113.21"

	if got := serveRateLimitTestRequest(router, http.MethodGet, latest, client, nil).Code; got != http.StatusNoContent {
		t.Fatalf("update request status = %d, want 204", got)
	}
	if got := serveRateLimitTestRequest(router, http.MethodGet, "/ordinary", client, nil).Code; got != http.StatusNoContent {
		t.Fatalf("ordinary request status = %d, want 204", got)
	}
	if got := serveRateLimitTestRequest(router, http.MethodGet, "/ordinary", client, nil).Code; got != http.StatusTooManyRequests {
		t.Fatalf("second ordinary request status = %d, want 429", got)
	}
	if got := serveRateLimitTestRequest(router, http.MethodGet, latest, client, nil).Code; got != http.StatusTooManyRequests {
		t.Fatalf("second update request status = %d, want 429", got)
	}
}

func TestOrdinaryRateLimitDoesNotConsumeUpdateBucket(t *testing.T) {
	latest, _, _ := rateLimitTestURLs()
	limiter := newRateLimitTestLimiter(t, updateRateLimitTestConfig(1))
	router := newRateLimitTestRouter(limiter)
	const client = "203.0.113.22"

	if got := serveRateLimitTestRequest(router, http.MethodGet, "/ordinary", client, nil).Code; got != http.StatusNoContent {
		t.Fatalf("ordinary request status = %d, want 204", got)
	}
	if got := serveRateLimitTestRequest(router, http.MethodGet, latest, client, nil).Code; got != http.StatusNoContent {
		t.Fatalf("update request status = %d, want 204", got)
	}
	if got := serveRateLimitTestRequest(router, http.MethodGet, latest, client, nil).Code; got != http.StatusTooManyRequests {
		t.Fatalf("second update request status = %d, want 429", got)
	}
	if got := serveRateLimitTestRequest(router, http.MethodGet, "/ordinary", client, nil).Code; got != http.StatusTooManyRequests {
		t.Fatalf("second ordinary request status = %d, want 429", got)
	}
}

func TestUpdateRateLimitAllowsLatestAndFourRangeRequests(t *testing.T) {
	latest, _, asset := rateLimitTestURLs()
	limiter := newRateLimitTestLimiter(t, updateRateLimitTestConfig(5))
	router := newRateLimitTestRouter(limiter)
	const client = "203.0.113.23"

	if got := serveRateLimitTestRequest(router, http.MethodGet, latest, client, nil).Code; got != http.StatusNoContent {
		t.Fatalf("latest request status = %d, want 204", got)
	}
	for i := 0; i < 4; i++ {
		rangeHeader := fmt.Sprintf("bytes=%d-%d", i*100, i*100+99)
		if got := serveRateLimitTestRequest(router, http.MethodGet, asset, client, map[string]string{"Range": rangeHeader}).Code; got != http.StatusNoContent {
			t.Fatalf("range request %d status = %d, want 204", i+1, got)
		}
	}
	if got := serveRateLimitTestRequest(router, http.MethodGet, asset, client, nil).Code; got != http.StatusTooManyRequests {
		t.Fatalf("sixth update request status = %d, want 429", got)
	}
	if got := serveRateLimitTestRequest(router, http.MethodGet, "/ordinary", client, nil).Code; got != http.StatusNoContent {
		t.Fatalf("ordinary request after update quota status = %d, want 204", got)
	}
}

func TestUpdateRateLimitDisabledWithoutOptIn(t *testing.T) {
	latest, _, asset := rateLimitTestURLs()
	limiter := newRateLimitTestLimiter(t, `
[rateLimit]
requestLimit = 1
periodHours = 3.0
`)
	router := newRateLimitTestRouter(limiter)
	const client = "203.0.113.24"

	if limiter.updateRequests.matches(httptest.NewRequest(http.MethodGet, latest, nil)) {
		t.Fatal("update matching must stay disabled without both opt-in values")
	}
	if got := serveRateLimitTestRequest(router, http.MethodGet, latest, client, nil).Code; got != http.StatusNoContent {
		t.Fatalf("latest request status = %d, want 204", got)
	}
	if got := serveRateLimitTestRequest(router, http.MethodGet, "/ordinary", client, nil).Code; got != http.StatusTooManyRequests {
		t.Fatalf("ordinary request status = %d, want 429", got)
	}
	if got := serveRateLimitTestRequest(router, http.MethodGet, asset, client, nil).Code; got != http.StatusTooManyRequests {
		t.Fatalf("asset request status = %d, want 429", got)
	}
}

func TestUpdateRateLimitHonorsIPLists(t *testing.T) {
	latest, _, _ := rateLimitTestURLs()
	limiter := newRateLimitTestLimiter(t, `
[rateLimit]
requestLimit = 1
periodHours = 3.0
updateRepository = "acme/tool"
updateAsset = "tool.exe"

[security]
whiteList = ["203.0.113.30"]
blackList = ["203.0.113.31"]
`)
	router := newRateLimitTestRouter(limiter)

	for i := 0; i < 3; i++ {
		if got := serveRateLimitTestRequest(router, http.MethodGet, latest, "203.0.113.30", nil).Code; got != http.StatusNoContent {
			t.Fatalf("whitelisted update request %d status = %d, want 204", i+1, got)
		}
	}
	if got := serveRateLimitTestRequest(router, http.MethodGet, latest, "203.0.113.31", nil).Code; got != http.StatusForbidden {
		t.Fatalf("blacklisted update request status = %d, want 403", got)
	}
	if got := serveRateLimitTestRequest(router, http.MethodGet, "/ordinary", "203.0.113.31", nil).Code; got != http.StatusForbidden {
		t.Fatalf("blacklisted ordinary request status = %d, want 403", got)
	}
}

func TestUpdateRequestMatchingBoundaries(t *testing.T) {
	latest, releases, asset := rateLimitTestURLs()
	limiter := newRateLimitTestLimiter(t, updateRateLimitTestConfig(5))

	valid := []struct {
		method string
		target string
	}{
		{http.MethodGet, latest},
		{http.MethodHead, latest},
		{http.MethodGet, releases},
		{http.MethodHead, releases},
		{http.MethodGet, asset},
		{http.MethodHead, asset},
		{http.MethodGet, "/https://github.com/acme/tool/releases/download/v0.0.0/tool.exe"},
		{http.MethodGet, "/https://github.com/acme/tool/releases/download/v10.20.30/tool.exe"},
	}
	for _, tc := range valid {
		if !limiter.updateRequests.matches(httptest.NewRequest(tc.method, tc.target, nil)) {
			t.Errorf("%s %s should use the update bucket", tc.method, tc.target)
		}
	}

	invalid := []struct {
		method string
		target string
	}{
		{http.MethodPost, latest},
		{http.MethodPut, latest},
		{"get", latest},
		{http.MethodGet, latest + "?per_page=1"},
		{http.MethodGet, latest + "?"},
		{http.MethodGet, latest + "/"},
		{http.MethodGet, "/https://api.github.com/repos/acme/tool/releases"},
		{http.MethodGet, "/https://api.github.com/repos/acme/tool/releases?per_page=2"},
		{http.MethodGet, "/https://api.github.com/repos/acme/tool/releases?per_page=01"},
		{http.MethodGet, "/https://api.github.com/repos/acme/tool/releases?per_page=1&x=2"},
		{http.MethodGet, "/https://api.github.com/repos/acme/tool/releases?per_page%3D1"},
		{http.MethodGet, asset + "?download=1"},
		{http.MethodGet, "/https://github.com/acme/tool/releases/download/v1.2/tool.exe"},
		{http.MethodGet, "/https://github.com/acme/tool/releases/download/v1.2.3.4/tool.exe"},
		{http.MethodGet, "/https://github.com/acme/tool/releases/download/v01.2.3/tool.exe"},
		{http.MethodGet, "/https://github.com/acme/tool/releases/download/v1.02.3/tool.exe"},
		{http.MethodGet, "/https://github.com/acme/tool/releases/download/v1.2.03/tool.exe"},
		{http.MethodGet, "/https://github.com/acme/tool/releases/download/v1.2.3-rc1/tool.exe"},
		{http.MethodGet, "/https://github.com/acme/tool/releases/download/V1.2.3/tool.exe"},
		{http.MethodGet, "/https://github.com/acme/tool/releases/download/v1.2.3/tool%2Eexe"},
		{http.MethodGet, "/https://github.com/acme/tool/releases/download/v1.2.3%2Ftool.exe"},
		{http.MethodGet, "/https://github.com/acme/tool/releases/download/v1.2.3/../tool.exe"},
		{http.MethodGet, "/https://github.com/acme/tool/releases/download/v1.2.3/other.exe"},
		{http.MethodGet, "/https://api.github.com/repos/acme/tool/releases/./latest"},
		{http.MethodGet, "/https://api.github.com/repos/acme/../tool/releases/latest"},
		{http.MethodGet, "/https://api.github.com/repos/acme//tool/releases/latest"},
		{http.MethodGet, "/https://api.github.com/repos/other/tool/releases/latest"},
		{http.MethodGet, "/https://api.github.com/repos/acme/tool/releases/latest%2F"},
		{http.MethodGet, "/http://api.github.com/repos/acme/tool/releases/latest"},
		{http.MethodGet, "https://api.github.com/repos/acme/tool/releases/latest"},
	}
	for _, tc := range invalid {
		if limiter.updateRequests.matches(httptest.NewRequest(tc.method, tc.target, nil)) {
			t.Errorf("%s %s must not use the update bucket", tc.method, tc.target)
		}
	}
}

func TestCleanupPreservesRefreshedUpdateQuota(t *testing.T) {
	limiter := newRateLimitTestLimiter(t, updateRateLimitTestConfig(1))
	const active = "203.0.113.44"
	const expired = "203.0.113.45"
	original, _ := limiter.getLimiter(active, true)
	if !original.Allow() {
		t.Fatal("expected initial update token")
	}
	_, _ = limiter.GetLimiter(expired)
	old := time.Now().Add(-3 * time.Hour)
	limiter.mu.Lock()
	limiter.ips[active].lastAccess = old
	limiter.ips[expired].lastAccess = old
	limiter.mu.Unlock()
	// An ordinary request from the same IP refreshes the single shared cache entry.
	_, _ = limiter.GetLimiter(active)
	limiter.cleanup(time.Now())
	current, _ := limiter.getLimiter(active, true)
	if current != original || current.Allow() {
		t.Fatal("cleanup reset the active IP's spent update quota")
	}
	limiter.mu.RLock()
	_, found := limiter.ips[expired]
	limiter.mu.RUnlock()
	if found {
		t.Fatal("inactive IP was not removed")
	}
}
