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
	original, _ := limiter.getLimiter(active, updateQuota)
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
	current, _ := limiter.getLimiter(active, updateQuota)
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

const testInstallerPath = "/https://github.com/acme/editor/releases/download/v1.0.0/editor.exe"

func newWingetQuotaRouter(limiter *IPRateLimiter, enabled bool) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	var match func(*http.Request) bool
	if enabled {
		_, _, updater := rateLimitTestURLs()
		match = func(r *http.Request) bool {
			return r.URL.RequestURI() == testInstallerPath || r.URL.RequestURI() == updater
		}
	}
	router.Use(RateLimitMiddlewareWithWinget(limiter, match))
	ok := func(c *gin.Context) { c.Status(http.StatusNoContent) }
	router.GET("/winget/information", ok)
	router.POST("/winget/manifestSearch", ok)
	router.GET("/winget/packageManifests/:id", ok)
	router.GET("/winget/status", ok)
	router.NoRoute(ok)
	return router
}

func TestWingetQuotaIsolation(t *testing.T) {
	limiter := newRateLimitTestLimiter(t, updateRateLimitTestConfig(1)+`
wingetQueryLimit = 3
wingetDownloadLimit = 2
`)
	router := newWingetQuotaRouter(limiter, true)
	_, _, updater := rateLimitTestURLs()
	const client = "203.0.113.101"
	cases := []struct {
		method, path string
		status       int
	}{
		{"GET", "/ordinary", 204},
		{"GET", "/winget/status", 429},
		{"GET", "/winget/manifestSearch", 429},
		{"HEAD", "/winget/information", 429},
		{"GET", "/winget/%69nformation", 429},
		{"GET", "/winget/packageManifests/..", 429},
		{"GET", "/winget/packageManifests/Name%2FVersion", 429},
		{"GET", "/api/admin/winget/package", 429},
		{"GET", testInstallerPath + "?different=1", 429},
		{"POST", testInstallerPath, 429},
		{"GET", "/winget/information", 204},
		{"POST", "/winget/manifestSearch", 204},
		{"GET", "/winget/packageManifests/Microsoft.VCRedist.2015%2B.x64?Version=1.0", 204},
		{"POST", "/winget/manifestSearch", 429},
		{"GET", updater, 204},
		{"GET", updater, 429}, // 同时命中更新器与安装包时，优先使用更新器额度。
		{"HEAD", testInstallerPath, 204},
		{"GET", testInstallerPath, 204},
		{"GET", testInstallerPath, 429},
	}
	for _, tc := range cases {
		if got := serveRateLimitTestRequest(router, tc.method, tc.path, client, nil).Code; got != tc.status {
			t.Errorf("%s %s status = %d, want %d", tc.method, tc.path, got, tc.status)
		}
	}
	for kind, burst := range map[quotaKind]int{wingetQueryQuota: 3, wingetDownloadQuota: 2} {
		bucket, _ := limiter.getLimiter(client, kind)
		if bucket.Burst() != burst || float64(bucket.Limit()) != float64(burst)/(3*3600) {
			t.Errorf("quota %d has burst %d and refill %g", kind, bucket.Burst(), bucket.Limit())
		}
	}
}

func TestWingetQuotaOptIn(t *testing.T) {
	for _, tc := range []struct {
		query, download int
		enabled         bool
		wantQ, wantD    int
	}{
		{0, 0, true, 429, 429},
		{0, 1, true, 429, 204},
		{1, 0, true, 204, 429},
		{1, 1, false, 429, 429},
	} {
		limiter := newRateLimitTestLimiter(t, updateRateLimitTestConfig(1)+fmt.Sprintf(
			"wingetQueryLimit = %d\nwingetDownloadLimit = %d\n", tc.query, tc.download))
		router := newWingetQuotaRouter(limiter, tc.enabled)
		get := func(path string) int {
			return serveRateLimitTestRequest(router, "GET", path, "203.0.113.102", nil).Code
		}
		if get("/ordinary") != 204 || get("/winget/information") != tc.wantQ || get(testInstallerPath) != tc.wantD {
			t.Errorf("unexpected quota selection for %+v", tc)
		}
	}
}

func TestWingetQuotaIPRulesAndCleanup(t *testing.T) {
	limiter := newRateLimitTestLimiter(t, updateRateLimitTestConfig(1)+`
wingetQueryLimit = 1
wingetDownloadLimit = 1
[security]
whiteList = ["203.0.113.30"]
blackList = ["203.0.113.31"]
`)
	router := newWingetQuotaRouter(limiter, true)
	for _, path := range []string{"/winget/information", testInstallerPath} {
		for _, tc := range []struct {
			ip     string
			status int
		}{
			{"203.0.113.30", 204}, {"203.0.113.30", 204},
			{"203.0.113.31", 403}, {"203.0.113.32", 204},
			{"2001:db8::1", 204}, {"2001:db8::2", 429}, {"2001:db8:1::2", 204},
		} {
			if got := serveRateLimitTestRequest(router, "GET", path, tc.ip, nil).Code; got != tc.status {
				t.Errorf("%s from %s status = %d, want %d", path, tc.ip, got, tc.status)
			}
		}
	}
	limiter.mu.Lock()
	entry := limiter.ips["203.0.113.32"]
	unused := entry.buckets[ordinaryQuota] == nil && entry.buckets[updateQuota] == nil
	entry.lastAccess = time.Now().Add(-3 * time.Hour)
	limiter.mu.Unlock()
	if !unused {
		t.Fatal("unused buckets should be allocated lazily")
	}
	limiter.cleanup(time.Now())
	for _, path := range []string{"/winget/information", testInstallerPath} {
		if got := serveRateLimitTestRequest(router, "GET", path, "203.0.113.32", nil).Code; got != 204 {
			t.Errorf("%s status after cleanup = %d, want 204", path, got)
		}
	}
}

func TestSeparateUpdaterRepositories(t *testing.T) {
	router := newRateLimitTestRouter(newRateLimitTestLimiter(t, updateRateLimitTestConfig(2)+`
updaters = [
  { repository = "ywyz/nextcloud-windows-widget", assets = ["update-win-x64.json", "update-win-x64.json.p7s", "NextcloudWidget-win-x64.exe"] },
  { repository = "ywyz/kindergarten-manager-next", assets = ["update-manifest-windows-x64.json", "KindergartenManager-windows-x64.zip", "KGNext-Windows-x64-Setup.exe", "KGNext-Windows-x64-Preview-Setup.exe"] }
]
`))
	const nc = "/https://github.com/ywyz/nextcloud-windows-widget/releases/"
	const kg = "/https://github.com/ywyz/kindergarten-manager-next/releases/"
	latest, _, invoice := rateLimitTestURLs()
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/ordinary", 204}, {"/ordinary", 204}, {nc + "download/v1.0.0/not-listed.exe", 429},
		{kg + "download/v1.0.3/KindergartenManager-windows-x64.zip?extra", 429},
		{nc + "latest/download/update-win-x64.json", 204}, {nc + "download/v0.2.4/update-win-x64.json.p7s", 204}, {nc + "download/v0.2.4/NextcloudWidget-win-x64.exe", 429},
		{kg + "download/v1.0.4-test.20261212v1/update-manifest-windows-x64.json", 204}, {kg + "download/v1.0.3/KindergartenManager-windows-x64.zip", 204}, {kg + "download/v1.0.3/KGNext-Windows-x64-Setup.exe", 429},
		{latest, 204}, {invoice, 204}, {invoice, 429},
	} {
		if got := serveRateLimitTestRequest(router, "GET", tc.path, "203.0.113.45", nil).Code; got != tc.want {
			t.Fatalf("%s got %d want %d", tc.path, got, tc.want)
		}
	}
	if got := serveRateLimitTestRequest(router, "HEAD", invoice, "203.0.113.46", nil).Code; got != 204 {
		t.Fatal(got)
	}
}
