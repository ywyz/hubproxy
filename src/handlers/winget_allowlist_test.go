package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestWingetInstallerSelectionAccess(t *testing.T) {
	const selected = "https://cdn.example/releases/Setup%20X64.exe?sig=a%2fb&x=2&x=1"
	const deniedRedirect = "https://cdn.example/releases/next.exe"
	rules := "[access]\nwhiteList=['jqlang/jq']\ndirectLinkBlackList=['cdn.example/private/*']\n"
	router := newGitHubProxyTestRouter(t, rules)
	active := true
	allowedURL := func(raw string) bool { return active && raw == selected }
	router.Use(WingetInstallerAllowlist(allowedURL))
	hash := strings.Repeat("ab", 32)
	allowedInstaller := func(raw, sha string) bool { return allowedURL(raw) && strings.EqualFold(sha, hash) }
	if !WingetInstallerEligible(selected) {
		t.Fatal("expected eligible third-party installer")
	}
	if got := WingetInstallerURLForHash(wingetTestOrigin, selected, hash, allowedInstaller); got != wingetTestOrigin+"/"+selected {
		t.Fatalf("approved installer = %q", got)
	}
	for _, digest := range []string{"", strings.Repeat("f", 64), strings.Repeat("z", 64)} {
		if got := WingetInstallerURLForHash(wingetTestOrigin, selected, digest, allowedInstaller); got != selected {
			t.Errorf("unexpected approval for %q", digest)
		}
	}
	for _, raw := range []string{
		"https://cdn.example/releases/Payload.PS1?version=1", "https://cdn.example/private/file.msi",
		"https://127.0.0.1/file.exe", "https://localhost/setup.exe", "http://cdn.example/app.msi",
		"https://github.com/denied/repo/releases/download/v1/app.exe", "https://github.com/denied/repo/custom.exe",
		"https://ｇｉｔｈｕｂ。com/custom.exe", "https://API。GITHUB。COM:8443/custom.exe",
		"https://huggingface.co。/custom.exe", "https://build。localhost/file.exe",
		"https://１２７。０。０。１/file.exe",
		"https://cdn.example/releases/%2fdownload.exe", "https://user@cdn.example/app.exe",
	} {
		if WingetInstallerEligible(raw) {
			t.Errorf("unexpected selectable URL: %q", raw)
		}
		if got := WingetInstallerURLForHash(wingetTestOrigin, raw, hash, func(string, string) bool { return true }); got != raw {
			t.Errorf("invalid approval: %q", got)
		}
	}
	var redirect atomic.Bool
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/releases/Setup%20X64.exe?sig=a%2fb&x=2&x=1" {
			t.Errorf("unexpected request %s", r.URL.RequestURI())
		}
		if redirect.Load() {
			http.Redirect(w, r, deniedRedirect, 302)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("verified bytes"))
	}))
	defer upstream.Close()
	routeGlobalHTTPClientToTestUpstream(t, upstream, "cdn.example")
	if w := performGitHubProxyRequest(router, "GET", selected, nil); w.Code != 200 || w.Body.String() != "verified bytes" {
		t.Fatalf("selected download = %d %q", w.Code, w.Body.String())
	}
	for _, raw := range []string{strings.Replace(selected, "Setup", "Other", 1), strings.Replace(selected, "%2f", "%2F", 1), strings.Replace(selected, "x=2&x=1", "x=1&x=2", 1), "mirrors/" + strings.TrimPrefix(selected, "https://")} {
		if w := performGitHubProxyRequest(router, "GET", raw, nil); w.Code != 403 {
			t.Errorf("non-selected target %q returned %d", raw, w.Code)
		}
	}
	redirect.Store(true)
	if w := performGitHubProxyRequest(router, "GET", selected, nil); w.Code != 403 {
		t.Errorf("unapproved redirect returned %d", w.Code)
	}
	active = false
	if w := performGitHubProxyRequest(router, "GET", selected, nil); w.Code != 403 {
		t.Errorf("revoked URL returned %d", w.Code)
	}
}
