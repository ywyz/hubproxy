package handlers

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const wingetTestOrigin = "https://hubproxy.example"

func TestWingetInstallerURL(t *testing.T) {
	newGitHubProxyTestRouter(t, "[access]\nwhiteList=['jqlang/jq']\ndirectLinkWhiteList=['cdn.example/setup/*','hubproxy.example/files/*','127.0.0.1/files/*']\ndirectLinkBlackList=['cdn.example/setup/private/*']\n")
	for _, tt := range []struct {
		raw   string
		proxy bool
	}{
		{"https://github.com/jqlang/jq/releases/download/jq-1.8.2/jq-windows-amd64.exe", true},
		{"https://github.com/jqlang/jq/releases/download/v1%2Fstable/x86%20Setup.exe?a=b%2fc&x=1&x=2", true},
		{"https://cdn.example/setup/v1%20File.exe?sig=b%2Fc+Z&x=1&x=2", true},
		{"https://cdn.example/setup/private/internal.exe", false},
		{"https://cdn.example/other/path.exe", false},
		{"https://127.0.0.1/files/private.exe", false},
		{"https://vendor.example/setup.exe?lang=en-US", false},
		{"https://github.com/blocked/repo/releases/download/v1/app.exe", false},
		{"https://github.com/jqlang/jq/releases/download/v1/installer.PS1?sig=b%2fc", false},
		{"https://cdn.example/setup/file.exe?name=bootstrap.sh", false},
		{"https://cdn.example/setup/%2E%2E/other.exe", false},
		{"https://cdn.example/setup/file.exe#fragment", false},
		{"http://github.com/jqlang/jq/releases/download/v1/file.exe", false},
		{"https://HUBPROXY.example:443/files/file.exe", false},
		{"https://user@github.com/jqlang/jq/releases/download/v1/file.exe", false},
	} {
		want := tt.raw
		if tt.proxy {
			want = wingetTestOrigin + "/" + tt.raw
		}
		got := WingetInstallerURL(wingetTestOrigin+"/", tt.raw)
		if got != want || WingetInstallerURL(wingetTestOrigin, got) != want {
			t.Errorf("installer URL %q = %q, want %q (including repeat rewrite)", tt.raw, got, want)
		}
	}
	raw := "https://github.com/jqlang/jq/releases/download/v1/App.exe"
	for _, invalid := range []string{"", "http://example.org", "https://user@example.org", "https://example.org/?", "https://example.org/#tag", "https://example.org/path"} {
		if got := WingetInstallerURL(invalid, raw); got != raw {
			t.Errorf("unexpected public origin %q produced %q", invalid, got)
		}
	}
}

func TestWingetInstallerDownload(t *testing.T) {
	const githubPath = "/jqlang/jq/releases/download/v1%2Fstable/File%20x64.exe?sig=X%2fZ&x=1&x=2"
	const directPath = "/files/File%20x86.exe?sig=X%2FZ+Y&x=1&x=2"
	const scriptPath = "/jqlang/jq/releases/download/v1/setup.ps1"
	installer := []byte("MZ\x00\xff https://github.com/jqlang/jq/releases/download/v1/inner.exe\r\n")
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.RequestURI {
		case githubPath:
			// Even if an upstream redirect names a script, return the bytes
			// corresponding to the installer hash in the official manifest.
			http.Redirect(w, r, scriptPath+"#asset", http.StatusFound)
			return
		case directPath, scriptPath:
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(installer)
		default:
			t.Errorf("unexpected upstream request URI %q", r.RequestURI)
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	router := newGitHubProxyTestRouter(t, "[access]\nwhiteList=['jqlang/jq']\ndirectLinkWhiteList=['cdn.example/files/*']\n")
	routeGlobalHTTPClientToTestUpstream(t, upstream, "github.com", "cdn.example")
	for _, raw := range []string{"https://github.com" + githubPath, "https://cdn.example" + directPath} {
		got := WingetInstallerURL(wingetTestOrigin, raw)
		if got != wingetTestOrigin+"/"+raw {
			t.Fatalf("installer URL = %q", got)
		}
		recorder := performGitHubProxyRequest(router, http.MethodGet, strings.TrimPrefix(got, wingetTestOrigin+"/"), nil)
		if recorder.Code != http.StatusOK || sha256.Sum256(recorder.Body.Bytes()) != sha256.Sum256(installer) {
			t.Fatalf("download %q = status %d, bytes %q", got, recorder.Code, recorder.Body.Bytes())
		}
	}
	// Keep normal interactive script downloads using their existing behavior.
	script := performGitHubProxyRequest(router, http.MethodGet, "https://github.com"+scriptPath, nil)
	if script.Code != http.StatusOK || bytes.Equal(script.Body.Bytes(), installer) || !strings.Contains(script.Body.String(), "/https://github.com/") {
		t.Fatalf("script download = status %d, body %q", script.Code, script.Body.String())
	}
}
