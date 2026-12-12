package main

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"hubproxy/config"
	"hubproxy/winget"
)

func TestInstallerQuotaExactURL(t *testing.T) {
	const asset = "/https://github.com/owner/repo/releases/download/v1/a%20b.exe"
	const query = "?key=One%2Btwo&key=3"
	q := newInstallerQuotaCache(4, time.Hour)
	req := httptest.NewRequest("GET", asset+query, nil)
	req.Header.Set("User-Agent", "Microsoft-Delivery-Optimization/10.1")
	req.Header.Set("Range", "bytes=0-1048575")
	if q.matches(req) {
		t.Fatal("unissued URL matched from headers")
	}
	q.remember(asset + query)
	if !q.matches(req) || !q.matches(httptest.NewRequest("HEAD", asset+query, nil)) {
		t.Fatal("exact installer URL did not match")
	}
	for _, other := range []string{asset, asset + "?", asset + "?key=3&key=One%2Btwo", asset + query + "&extra", asset + ".bak" + query, "/mirrors/" + asset[9:] + query} {
		if q.matches(httptest.NewRequest("GET", other, nil)) {
			t.Errorf("unexpected match for %q", other)
		}
	}
}

func TestInstallerQuotaBoundedLifetime(t *testing.T) {
	now := time.Unix(0, 0)
	q := newInstallerQuotaCache(2, time.Hour)
	q.now = func() time.Time { return now }
	const a, b, c = "/https://dl.example/a", "/https://dl.example/b", "/https://dl.example/c"
	has := func(s string) bool { return q.matches(httptest.NewRequest("GET", s, nil)) }
	q.remember(a)
	q.remember(b)
	now = now.Add(time.Minute)
	q.remember(a)
	q.remember(c)
	if !has(a) || has(b) || !has(c) || len(q.entries) != 2 || q.issued.Len() != 2 {
		t.Fatal("reissued URL should replace its entry and evict the oldest other URL")
	}
	now = now.Add(59 * time.Minute)
	if !has(a) {
		t.Fatal("expiration was not refreshed on manifest reissue")
	}
	now = now.Add(time.Minute)
	if has(a) || has(c) || q.issued.Len() != 0 {
		t.Fatal("downloads must not refresh expired entries")
	}
}

func TestInstallerQuotaConcurrent(t *testing.T) {
	const path = "/https://dl.example/download.exe"
	q := newInstallerQuotaCache(4, time.Hour)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			req := httptest.NewRequest("GET", path, nil)
			for range 100 {
				q.remember(path)
				if !q.matches(req) {
					t.Error("lost issued URL")
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestWingetQueryOnlyRouter(t *testing.T) {
	newTestRouter(t, "[rateLimit]\nrequestLimit=1\nperiodHours=3.0\nwingetQueryLimit=2\n")
	catalog, err := winget.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer catalog.Close()
	router := buildRouter(config.GetConfig(), catalog, nil)
	for _, step := range []struct {
		path string
		want int
	}{
		{"/ready", 200}, {"/ready", 429}, {"/winget/information", 200},
		{"/winget/information", 200}, {"/winget/information", 429},
	} {
		if got := performRequest(router, http.MethodGet, step.path, "").Code; got != step.want {
			t.Fatalf("%s got %d want %d", step.path, got, step.want)
		}
	}
}
