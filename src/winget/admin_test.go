package winget

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
)

const adminFixtureURL = "https://vendor.example/get/file%2B.exe?arch=x64&key=%2B"

func adminManifest(id, version, sha string) sampleYAML {
	body := fmt.Sprintf(`PackageIdentifier: %s
PackageVersion: %s
ManifestType: singleton
ManifestVersion: 1.10.0
PackageLocale: en-US
PackageName: Sample Tool
Publisher: Sample
InstallerType: exe
InstallerLocale: en-US
Scope: user
Installers:
- Architecture: x64
  InstallerUrl: %s
  InstallerSha256: %s
- Architecture: arm64
  InstallerUrl: %s
  InstallerSha256: %s
- Architecture: x86
  InstallerUrl: https://vendor.example/other.exe
  InstallerSha256: %s
- Architecture: neutral
  InstallerUrl: https://ineligible.example/third.exe
  InstallerSha256: %s
`, id, version, adminFixtureURL, sha, adminFixtureURL, sha, sha, sha)
	return sampleYAML{id + "/" + version + "/" + id + ".yaml", body}
}

type adminHarness struct {
	dir    string
	cat    *Catalog
	store  *Selections
	router *gin.Engine
}

func newAdminHarness(t *testing.T) *adminHarness {
	t.Helper()
	dir := t.TempDir()
	cat, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cat.Close() })
	store, err := OpenSelections(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	router := gin.New()
	RegisterAdmin(router.Group("/admin"), cat, store, func(raw string) bool { return strings.HasPrefix(raw, "https://vendor.example/") })
	RegisterWithInstallerHash(router.Group("/public"), cat, func(raw, sha string) string {
		if store.AllowsInstaller(raw, sha) {
			return "https://proxy.example/" + raw
		}
		return raw
	})
	return &adminHarness{dir, cat, store, router}
}

func (h *adminHarness) importRows(t *testing.T, commit string, docs ...sampleYAML) {
	t.Helper()
	if err := h.cat.Import(t.Context(), commit, bytes.NewReader(catalogFixture(t, commit, docs...))); err != nil {
		t.Fatal(err)
	}
}

func (h *adminHarness) request(method, path string, body any) *httptest.ResponseRecorder {
	data, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	out := httptest.NewRecorder()
	h.router.ServeHTTP(out, req)
	return out
}

func decodeAdminResult(t *testing.T, r *httptest.ResponseRecorder, out any) {
	t.Helper()
	if r.Code != http.StatusOK {
		t.Fatalf("status %d: %s", r.Code, r.Body)
	}
	if err := json.Unmarshal(r.Body.Bytes(), out); err != nil {
		t.Fatal(err)
	}
}

func (h *adminHarness) detail(t *testing.T, version string) adminPackage {
	t.Helper()
	var p adminPackage
	decodeAdminResult(t, h.request("GET", "/admin/package?id=sample.tool&version="+version, nil), &p)
	return p
}

func editPackage(p adminPackage, keys ...string) selectionEdit {
	if keys == nil {
		keys = []string{}
	}
	return selectionEdit{ID: p.ID, Version: p.Version, Revision: p.Revision, Keys: keys}
}

func TestInstallerSelectionLifecycle(t *testing.T) {
	h := newAdminHarness(t)
	originalSHA, newSHA := strings.Repeat("a", 64), strings.Repeat("b", 64)
	first, next, last := strings.Repeat("e", 40), strings.Repeat("f", 40), strings.Repeat("a", 40)
	h.importRows(t, first, adminManifest("Sample.Tool", "1.0", originalSHA), adminManifest("Sample.Tool", "2.0", originalSHA))
	var search struct{ Packages []adminHit }
	decodeAdminResult(t, h.request("GET", "/admin/search?q=sample.tool", nil), &search)
	if len(search.Packages) != 1 || search.Packages[0].ID != "Sample.Tool" {
		t.Fatalf("search %v", search)
	}
	p := h.detail(t, "")
	if p.Version != "2.0" || !slices.Equal(p.Versions, []string{"2.0", "1.0"}) || len(p.Installers) != 4 {
		t.Fatalf("detail %+v", p)
	}
	x64, arm := p.Installers[0], p.Installers[1]
	if x64.URL != adminFixtureURL || x64.Architecture != "x64" || x64.Locale != "en-US" || x64.Scope != "user" || x64.Type != "exe" || x64.Key != arm.Key || x64.SHA256 != originalSHA || !arm.Eligible || p.Installers[3].Eligible {
		t.Fatalf("installers %+v", p.Installers)
	}
	for _, keys := range [][]string{{"unrecognized"}, {p.Installers[3].Key}} {
		if r := h.request("PUT", "/admin/package", editPackage(p, keys...)); r.Code != 400 {
			t.Fatalf("unexpected save: %d %s", r.Code, r.Body)
		}
	}
	if h.store.AllowsURL(adminFixtureURL) {
		t.Fatal("rejected update changed the policy")
	}
	var saved adminPackage
	decodeAdminResult(t, h.request("PUT", "/admin/package", editPackage(p, x64.Key, arm.Key)), &saved)
	if !saved.Installers[0].Selected || !saved.Installers[1].Effective || !h.store.AllowsInstaller(adminFixtureURL, strings.ToUpper(originalSHA)) || h.store.AllowsInstaller(adminFixtureURL, newSHA) {
		t.Fatal("URL/hash authorization incorrect")
	}
	response := h.request("GET", "/public/packageManifests/Sample.Tool?version=2.0", nil)
	var document struct {
		Data struct {
			Versions []struct{ Installers []map[string]any }
		}
	}
	decodeAdminResult(t, response, &document)
	public := document.Data.Versions[0].Installers
	if public[0]["InstallerUrl"] != "https://proxy.example/"+adminFixtureURL || public[0]["InstallerSha256"] != originalSHA ||
		public[2]["InstallerUrl"] != p.Installers[2].URL {
		t.Fatalf("wrong URLs or hash in public manifest: %v", public)
	}
	for _, wrong := range []string{strings.Replace(adminFixtureURL, "%2B", "+", 1), strings.ToLower(adminFixtureURL), adminFixtureURL + "&extra=1"} {
		if h.store.AllowsURL(wrong) {
			t.Fatalf("expanded authority to %q", wrong)
		}
	}
	if r := h.request("PUT", "/admin/package", editPackage(p)); r.Code != 409 {
		t.Fatalf("stale save %d", r.Code)
	}
	other := h.detail(t, "1.0")
	if other.Installers[0].Selected || !other.Installers[0].Effective {
		t.Fatal("lost distinction between selection and shared URL")
	}
	decodeAdminResult(t, h.request("PUT", "/admin/package", editPackage(other, other.Installers[0].Key)), &saved)
	var listing struct{ Packages []selectionSummary }
	decodeAdminResult(t, h.request("GET", "/admin/selections", nil), &listing)
	if len(listing.Packages) != 2 || listing.Packages[0].Count != 1 || listing.Packages[0].Version != "2.0" {
		t.Fatalf("listing: %+v", listing)
	}
	remove := func(v, rev string) int {
		return h.request("DELETE", "/admin/package?id=sample.tool&version="+v+"&revision="+url.QueryEscape(rev), nil).Code
	}
	if status := remove("2.0", listing.Packages[0].Revision); status != 204 || !h.store.AllowsURL(adminFixtureURL) {
		t.Fatalf("removed shared target %d", status)
	}
	stale := h.detail(t, "1.0")
	h.importRows(t, next, adminManifest("Sample.Tool", "1.0", newSHA))
	current := h.detail(t, "1.0")
	if current.Installers[0].Selected || current.Installers[0].Effective || h.store.AllowsInstaller(adminFixtureURL, newSHA) {
		t.Fatal("new content inherited an old selection")
	}
	if r := h.request("PUT", "/admin/package", editPackage(stale, stale.Installers[0].Key)); r.Code != 409 {
		t.Fatalf("stale snapshot save %d", r.Code)
	}
	rawManifest := h.request("GET", "/public/packageManifests/Sample.Tool?version=1.0", nil)
	if rawManifest.Code != 200 || strings.Contains(rawManifest.Body.String(), "proxy.example") {
		t.Fatalf("new hash got rewritten: %s", rawManifest.Body)
	}
	h.importRows(t, last, adminManifest("Replacement.Tool", "1", newSHA))
	decodeAdminResult(t, h.request("GET", "/admin/selections", nil), &listing)
	if len(listing.Packages) != 1 || listing.Packages[0].ID != "Sample.Tool" {
		t.Fatalf("orphan not listed: %+v", listing)
	}
	if r := remove("1.0", listing.Packages[0].Revision); r != 204 || h.store.AllowsURL(adminFixtureURL) {
		t.Fatalf("orphan revocation %d", r)
	}
}

func TestInstallerSelectionConcurrentSaveAndPersistence(t *testing.T) {
	h := newAdminHarness(t)
	hash := strings.Repeat("c", 64)
	h.importRows(t, strings.Repeat("9", 40), adminManifest("Sample.Tool", "1.0", hash))
	p := h.detail(t, "1.0")
	var wg sync.WaitGroup
	start := make(chan struct{})
	statuses := make(chan int, 2)
	for _, key := range []string{p.Installers[0].Key, p.Installers[2].Key} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			statuses <- h.request("PUT", "/admin/package", editPackage(p, key)).Code
		}()
	}
	close(start)
	wg.Wait()
	close(statuses)
	var codes []int
	for s := range statuses {
		codes = append(codes, s)
	}
	slices.Sort(codes)
	if !slices.Equal(codes, []int{200, 409}) {
		t.Fatalf("concurrent updates %v", codes)
	}
	got := h.detail(t, "1.0")
	path := h.store.path
	h.store.path = h.dir // cannot rename a file over an existing nonempty directory
	if r := h.request("PUT", "/admin/package", editPackage(got)); r.Code != 500 {
		t.Fatalf("save failure %d %s", r.Code, r.Body)
	}
	h.store.path = path
	if second, err := OpenSelections(h.dir); err == nil {
		second.Close()
		t.Fatal("second writer accepted")
	}
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenSelections(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range got.Installers {
		if reopened.AllowsInstaller(row.URL, hash) != row.Selected {
			t.Fatalf("incorrect state after restart for %q", row.URL)
		}
	}
	if err = reopened.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(h.dir, selectionsFile), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if broken, err := OpenSelections(h.dir); err == nil {
		broken.Close()
		t.Fatal("accepted corrupt selections")
	}
}

func TestSelectionDirectorySyncFailureAfterRename(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenSelections(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if store != nil {
			store.Close()
		}
	})
	target := installerTarget{URL: adminFixtureURL, SHA256: strings.Repeat("d", 64)}
	diskErr := errors.New("directory sync failed")
	for _, grant := range []bool{true, false} {
		record := selectedVersion{ID: "Sample.Tool", Name: "Sample Tool", Version: "1.0"}
		if grant {
			record.Targets = []installerTarget{target}
		}
		store.syncParent = func(path string) error {
			if path != dir {
				t.Errorf("sync of unexpected directory %q", path)
			}
			return diskErr
		}
		store.mu.Lock()
		revision := store.revision("commit", record.ID, record.Version)
		err = store.replace("commit", revision, record, !grant)
		nextRevision := store.revision("commit", record.ID, record.Version)
		store.mu.Unlock()
		if !errors.Is(err, errSelectionDurability) || !errors.Is(err, diskErr) || nextRevision == revision {
			t.Fatalf("grant=%t, revision changed=%t, got %v", grant, nextRevision != revision, err)
		}
		if store.AllowsInstaller(target.URL, target.SHA256) != grant || store.AllowsURL(target.URL) != grant {
			t.Fatalf("live authorization differs from published file after grant=%t", grant)
		}
		if err = store.Close(); err != nil {
			t.Fatal(err)
		}
		store, err = OpenSelections(dir)
		if err != nil {
			t.Fatal(err)
		}
		if store.AllowsInstaller(target.URL, target.SHA256) != grant || store.revision("commit", record.ID, record.Version) != nextRevision {
			t.Fatalf("immediate restart changed visible state after grant=%t", grant)
		}
	}
}

func TestSelectionDirectorySyncFailureResponse(t *testing.T) {
	h := newAdminHarness(t)
	h.importRows(t, strings.Repeat("3", 40), adminManifest("Sample.Tool", "1.0", strings.Repeat("d", 64)))
	h.store.syncParent = func(string) error { return errors.New("directory sync failed") }
	p := h.detail(t, "1.0")
	response := h.request("PUT", "/admin/package", editPackage(p, p.Installers[0].Key))
	var warning struct{ Code string }
	if err := json.Unmarshal(response.Body.Bytes(), &warning); err != nil || response.Code != http.StatusServiceUnavailable || warning.Code != "SelectionDurabilityUnconfirmed" {
		t.Fatalf("save returned %d %s", response.Code, response.Body)
	}
	got := h.detail(t, "1.0")
	if !got.Installers[0].Selected || got.Revision == p.Revision {
		t.Fatal("reload omitted the committed change")
	}
	if retry := h.request("PUT", "/admin/package", editPackage(p)); retry.Code != http.StatusConflict {
		t.Fatalf("stale save after warning returned %d", retry.Code)
	}
}
