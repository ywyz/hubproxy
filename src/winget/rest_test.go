package winget

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func restRequest(router http.Handler, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "/winget/"+path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		request.Header.Set(k, v)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

const restFixtureCommit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func importRESTFixture(t *testing.T, catalog *Catalog) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tarball := tar.NewWriter(gz)
	for _, version := range []string{"1.0", "2.0"} {
		yaml := fmt.Sprintf(`PackageIdentifier: Author.Tool
PackageVersion: %s
PackageName: Tool
PackageLocale: en-US
Publisher: Author
Moniker: tool
License: MIT
ShortDescription: A tool
PackageUrl: https://github.com/author/tool
ManifestType: singleton
ManifestVersion: 1.10.0
InstallerType: exe
Installers:
- Architecture: x64
  InstallerUrl: https://github.com/author/tool/releases/download/2.0/test%%2Bbuild.exe?signature=a%%2Fb&x=2
  InstallerSha256: %s
  SignatureSha256: %s
  ProductCode: '{ABC-123}'
- Architecture: arm64
  InstallerUrl: https://unlisted.example/test.exe
  InstallerSha256: %s
`, version, strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64))
		name := "winget-pkgs-" + restFixtureCommit + "/manifests/a/Author/Tool/" + version + "/Author.Tool.yaml"
		if err := tarball.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(yaml))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarball.Write([]byte(yaml)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarball.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := catalog.Import(t.Context(), restFixtureCommit, &buf); err != nil {
		t.Fatal(err)
	}
}

func TestRESTReadFlow(t *testing.T) {
	catalog, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := catalog.Close(); err != nil {
			t.Error(err)
		}
	})
	router := gin.New()
	Register(router.Group("/winget"), catalog, func(u string) string {
		if strings.HasPrefix(u, "https://github.com/") {
			return "https://hub.example/" + u
		}
		return u
	})
	request := func(method, path, body string) *httptest.ResponseRecorder {
		return restRequest(router, method, path, body, map[string]string{"Version": "1.10.0"})
	}
	res := restRequest(router, "GET", "information", "", nil)
	var info struct {
		Data struct {
			SourceIdentifier        string
			ServerSupportedVersions []string
		}
	}
	if err := json.Unmarshal(res.Body.Bytes(), &info); err != nil || info.Data.SourceIdentifier != sourceIdentifier || !reflect.DeepEqual(info.Data.ServerSupportedVersions, restContracts) {
		t.Fatalf("information response %d %s", res.Code, res.Body)
	}
	if r := request("GET", "packageManifests/Author.Tool", ""); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("first sync response %d %s", r.Code, r.Body)
	}
	importRESTFixture(t, catalog)
	if r := restRequest(router, "GET", "packageManifests/Author.Tool", "", map[string]string{"Version": "999.0.0"}); r.Code != http.StatusBadRequest {
		t.Fatalf("version negotiation response %d", r.Code)
	}
	res = request("POST", "manifestSearch", `{"Inclusions":[{"PackageMatchField":"ProductCode","RequestMatch":{"KeyWord":"{abc-123}","MatchType":"Exact"}}]}`)
	var page searchPage
	if err := json.Unmarshal(res.Body.Bytes(), &page); err != nil || len(page.Data) != 1 || len(page.Data[0].Versions) != 2 || page.Data[0].Versions[0].ProductCodes[0] != "{ABC-123}" {
		t.Fatalf("product correlation response %d %s", res.Code, res.Body)
	}
	res = request("GET", "packageManifests/author.tool?Version=1.0", "")
	var document struct {
		Data struct {
			PackageIdentifier string
			Versions          []struct {
				PackageVersion string
				DefaultLocale  map[string]any
				Installers     []map[string]any
			}
		}
	}
	if err := json.Unmarshal(res.Body.Bytes(), &document); err != nil || len(document.Data.Versions) != 1 {
		t.Fatalf("version response %d %s", res.Code, res.Body)
	}
	version := document.Data.Versions[0]
	if document.Data.PackageIdentifier != "Author.Tool" || version.PackageVersion != "1.0" || version.DefaultLocale["PackageUrl"] != "https://github.com/author/tool" || len(version.Installers) != 2 {
		t.Fatalf("incomplete version response %s", res.Body)
	}
	x64, arm64 := version.Installers[0], version.Installers[1]
	if x64["InstallerUrl"] != "https://hub.example/https://github.com/author/tool/releases/download/2.0/test%2Bbuild.exe?signature=a%2Fb&x=2" || x64["InstallerSha256"] != strings.Repeat("a", 64) || x64["SignatureSha256"] != strings.Repeat("b", 64) || x64["Architecture"] != "x64" || arm64["InstallerUrl"] != "https://unlisted.example/test.exe" || arm64["Architecture"] != "arm64" {
		t.Fatalf("installer fields changed %s", res.Body)
	}
	res = request("GET", "packageManifests/Author.Tool", "")
	if err := json.Unmarshal(res.Body.Bytes(), &document); err != nil || len(document.Data.Versions) != 2 {
		t.Fatalf("full history response %d %s", res.Code, res.Body)
	}
	for _, path := range []string{"packageManifests/Unknown.ID", "packageManifests/Author.Tool?version=wrong", "packageManifests/Author.Tool?Channel=beta"} {
		r := request("GET", path, "")
		var detail map[string]string
		if err := json.Unmarshal(r.Body.Bytes(), &detail); err != nil || r.Code != 404 || detail["code"] == "" || detail["message"] == "" {
			t.Errorf("missing manifest %s: %d %s", path, r.Code, r.Body)
		}
	}
	if r := request("POST", "manifestSearch", `{"Query":{"KeyWord":"wrong","MatchType":"Exact"}}`); r.Code != http.StatusNoContent || r.Body.Len() != 0 {
		t.Fatalf("empty search response %d %s", r.Code, r.Body)
	}
	for _, body := range []string{"{}", `{"Query":{"KeyWord":"q","MatchType":"bad"}}`, `{"FetchAllManifests":true} {}`} {
		if r := request("POST", "manifestSearch", body); r.Code != http.StatusBadRequest {
			t.Errorf("invalid search accepted: %s", body)
		}
	}
}

func TestRESTSearchPaginationAndFieldSemantics(t *testing.T) {
	var s Snapshot
	s.Commit = restFixtureCommit
	for i := 0; i < searchPageSize+5; i++ {
		s.Packages = append(s.Packages, PackageSummary{ID: fmt.Sprintf("Author.Tool%02d", i), Name: "Tools", Publisher: "Publisher", Tags: []string{"utility"}, Versions: []VersionSummary{{Version: "1", UpgradeCodes: []string{"{ABC}"}, ARPVersions: []string{"1.1"}}}})
	}
	request := searchRequest{MaximumResults: searchPageSize + 2, Query: &searchMatch{KeyWord: "missing", MatchType: "Exact"}, Inclusions: []packageMatch{{"Tag", searchMatch{"util", "StartsWith"}}}, Filters: []packageMatch{{"Publisher", searchMatch{"PUBLISH", "Substring"}}}}
	first, err := searchCatalog(context.Background(), &s, request, "")
	if err != nil || len(first.Data) != searchPageSize || first.ContinuationToken == "" {
		t.Fatalf("page 1: %d, token %q, %v", len(first.Data), first.ContinuationToken, err)
	}
	second, err := searchCatalog(context.Background(), &s, request, first.ContinuationToken)
	if err != nil || len(second.Data) != 2 || second.ContinuationToken != "" || second.Data[0].PackageIdentifier == first.Data[len(first.Data)-1].PackageIdentifier {
		t.Fatalf("page 2: %+v %v", second, err)
	}
	if second.Data[0].Versions[0].UpgradeCodes[0] != "{ABC}" || second.Data[0].Versions[0].AppsAndFeaturesEntryVersions[0] != "1.1" {
		t.Fatal("upgrade metadata missing")
	}
	request.Filters[0].RequestMatch = searchMatch{"publisher", "Exact"}
	if _, err := searchCatalog(context.Background(), &s, request, first.ContinuationToken); err != errInvalidCursor {
		t.Fatal("different query reused token")
	}
	if page, err := searchCatalog(context.Background(), &s, request, ""); err != nil || len(page.Data) != 0 {
		t.Fatal("exact publisher search ignored case")
	}
	request.Filters[0].RequestMatch = searchMatch{"PUBLISH", "Substring"}
	s.Commit = strings.Repeat("b", 40)
	if _, err := searchCatalog(context.Background(), &s, request, first.ContinuationToken); err != errInvalidCursor {
		t.Fatal("old snapshot token accepted")
	}
	if matchesField(&s.Packages[0], "NormalizedPackageNameAndPublisher", searchMatch{"Tools", "Exact"}) {
		t.Fatal("name alone matched a qualified publisher/name pair")
	}
}
