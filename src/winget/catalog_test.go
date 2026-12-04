package winget

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type sampleYAML struct{ name, body string }

func catalogFixture(t *testing.T, commit string, docs ...sampleYAML) []byte {
	t.Helper()
	var output bytes.Buffer
	gz := gzip.NewWriter(&output)
	tarball := tar.NewWriter(gz)
	for _, f := range docs {
		header := &tar.Header{Name: "winget-pkgs-" + commit + "/manifests/" + f.name, Mode: 0600, Size: int64(len(f.body))}
		if err := tarball.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tarball, f.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarball.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func sampleManifests(id, version string) []sampleYAML {
	base := id + "/" + version + "/" + id
	identity := "PackageIdentifier: " + id + "\nPackageVersion: " + version + "\nManifestVersion: 1.10.0\nManifestType: "
	return []sampleYAML{
		{base + ".yaml", identity + "version\nDefaultLocale: en-US\n"},
		{base + ".locale.en-US.yaml", identity + "defaultLocale\nPackageLocale: en-US\nPackageName: Example\nPublisher: 001\nMoniker: demo\n"},
		{base + ".locale.zh-CN.yaml", identity + "locale\nPackageLocale: zh-CN\nPackageName: 例子\n"},
		{base + ".installer.yaml", identity + "installer\n" + `InstallerType: msi
InstallerSwitches:
  Silent: /quiet
  Log: /l <LOGPATH>
RequireExplicitUpgrade: true
Dependencies:
  PackageDependencies:
  - PackageIdentifier: Library.Dep
    MinimumVersion: 3.10
ProductCode: "001"
AppsAndFeaturesEntries:
- DisplayName: Example Installer
  DisplayVersion: 1.00
  Publisher: Example Co.
  UpgradeCode: "{ABCD}"
Installers:
- Architecture: x64
  InstallerUrl: https://example.org/x64%2B.msi?x=%2B
  InstallerSha256: 0000000000000000000000000000000000000000000000000000000000000001
  InstallerSuccessCodes: [3010]
  InstallerSwitches:
    Log: /log
- Architecture: arm64
  InstallerType: msix
  PackageFamilyName: Example_01
  InstallerUrl: https://example.org/arm.msix
  InstallerSha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
`},
	}
}

func TestCatalogAtomicSyncAndRecovery(t *testing.T) {
	dir := t.TempDir()
	c, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	}()
	if other, err := Open(dir); err == nil {
		other.Close()
		t.Fatal("concurrent writer opened the same catalog")
	}
	if err = c.View(func(*Snapshot) error { return nil }); !errors.Is(err, ErrNotReady) {
		t.Fatalf("empty catalog: %v", err)
	}
	first, second, third := strings.Repeat("1", 40), strings.Repeat("2", 40), strings.Repeat("3", 40)
	fixture := func(commit string, docs []sampleYAML) error {
		return c.Import(t.Context(), commit, bytes.NewReader(catalogFixture(t, commit, docs...)))
	}
	files := append(sampleManifests("Test.Tools", "1.00"), sampleManifests("Deleted.App", "0.1")...)
	if err = fixture(first, files); err != nil {
		t.Fatal(err)
	}
	if err = c.View(func(s *Snapshot) error {
		p := s.Package("test.tools")
		if p == nil || p.Publisher != "001" || !reflect.DeepEqual(p.Versions[0].ProductCodes, []string{"001"}) || !reflect.DeepEqual(p.Versions[0].PackageFamilyNames, []string{"Example_01"}) || !reflect.DeepEqual(p.Versions[0].ARPVersions, []string{"1.00"}) {
			t.Fatalf("search metadata: %+v", p)
		}
		m, err := s.Manifest("Test.Tools", "1.00")
		if err != nil {
			return err
		}
		installers, err := objects(m["Installers"])
		if err != nil {
			return err
		}
		x64, arm := installers[0], installers[1]
		if x64["RequireExplicitUpgrade"] != true || x64["InstallerSha256"] != strings.Repeat("0", 63)+"1" || x64["InstallerUrl"] != "https://example.org/x64%2B.msi?x=%2B" {
			t.Fatalf("installer fields: %v", x64)
		}
		switches := x64["InstallerSwitches"].(map[string]any)
		if switches["Log"] != "/log" || switches["Silent"] != "/quiet" {
			t.Fatalf("switch inheritance: %v", switches)
		}
		deps, _ := objects(x64["Dependencies"].(map[string]any)["PackageDependencies"])
		if deps[0]["MinimumVersion"] != "3.10" || x64["InstallerSuccessCodes"].([]any)[0] != float64(3010) {
			t.Fatal("unexpected dependency or return-code type")
		}
		if arm["AppsAndFeaturesEntries"] != nil || arm["ProductCode"] != nil {
			t.Fatal("inapplicable installer defaults inherited")
		}
		locales, _ := objects(m["Locales"])
		if locales[0]["PackageName"] != "例子" {
			t.Fatal("locale missing")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = fixture(second, sampleManifests("Test.Tools", "2.00")); err != nil {
		t.Fatal(err)
	}
	if s := c.Status(); s.Commit != second || s.Packages != 1 || s.Versions != 1 || s.LastSuccess.IsZero() {
		t.Fatalf("replacement status %+v", s)
	}
	truncated := catalogFixture(t, third, files...)
	err = c.Import(t.Context(), third, bytes.NewReader(truncated[:len(truncated)-4]))
	if err == nil {
		t.Fatal("truncated gzip accepted")
	}
	if err = fixture(third, []sampleYAML{{"malformed.yaml", "invalid: ["}}); err == nil {
		t.Fatal("malformed YAML accepted")
	}
	if s := c.Status(); s.Commit != second || s.LastError == "" || s.Syncing {
		t.Fatalf("failure status %+v", s)
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	c, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c.Status().LastError == "" {
		t.Fatal("last error lost after restart")
	}
	if err = c.View(func(s *Snapshot) error {
		if s.Package("Deleted.App") != nil || len(s.Packages) != 1 || s.Packages[0].Versions[0].Version != "2.00" {
			t.Fatalf("old rows survived update: %+v", s.Packages)
		}
		_, err := s.Manifest("Test.Tools", "2.00")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err = fixture(third, sampleManifests("Renamed.Tools", "3.0")); err != nil {
		t.Fatal(err)
	}
	if c.Status().LastError != "" {
		t.Fatal("last error persists after successful retry")
	}
	if _, err = os.Stat(filepath.Join(dir, "snap-"+second)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired generation: %v", err)
	}
}
