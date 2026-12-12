package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigUsesConfigPathAndEnvOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custom.toml")
	data := []byte(`
[server]
host = "127.0.0.1"
port = 5999

[downloadAuth]
username = "fixture-user"
password = "file-password"

[access]
whiteList = ["legacy/*"]
blackList = ["legacy/blocked"]
directLinkWhiteList = ["downloads.example.com/files/*"]
directLinkBlackList = ["downloads.example.com/files/private/*"]
proxy = "socks5://127.0.0.1:1080"
`)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("CONFIG_PATH", path)
	t.Setenv("SERVER_PORT", "6001")
	t.Setenv("ACCESS_PROXY", "")
	t.Setenv("HUBPROXY_DOWNLOAD_USERNAME", "env-user")
	t.Setenv("HUBPROXY_DOWNLOAD_PASSWORD", "env-password")

	if err := LoadConfig(); err != nil {
		t.Fatal(err)
	}

	cfg := GetConfig()
	if cfg.DownloadAuth.Username != "env-user" || cfg.DownloadAuth.Password != "env-password" {
		t.Fatal("download account environment overrides did not take precedence")
	}
	if cfg.Server.Host != "127.0.0.1" {
		t.Fatalf("Server.Host = %q", cfg.Server.Host)
	}
	if cfg.Server.Port != 6001 {
		t.Fatalf("Server.Port = %d, want 6001", cfg.Server.Port)
	}
	if cfg.Access.Proxy != "" {
		t.Fatalf("Access.Proxy = %q, want empty override", cfg.Access.Proxy)
	}
	if len(cfg.Access.WhiteList) != 1 || cfg.Access.WhiteList[0] != "legacy/*" {
		t.Fatalf("Access.WhiteList = %#v", cfg.Access.WhiteList)
	}
	if len(cfg.Access.BlackList) != 1 || cfg.Access.BlackList[0] != "legacy/blocked" {
		t.Fatalf("Access.BlackList = %#v", cfg.Access.BlackList)
	}
	if len(cfg.Access.DirectLinkWhiteList) != 1 || cfg.Access.DirectLinkWhiteList[0] != "downloads.example.com/files/*" {
		t.Fatalf("Access.DirectLinkWhiteList = %#v", cfg.Access.DirectLinkWhiteList)
	}
	if len(cfg.Access.DirectLinkBlackList) != 1 || cfg.Access.DirectLinkBlackList[0] != "downloads.example.com/files/private/*" {
		t.Fatalf("Access.DirectLinkBlackList = %#v", cfg.Access.DirectLinkBlackList)
	}
	t.Setenv("HUBPROXY_DOWNLOAD_PASSWORD", "")
	if err := LoadConfig(); err != nil {
		t.Fatal(err)
	}
	if GetConfig().DownloadAuth.Password != "" {
		t.Fatal("empty environment override should disable the configured download password")
	}
	t.Setenv("HUBPROXY_DOWNLOAD_USERNAME", "user:part")
	if err := LoadConfig(); err == nil {
		t.Fatal("a username containing the HTTP Basic separator cannot be used by download clients")
	}
}

func TestDefaultRateLimitUpdateConfigIsDisabled(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.RateLimit.UpdateRepository != "" || cfg.RateLimit.UpdateAsset != "" {
		t.Fatalf("default update limiter config = %q/%q, want empty", cfg.RateLimit.UpdateRepository, cfg.RateLimit.UpdateAsset)
	}
}

func loadConfigForRateLimitTest(t *testing.T, body string) error {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_PATH", path)
	return LoadConfig()
}

func TestLoadConfigWingetRateLimits(t *testing.T) {
	t.Setenv("RATE_PERIOD_HOURS", "")
	t.Setenv("RATE_LIMIT", "")
	for _, tc := range []struct {
		name     string
		settings string
		query    int
		download int
	}{
		{"omitted", "", 0, 0},
		{"disabled", "wingetQueryLimit = 0\nwingetDownloadLimit = 0", 0, 0},
		{"queries only", "wingetQueryLimit = 2000", 2000, 0},
		{"downloads only", "wingetDownloadLimit = 5000", 0, 5000},
		{"both", "wingetQueryLimit = 2000\nwingetDownloadLimit = 5000", 2000, 5000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := loadConfigForRateLimitTest(t, "[rateLimit]\n"+tc.settings); err != nil {
				t.Fatal(err)
			}
			got := GetConfig().RateLimit
			if got.WingetQueryLimit != tc.query || got.WingetDownloadLimit != tc.download ||
				got.RequestLimit != 500 || got.PeriodHours != 3 {
				t.Fatalf("unexpected rate limits: %+v", got)
			}
		})
	}
}

func TestLoadConfigRejectsInvalidWingetRateLimits(t *testing.T) {
	t.Setenv("RATE_PERIOD_HOURS", "")
	for _, settings := range []string{
		"wingetQueryLimit = -1",
		"wingetDownloadLimit = -1",
		"wingetDownloadLimit = 1\nperiodHours = 0.0",
		"wingetQueryLimit = 1\nperiodHours = -1.0",
		"wingetQueryLimit = 1\nperiodHours = nan",
		"wingetDownloadLimit = 1\nperiodHours = inf",
	} {
		if err := loadConfigForRateLimitTest(t, "[rateLimit]\n"+settings); err == nil {
			t.Errorf("invalid rate limits accepted: %q", settings)
		}
	}
}

func TestLoadConfigRateLimitUpdateValidation(t *testing.T) {
	if err := loadConfigForRateLimitTest(t, `
[rateLimit]
updateRepository = "acme/tool"
updateAsset = "tool.exe"
`); err != nil {
		t.Fatalf("valid update limiter config rejected: %v", err)
	}
	cfg := GetConfig()
	if cfg.RateLimit.UpdateRepository != "acme/tool" || cfg.RateLimit.UpdateAsset != "tool.exe" {
		t.Fatalf("update limiter config = %q/%q", cfg.RateLimit.UpdateRepository, cfg.RateLimit.UpdateAsset)
	}

	invalid := []struct {
		name string
		body string
	}{
		{"repository only", "[rateLimit]\nupdateRepository = \"acme/tool\"\n"},
		{"asset only", "[rateLimit]\nupdateAsset = \"tool.exe\"\n"},
		{"missing owner", "[rateLimit]\nupdateRepository = \"tool\"\nupdateAsset = \"tool.exe\"\n"},
		{"extra repository segment", "[rateLimit]\nupdateRepository = \"acme/tool/extra\"\nupdateAsset = \"tool.exe\"\n"},
		{"empty repository segment", "[rateLimit]\nupdateRepository = \"acme//tool\"\nupdateAsset = \"tool.exe\"\n"},
		{"empty owner", "[rateLimit]\nupdateRepository = \"/tool\"\nupdateAsset = \"tool.exe\"\n"},
		{"empty repository", "[rateLimit]\nupdateRepository = \"acme/\"\nupdateAsset = \"tool.exe\"\n"},
		{"invalid owner", "[rateLimit]\nupdateRepository = \"-acme/tool\"\nupdateAsset = \"tool.exe\"\n"},
		{"dot repository", "[rateLimit]\nupdateRepository = \"acme/..\"\nupdateAsset = \"tool.exe\"\n"},
		{"asset path", "[rateLimit]\nupdateRepository = \"acme/tool\"\nupdateAsset = \"bin/tool.exe\"\n"},
		{"dot asset", "[rateLimit]\nupdateRepository = \"acme/tool\"\nupdateAsset = \"..\"\n"},
		{"escaped asset", "[rateLimit]\nupdateRepository = \"acme/tool\"\nupdateAsset = \"tool%2Eexe\"\n"},
		{"asset query", "[rateLimit]\nupdateRepository = \"acme/tool\"\nupdateAsset = \"tool.exe?download=1\"\n"},
		{"asset requiring path escaping", "[rateLimit]\nupdateRepository = \"acme/tool\"\nupdateAsset = \"tool{v1}.exe\"\n"},
		{"asset space", "[rateLimit]\nupdateRepository = \"acme/tool\"\nupdateAsset = \"tool exe\"\n"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := loadConfigForRateLimitTest(t, tc.body); err == nil {
				t.Fatal("invalid update limiter config was accepted")
			}
		})
	}
}

func TestAdditionalUpdaterValidation(t *testing.T) {
	for _, rule := range []string{
		`{repository="ACME/tool", assets=["foo.exe"]}`,
		`{repository="other/tool", assets=[]}`,
		`{repository="other/tool", assets=["../bad"]}`,
		`{repository="other/tool", assets=["a"]},{repository="other/tool", assets=["b"]}`,
	} {
		if err := loadConfigForRateLimitTest(t, `[rateLimit]
updateRepository="acme/tool"
updateAsset="tool.exe"
updaters=[`+rule+"]\n"); err == nil {
			t.Fatalf("invalid updater: %s", rule)
		}
	}
}
