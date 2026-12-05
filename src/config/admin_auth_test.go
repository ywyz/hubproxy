package config

import (
	"path/filepath"
	"testing"
)

func TestAdminAuthConfiguration(t *testing.T) {
	before := GetConfig()
	t.Cleanup(func() { setConfig(before) })
	t.Setenv("CONFIG_PATH", filepath.Join(t.TempDir(), "config.toml"))
	t.Setenv("HUBPROXY_ADMIN_USERNAME", "operator")
	t.Setenv("HUBPROXY_ADMIN_PASSWORD", "secret")
	t.Setenv("HUBPROXY_DOWNLOAD_USERNAME", "reader")
	if err := LoadConfig(); err != nil {
		t.Fatal(err)
	}
	if cfg := GetConfig(); cfg.AdminAuth.Username != "operator" || cfg.AdminAuth.Password != "secret" || cfg.DownloadAuth.Username != "reader" {
		t.Fatal("incorrect admin configuration")
	}
	t.Setenv("HUBPROXY_ADMIN_USERNAME", "reader")
	if err := LoadConfig(); err == nil {
		t.Fatal("admin and download usernames collided")
	}
	t.Setenv("HUBPROXY_ADMIN_USERNAME", "bad:name")
	if err := LoadConfig(); err == nil {
		t.Fatal("invalid Basic username")
	}
}
