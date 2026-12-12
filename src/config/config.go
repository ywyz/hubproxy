package config

import (
	"fmt"
	"math"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pelletier/go-toml/v2"
)

var (
	githubOwnerPattern      = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)
	githubRepositoryPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// RegistryMapping Registry映射配置
type RegistryMapping struct {
	Upstream string `toml:"upstream"`
	AuthHost string `toml:"authHost"`
	AuthType string `toml:"authType"`
	Enabled  bool   `toml:"enabled"`
}

// DownloadAuthConfig 本地下载登录配置
type DownloadAuthConfig struct {
	Username string `toml:"username"`
	Password string `toml:"password"`
}

type WingetConfig struct {
	PublicBase   string `toml:"publicBase"`
	DataDir      string `toml:"dataDir"`
	SyncInterval string `toml:"syncInterval"`
}

type UpdaterConfig struct {
	Repository string   `toml:"repository"`
	Assets     []string `toml:"assets"`
}

type RateLimitConfig struct {
	Updaters            []UpdaterConfig `toml:"updaters"`
	RequestLimit        int             `toml:"requestLimit"`
	PeriodHours         float64         `toml:"periodHours"`
	WingetQueryLimit    int             `toml:"wingetQueryLimit"`
	WingetDownloadLimit int             `toml:"wingetDownloadLimit"`
	UpdateRepository    string          `toml:"updateRepository"`
	UpdateAsset         string          `toml:"updateAsset"`
}

// AppConfig 应用配置结构体
type AppConfig struct {
	Server struct {
		Host           string `toml:"host"`
		Port           int    `toml:"port"`
		FileSize       int64  `toml:"fileSize"`
		EnableH2C      bool   `toml:"enableH2C"`
		EnableFrontend bool   `toml:"enableFrontend"`
	} `toml:"server"`

	RateLimit RateLimitConfig `toml:"rateLimit"`

	Security struct {
		WhiteList []string `toml:"whiteList"`
		BlackList []string `toml:"blackList"`
	} `toml:"security"`

	Access struct {
		WhiteList           []string `toml:"whiteList"`
		BlackList           []string `toml:"blackList"`
		DirectLinkWhiteList []string `toml:"directLinkWhiteList"`
		DirectLinkBlackList []string `toml:"directLinkBlackList"`
		Proxy               string   `toml:"proxy"`
	} `toml:"access"`

	Download struct {
		MaxImages int `toml:"maxImages"`
	} `toml:"download"`

	DownloadAuth DownloadAuthConfig `toml:"downloadAuth"`
	AdminAuth    DownloadAuthConfig `toml:"adminAuth"`
	Winget       WingetConfig       `toml:"winget"`

	Registries map[string]RegistryMapping `toml:"registries"`

	TokenCache struct {
		Enabled    bool   `toml:"enabled"`
		DefaultTTL string `toml:"defaultTTL"`
	} `toml:"tokenCache"`
}

var (
	appConfig     *AppConfig
	appConfigLock sync.RWMutex

	cachedConfig     *AppConfig
	configCacheTime  time.Time
	configCacheTTL   = 5 * time.Second
	configCacheMutex sync.RWMutex
)

// DefaultConfig 返回默认配置
func DefaultConfig() *AppConfig {
	return &AppConfig{
		Winget: WingetConfig{DataDir: "data/winget", SyncInterval: "24h"},
		Server: struct {
			Host           string `toml:"host"`
			Port           int    `toml:"port"`
			FileSize       int64  `toml:"fileSize"`
			EnableH2C      bool   `toml:"enableH2C"`
			EnableFrontend bool   `toml:"enableFrontend"`
		}{
			Host:           "0.0.0.0",
			Port:           5000,
			FileSize:       2 * 1024 * 1024 * 1024,
			EnableH2C:      false,
			EnableFrontend: true,
		},
		RateLimit: RateLimitConfig{
			RequestLimit: 500,
			PeriodHours:  3.0,
		},
		Security: struct {
			WhiteList []string `toml:"whiteList"`
			BlackList []string `toml:"blackList"`
		}{
			WhiteList: []string{},
			BlackList: []string{},
		},
		Access: struct {
			WhiteList           []string `toml:"whiteList"`
			BlackList           []string `toml:"blackList"`
			DirectLinkWhiteList []string `toml:"directLinkWhiteList"`
			DirectLinkBlackList []string `toml:"directLinkBlackList"`
			Proxy               string   `toml:"proxy"`
		}{
			WhiteList:           []string{},
			BlackList:           []string{},
			DirectLinkWhiteList: []string{},
			DirectLinkBlackList: []string{},
			Proxy:               "",
		},
		Download: struct {
			MaxImages int `toml:"maxImages"`
		}{
			MaxImages: 10,
		},
		Registries: map[string]RegistryMapping{
			"ghcr.io": {
				Upstream: "ghcr.io",
				AuthHost: "ghcr.io/token",
				AuthType: "github",
				Enabled:  true,
			},
			"gcr.io": {
				Upstream: "gcr.io",
				AuthHost: "gcr.io/v2/token",
				AuthType: "google",
				Enabled:  true,
			},
			"quay.io": {
				Upstream: "quay.io",
				AuthHost: "quay.io/v2/auth",
				AuthType: "quay",
				Enabled:  true,
			},
			"registry.k8s.io": {
				Upstream: "registry.k8s.io",
				AuthHost: "registry.k8s.io",
				AuthType: "anonymous",
				Enabled:  true,
			},
		},
		TokenCache: struct {
			Enabled    bool   `toml:"enabled"`
			DefaultTTL string `toml:"defaultTTL"`
		}{
			Enabled:    true,
			DefaultTTL: "20m",
		},
	}
}

// GetConfig 安全地获取配置副本
func GetConfig() *AppConfig {
	configCacheMutex.RLock()
	if cachedConfig != nil && time.Since(configCacheTime) < configCacheTTL {
		config := cachedConfig
		configCacheMutex.RUnlock()
		return config
	}
	configCacheMutex.RUnlock()

	configCacheMutex.Lock()
	defer configCacheMutex.Unlock()

	if cachedConfig != nil && time.Since(configCacheTime) < configCacheTTL {
		return cachedConfig
	}

	appConfigLock.RLock()
	if appConfig == nil {
		appConfigLock.RUnlock()
		defaultCfg := DefaultConfig()
		cachedConfig = defaultCfg
		configCacheTime = time.Now()
		return defaultCfg
	}

	configCopy := *appConfig
	configCopy.Security.WhiteList = append([]string(nil), appConfig.Security.WhiteList...)
	configCopy.Security.BlackList = append([]string(nil), appConfig.Security.BlackList...)
	configCopy.Access.WhiteList = append([]string(nil), appConfig.Access.WhiteList...)
	configCopy.Access.BlackList = append([]string(nil), appConfig.Access.BlackList...)
	configCopy.Access.DirectLinkWhiteList = append([]string(nil), appConfig.Access.DirectLinkWhiteList...)
	configCopy.Access.DirectLinkBlackList = append([]string(nil), appConfig.Access.DirectLinkBlackList...)
	appConfigLock.RUnlock()

	cachedConfig = &configCopy
	configCacheTime = time.Now()

	return cachedConfig
}

// setConfig 安全地设置配置
func setConfig(cfg *AppConfig) {
	appConfigLock.Lock()
	defer appConfigLock.Unlock()
	appConfig = cfg

	configCacheMutex.Lock()
	cachedConfig = nil
	configCacheMutex.Unlock()
}

func configFilePath() string {
	if path := strings.TrimSpace(os.Getenv("CONFIG_PATH")); path != "" {
		return path
	}
	return "config.toml"
}

func LoadConfig() error {
	cfg := DefaultConfig()
	path := configFilePath()

	if data, err := os.ReadFile(path); err == nil {
		if err := toml.Unmarshal(data, cfg); err != nil {
			return fmt.Errorf("解析配置文件 %s 失败: %v", path, err)
		}
	} else {
		fmt.Printf("未找到配置文件 %s，使用默认配置\n", path)
	}

	overrideFromEnv(cfg)
	if cfg.Winget.PublicBase != "" {
		u, err := url.Parse(cfg.Winget.PublicBase)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
			(u.EscapedPath() != "" && u.EscapedPath() != "/") || strings.ContainsAny(cfg.Winget.PublicBase, "?#") {
			return fmt.Errorf("winget.publicBase must be a public HTTPS origin")
		}
		cfg.Winget.PublicBase = strings.TrimSuffix(cfg.Winget.PublicBase, "/")
		interval, err := time.ParseDuration(cfg.Winget.SyncInterval)
		if err != nil || interval <= 0 || strings.TrimSpace(cfg.Winget.DataDir) == "" {
			return fmt.Errorf("winget requires a data directory and a positive sync interval")
		}
	}
	if strings.Contains(cfg.DownloadAuth.Username, ":") {
		return fmt.Errorf("下载账户用户名不能包含 HTTP Basic 分隔符冒号")
	}
	if cfg.AdminAuth.Username != "" && cfg.AdminAuth.Password != "" {
		if strings.Contains(cfg.AdminAuth.Username, ":") {
			return fmt.Errorf("管理员用户名不能包含 HTTP Basic 分隔符冒号")
		}
		if cfg.AdminAuth.Username == cfg.DownloadAuth.Username {
			return fmt.Errorf("管理员和下载账户必须使用不同的用户名")
		}
	}
	if err := validateRateLimit(cfg); err != nil {
		return err
	}
	setConfig(cfg)

	return nil
}

func validateRateLimit(cfg *AppConfig) error {
	if cfg.RateLimit.WingetQueryLimit < 0 {
		return fmt.Errorf("rateLimit.wingetQueryLimit must be non-negative")
	}
	if cfg.RateLimit.WingetDownloadLimit < 0 {
		return fmt.Errorf("rateLimit.wingetDownloadLimit must be non-negative")
	}
	if cfg.RateLimit.WingetQueryLimit > 0 || cfg.RateLimit.WingetDownloadLimit > 0 {
		hours := cfg.RateLimit.PeriodHours
		if hours <= 0 || math.IsNaN(hours) || math.IsInf(hours, 0) {
			return fmt.Errorf("rateLimit.periodHours must be finite and positive for WinGet quotas")
		}
	}

	cfg.RateLimit.UpdateRepository = strings.TrimSpace(cfg.RateLimit.UpdateRepository)
	cfg.RateLimit.UpdateAsset = strings.TrimSpace(cfg.RateLimit.UpdateAsset)

	repository := cfg.RateLimit.UpdateRepository
	asset := cfg.RateLimit.UpdateAsset
	if repository != "" || asset != "" {
		if err := validateUpdater(repository, asset); err != nil {
			return err
		}
	}
	seen := map[string]bool{strings.ToLower(repository): true}
	for i, u := range cfg.RateLimit.Updaters {
		key := strings.ToLower(u.Repository)
		if seen[key] || len(u.Assets) == 0 {
			return fmt.Errorf("rateLimit.updaters[%d] needs a unique repository and at least one asset", i)
		}
		seen[key] = true
		for _, name := range u.Assets {
			if err := validateUpdater(u.Repository, name); err != nil {
				return fmt.Errorf("rateLimit.updaters[%d]: %w", i, err)
			}
		}
	}
	return nil
}

func validateUpdater(repository, asset string) error {
	if repository == "" || asset == "" {
		return fmt.Errorf("repository and asset are both required")
	}
	parts := strings.Split(repository, "/")
	if len(parts) != 2 || !githubOwnerPattern.MatchString(parts[0]) || strings.Contains(parts[0], "--") ||
		!githubRepositoryPattern.MatchString(parts[1]) || parts[1] == "." || parts[1] == ".." {
		return fmt.Errorf("rateLimit.updateRepository must be a valid GitHub OWNER/REPO")
	}
	if !validUpdateAsset(asset) {
		return fmt.Errorf("rateLimit.updateAsset must be a single release asset file name without escapes or query characters")
	}
	return nil
}

func validUpdateAsset(asset string) bool {
	return asset != "" && asset != "." && asset != ".." && url.PathEscape(asset) == asset
}

// overrideFromEnv 从环境变量覆盖配置
func overrideFromEnv(cfg *AppConfig) {
	if val, ok := os.LookupEnv("HUBPROXY_WINGET_PUBLIC_BASE"); ok {
		cfg.Winget.PublicBase = val
	}
	if val, ok := os.LookupEnv("HUBPROXY_WINGET_DATA_DIR"); ok {
		cfg.Winget.DataDir = val
	}
	if val, ok := os.LookupEnv("HUBPROXY_WINGET_SYNC_INTERVAL"); ok {
		cfg.Winget.SyncInterval = val
	}
	if val := os.Getenv("SERVER_HOST"); val != "" {
		cfg.Server.Host = val
	}
	if val := os.Getenv("SERVER_PORT"); val != "" {
		if port, err := strconv.Atoi(val); err == nil && port > 0 {
			cfg.Server.Port = port
		}
	}
	if val := os.Getenv("ENABLE_H2C"); val != "" {
		if enable, err := strconv.ParseBool(val); err == nil {
			cfg.Server.EnableH2C = enable
		}
	}
	if val := os.Getenv("ENABLE_FRONTEND"); val != "" {
		if enable, err := strconv.ParseBool(val); err == nil {
			cfg.Server.EnableFrontend = enable
		}
	}
	if val := os.Getenv("MAX_FILE_SIZE"); val != "" {
		if size, err := strconv.ParseInt(val, 10, 64); err == nil && size > 0 {
			cfg.Server.FileSize = size
		}
	}

	if val := os.Getenv("RATE_LIMIT"); val != "" {
		if limit, err := strconv.Atoi(val); err == nil && limit > 0 {
			cfg.RateLimit.RequestLimit = limit
		}
	}
	if val := os.Getenv("RATE_PERIOD_HOURS"); val != "" {
		if period, err := strconv.ParseFloat(val, 64); err == nil && period > 0 {
			cfg.RateLimit.PeriodHours = period
		}
	}

	if val := os.Getenv("IP_WHITELIST"); val != "" {
		cfg.Security.WhiteList = append(cfg.Security.WhiteList, strings.Split(val, ",")...)
	}
	if val := os.Getenv("IP_BLACKLIST"); val != "" {
		cfg.Security.BlackList = append(cfg.Security.BlackList, strings.Split(val, ",")...)
	}

	if val, ok := os.LookupEnv("ACCESS_PROXY"); ok {
		cfg.Access.Proxy = strings.TrimSpace(val)
	}

	if val := os.Getenv("MAX_IMAGES"); val != "" {
		if maxImages, err := strconv.Atoi(val); err == nil && maxImages > 0 {
			cfg.Download.MaxImages = maxImages
		}
	}

	if val, ok := os.LookupEnv("HUBPROXY_DOWNLOAD_USERNAME"); ok {
		cfg.DownloadAuth.Username = val
	}
	if val, ok := os.LookupEnv("HUBPROXY_DOWNLOAD_PASSWORD"); ok {
		cfg.DownloadAuth.Password = val
	}
	if val, ok := os.LookupEnv("HUBPROXY_ADMIN_USERNAME"); ok {
		cfg.AdminAuth.Username = val
	}
	if val, ok := os.LookupEnv("HUBPROXY_ADMIN_PASSWORD"); ok {
		cfg.AdminAuth.Password = val
	}
}
