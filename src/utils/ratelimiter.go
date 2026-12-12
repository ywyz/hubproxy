package utils

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
	"hubproxy/config"
)

const (
	CleanupInterval = 20 * time.Minute
	MaxIPCacheSize  = 10000
)

// 可信反代
var trustedProxyCIDRs = []string{
	"127.0.0.0/8",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
}

// ConfigureTrustedProxies 可信反代
func ConfigureTrustedProxies(router *gin.Engine) {
	_ = router.SetTrustedProxies(trustedProxyCIDRs)
}

// RequestHTTPS accepts a forwarded scheme only from a configured proxy peer.
func RequestHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	values := r.Header.Values("X-Forwarded-Proto")
	if len(values) != 1 || !strings.EqualFold(values[0], "https") {
		return false
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	for _, cidr := range trustedProxyCIDRs {
		if netip.MustParsePrefix(cidr).Contains(peer.Addr().Unmap()) {
			return true
		}
	}
	return false
}

type quotaKind int

const (
	ordinaryQuota quotaKind = iota
	updateQuota
	wingetQueryQuota
	wingetDownloadQuota
	firstExtraQuota
)

// IPRateLimiter IP限流器结构体
type IPRateLimiter struct {
	ips              map[string]*rateLimiterEntry
	mu               *sync.RWMutex
	burst            []int
	periodSeconds    float64
	whitelist        []*net.IPNet
	blacklist        []*net.IPNet
	whitelistLimiter *rate.Limiter // 全局共享的白名单限流器
	updateRequests   *updateRequestMatcher
	extraUpdates     []*updateRequestMatcher
}

// rateLimiterEntry 限流器条目
type rateLimiterEntry struct {
	buckets    []*rate.Limiter
	lastAccess time.Time
}

// updateRequestMatcher 识别配置仓库的更新器请求。
type updateRequestMatcher struct {
	releases string
	asset    *regexp.Regexp
}

func newUpdateRequestMatcher(repository, asset string) *updateRequestMatcher {
	repository = strings.TrimSpace(repository)
	asset = strings.TrimSpace(asset)
	if repository == "" || asset == "" {
		return nil
	}

	repo := regexp.QuoteMeta(repository)
	assetName := regexp.QuoteMeta(asset)
	return &updateRequestMatcher{
		releases: "/https://api.github.com/repos/" + repository + "/releases",
		asset: regexp.MustCompile(`^/https://github\.com/` + repo +
			`/releases/download/v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)/` + assetName + `$`),
	}
}

// A release manifest, its signature, redirects and all installer ranges
// share just this repository's budget. Keep legacy invoice matching strict.
func newReleaseMatcher(u config.UpdaterConfig) *updateRequestMatcher {
	names := make([]string, len(u.Assets))
	for j, name := range u.Assets {
		names[j] = regexp.QuoteMeta(name)
	}
	const version = `v?[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?`
	return &updateRequestMatcher{
		releases: "/https://api.github.com/repos/" + u.Repository + "/releases",
		asset:    regexp.MustCompile(`^/https://github\.com/` + regexp.QuoteMeta(u.Repository) + `/releases/(?:latest/download|download/` + version + `)/(?:` + strings.Join(names, "|") + `)$`),
	}
}

// matches 只接受规范、未转义的 GET/HEAD 更新器 URL。
func (m *updateRequestMatcher) matches(r *http.Request) bool {
	if m == nil || r == nil || r.URL == nil {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}

	u := r.URL
	path := u.EscapedPath()
	if path == "" || u.RawPath != "" || strings.Contains(path, "%") {
		return false
	}
	if u.Fragment != "" || u.ForceQuery {
		return false
	}

	switch {
	case path == m.releases+"/latest":
		return u.RawQuery == ""
	case path == m.releases:
		return u.RawQuery == "per_page=1"
	case m.asset.MatchString(path):
		return u.RawQuery == ""
	}
	return false
}

// InitGlobalLimiter 初始化全局限流器
func InitGlobalLimiter() *IPRateLimiter {
	cfg := config.GetConfig()

	whitelist := make([]*net.IPNet, 0, len(cfg.Security.WhiteList))
	for _, item := range cfg.Security.WhiteList {
		if item = strings.TrimSpace(item); item != "" {
			if !strings.Contains(item, "/") {
				item = item + "/32"
			}
			_, ipnet, err := net.ParseCIDR(item)
			if err == nil {
				whitelist = append(whitelist, ipnet)
			} else {
				fmt.Printf("警告: 无效的白名单IP格式: %s\n", item)
			}
		}
	}

	blacklist := make([]*net.IPNet, 0, len(cfg.Security.BlackList))
	for _, item := range cfg.Security.BlackList {
		if item = strings.TrimSpace(item); item != "" {
			if !strings.Contains(item, "/") {
				item = item + "/32"
			}
			_, ipnet, err := net.ParseCIDR(item)
			if err == nil {
				blacklist = append(blacklist, ipnet)
			} else {
				fmt.Printf("警告: 无效的黑名单IP格式: %s\n", item)
			}
		}
	}

	limiter := &IPRateLimiter{
		ips: make(map[string]*rateLimiterEntry),
		mu:  &sync.RWMutex{},
		burst: []int{
			ordinaryQuota:       cfg.RateLimit.RequestLimit,
			updateQuota:         cfg.RateLimit.RequestLimit,
			wingetQueryQuota:    cfg.RateLimit.WingetQueryLimit,
			wingetDownloadQuota: cfg.RateLimit.WingetDownloadLimit,
		},
		periodSeconds:    cfg.RateLimit.PeriodHours * 3600,
		whitelist:        whitelist,
		blacklist:        blacklist,
		whitelistLimiter: rate.NewLimiter(rate.Inf, cfg.RateLimit.RequestLimit),
		updateRequests:   newUpdateRequestMatcher(cfg.RateLimit.UpdateRepository, cfg.RateLimit.UpdateAsset),
	}

	for _, u := range cfg.RateLimit.Updaters {
		limiter.extraUpdates = append(limiter.extraUpdates, newReleaseMatcher(u))
		limiter.burst = append(limiter.burst, cfg.RateLimit.RequestLimit)
	}
	go limiter.cleanupRoutine()

	return limiter
}

// cleanupRoutine 定期清理过期的限流器
func (i *IPRateLimiter) cleanupRoutine() {
	ticker := time.NewTicker(CleanupInterval)
	defer ticker.Stop()

	for now := range ticker.C {
		i.cleanup(now)
	}
}

func (i *IPRateLimiter) cleanup(now time.Time) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for ip, entry := range i.ips {
		if now.Sub(entry.lastAccess) > 2*time.Hour {
			delete(i.ips, ip)
		}
	}
	if len(i.ips) > MaxIPCacheSize {
		i.ips = make(map[string]*rateLimiterEntry)
	}
}

// extractIPFromAddress 从地址中提取纯IP
func extractIPFromAddress(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return address
}

// normalizeIPForRateLimit 标准化IP地址用于限流
func normalizeIPForRateLimit(ipStr string) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ipStr
	}

	if ip.To4() != nil {
		return ipStr
	}

	ipv6 := ip.To16()
	for i := 8; i < 16; i++ {
		ipv6[i] = 0
	}
	return ipv6.String() + "/64"
}

// isIPInCIDRList 检查IP是否在CIDR列表中
func isIPInCIDRList(ip string, cidrList []*net.IPNet) bool {
	cleanIP := extractIPFromAddress(ip)
	parsedIP := net.ParseIP(cleanIP)
	if parsedIP == nil {
		return false
	}

	for _, cidr := range cidrList {
		if cidr.Contains(parsedIP) {
			return true
		}
	}
	return false
}

// GetLimiter 获取指定IP的普通限流器
func (i *IPRateLimiter) GetLimiter(ip string) (*rate.Limiter, bool) {
	return i.getLimiter(ip, ordinaryQuota)
}

// 每个 IP 只保留一个条目，各类额度按需创建并一起过期。
func (i *IPRateLimiter) getLimiter(ip string, kind quotaKind) (*rate.Limiter, bool) {
	cleanIP := extractIPFromAddress(ip)

	if isIPInCIDRList(cleanIP, i.blacklist) {
		return nil, false
	}

	if isIPInCIDRList(cleanIP, i.whitelist) {
		return i.whitelistLimiter, true
	}

	normalizedIP := normalizeIPForRateLimit(cleanIP)
	now := time.Now()

	i.mu.Lock()
	defer i.mu.Unlock()

	entry := i.ips[normalizedIP]
	if entry == nil {
		entry = &rateLimiterEntry{buckets: make([]*rate.Limiter, len(i.burst))}
		i.ips[normalizedIP] = entry
	}
	entry.lastAccess = now

	if entry.buckets[kind] == nil {
		burst := i.burst[kind]
		entry.buckets[kind] = rate.NewLimiter(rate.Limit(float64(burst)/i.periodSeconds), burst)
	}
	return entry.buckets[kind], true
}

// 只匹配已注册的 WinGet REST 路由。保留包名中的合法转义（例如 %2B）。
func isWingetQuery(c *gin.Context) bool {
	r := c.Request
	switch c.FullPath() {
	case "/winget/information":
		return r.Method == http.MethodGet && r.URL.EscapedPath() == c.FullPath()
	case "/winget/manifestSearch":
		return r.Method == http.MethodPost && r.URL.EscapedPath() == c.FullPath()
	case "/winget/packageManifests/:id":
		id := c.Param("id")
		return r.Method == http.MethodGet && strings.HasPrefix(r.URL.EscapedPath(), "/winget/packageManifests/") &&
			id != "" && id != "." && id != ".." && !strings.ContainsAny(id, "/\\")
	}
	return false
}

func (i *IPRateLimiter) requestQuota(c *gin.Context, isInstaller func(*http.Request) bool) quotaKind {
	r := c.Request
	if i.updateRequests.matches(r) {
		return updateQuota
	}
	for idx, m := range i.extraUpdates {
		if m.matches(r) {
			return firstExtraQuota + quotaKind(idx)
		}
	}
	if isInstaller != nil {
		if i.burst[wingetQueryQuota] > 0 && isWingetQuery(c) {
			return wingetQueryQuota
		}
		if i.burst[wingetDownloadQuota] > 0 && (r.Method == http.MethodGet || r.Method == http.MethodHead) && isInstaller(r) {
			return wingetDownloadQuota
		}
	}
	return ordinaryQuota
}

// RateLimitMiddleware 速率限制中间件
func RateLimitMiddleware(limiter *IPRateLimiter) gin.HandlerFunc {
	return RateLimitMiddlewareWithWinget(limiter, nil)
}

// RateLimitMiddlewareWithWinget 为启用 WinGet 的路由器区分查询和已识别的安装包下载。
func RateLimitMiddlewareWithWinget(limiter *IPRateLimiter, isInstaller func(*http.Request) bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		path := c.Request.URL.Path
		if path == "/" || path == "/images" || path == "/search" ||
			path == "/favicon.ico" ||
			strings.HasPrefix(path, "/assets/") {
			c.Next()
			return
		}

		cleanIP := extractIPFromAddress(c.ClientIP())

		ipLimiter, allowed := limiter.getLimiter(cleanIP, limiter.requestQuota(c, isInstaller))

		if !allowed {
			c.JSON(403, gin.H{
				"error": "您已被限制访问",
			})
			c.Abort()
			return
		}

		if !ipLimiter.Allow() {
			c.JSON(429, gin.H{
				"error": "请求频率过快，暂时限制访问",
			})
			c.Abort()
			return
		}

		c.Next()
	}
}
