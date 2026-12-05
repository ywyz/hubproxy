package handlers

import (
	"encoding/hex"
	"net/netip"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"hubproxy/config"
	"hubproxy/utils"
)

func scriptSuffix(value string) bool {
	lower := strings.ToLower(value)
	return strings.HasSuffix(lower, ".sh") || strings.HasSuffix(lower, ".ps1")
}

// WingetInstallerURL applies the same URL classifier and ACLs as the public
// download route. The origin comes from deployment configuration. Keep the
// original installer URL verbatim, including escapes and signed parameters.
func WingetInstallerURL(publicBase, raw string) string {
	return WingetInstallerURLForHash(publicBase, raw, "", nil)
}

// WingetInstallerURLForHash keeps statically authorized URLs stable. Manual
// authorization applies only to the exact URL and hash in the current manifest.
func WingetInstallerURLForHash(publicBase, raw, sha string, allowed func(string, string) bool) string {
	base, err := url.Parse(publicBase)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil ||
		(base.EscapedPath() != "" && base.EscapedPath() != "/") || strings.ContainsAny(publicBase, "?#") {
		return raw
	}
	target, matches, direct := wingetInstallerTarget(raw)
	if target == nil || sameOrigin(base, target) {
		return raw
	}
	if ok, _ := checkDownloadAccess(matches, direct); !ok {
		if allowed == nil || !manualInstallerEligible(target, matches, direct) || len(sha) != 64 {
			return raw
		}
		if _, err := hex.DecodeString(sha); err != nil || !allowed(raw, sha) {
			return raw
		}
	}
	return strings.TrimSuffix(publicBase, "/") + "/" + raw
}

func wingetInstallerTarget(raw string) (*url.URL, []string, bool) {
	target, err := url.Parse(raw)
	if err != nil || !strings.HasPrefix(raw, "https://") || target.User != nil || target.Hostname() == "" ||
		strings.Contains(raw, "#") || scriptSuffix(target.Path) || scriptSuffix(target.RequestURI()) {
		return nil, nil, false
	}
	matches, direct := matchDownloadURL(raw, false)
	if matches == nil {
		return nil, nil, false
	}
	if direct {
		if ip, err := netip.ParseAddr(directLinkHostname(matches[0])); err == nil && !directLinkIPAllowed(ip) {
			return nil, nil, false
		}
	}
	return target, matches, direct
}

// A direct-link match carries canonicalDirectLinkAuthority's IDNA ASCII host
// and optional port. An IDNA-mapped terminal separator is also a DNS root dot.
func directLinkHostname(authority string) string {
	u := url.URL{Host: authority}
	return strings.TrimRight(u.Hostname(), ".")
}

// WingetInstallerEligible reports whether an installer can be approved
// manually. Download-time DNS, network, size and redirect checks still apply.
func WingetInstallerEligible(raw string) bool {
	target, matches, direct := wingetInstallerTarget(raw)
	return manualInstallerEligible(target, matches, direct)
}

func manualInstallerEligible(target *url.URL, matches []string, direct bool) bool {
	if target == nil || !direct {
		return false
	}
	// Never use installer selections as an alternate ACL on a repository host,
	// including paths which fall outside its supported repository URL patterns.
	host := directLinkHostname(matches[0])
	switch host {
	case "github.com", "raw.githubusercontent.com", "raw.github.com", "gist.githubusercontent.com", "gist.github.com",
		"api.github.com", "huggingface.co", "cdn-lfs.hf.co", "github.githubassets.com", "opengraph.githubassets.com", "localhost":
		return false
	}
	if strings.HasSuffix(host, ".localhost") {
		return false
	}
	canonical := &url.URL{Scheme: target.Scheme, Host: matches[0]}
	if base, err := url.Parse(config.GetConfig().Winget.PublicBase); err == nil && sameOrigin(base, canonical) {
		return false
	}
	ok, _ := utils.GlobalAccessController.CheckDirectLinkGrant(matches, true)
	return ok
}

const installerAllowlistKey = "wingetInstallerAllowlist"

// WingetInstallerAllowlist binds the live exact-URL selection store to this
// router. Keep the raw URL intact, including repeated and signed query keys.
func WingetInstallerAllowlist(allowed func(string) bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		if allowed != nil {
			c.Set(installerAllowlistKey, allowed)
		}
		c.Next()
	}
}

func requestDownloadAccess(c *gin.Context, raw string, matches []string, direct, mirror bool) (bool, string) {
	ok, reason := checkDownloadAccess(matches, direct)
	if !ok && direct && !mirror {
		if lookup, found := c.Get(installerAllowlistKey); found && lookup.(func(string) bool)(raw) && WingetInstallerEligible(raw) {
			return true, ""
		}
	}
	return ok, reason
}
