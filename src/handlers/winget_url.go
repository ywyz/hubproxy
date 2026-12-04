package handlers

import (
	"net/netip"
	"net/url"
	"strings"
)

func scriptSuffix(value string) bool {
	lower := strings.ToLower(value)
	return strings.HasSuffix(lower, ".sh") || strings.HasSuffix(lower, ".ps1")
}

// WingetInstallerURL applies the same URL classifier and ACLs as the public
// download route. The origin comes from deployment configuration. Keep the
// original installer URL verbatim, including escapes and signed parameters.
func WingetInstallerURL(publicBase, raw string) string {
	base, err := url.Parse(publicBase)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil ||
		(base.EscapedPath() != "" && base.EscapedPath() != "/") || strings.ContainsAny(publicBase, "?#") {
		return raw
	}
	target, err := url.Parse(raw)
	if err != nil || !strings.HasPrefix(raw, "https://") || target.User != nil || target.Hostname() == "" ||
		strings.Contains(raw, "#") || sameOrigin(base, target) || scriptSuffix(target.Path) || scriptSuffix(target.RequestURI()) {
		return raw
	}
	matches, direct := matchDownloadURL(raw, false)
	if allowed, _ := checkDownloadAccess(matches, direct); !allowed {
		return raw
	}
	if direct {
		if ip, err := netip.ParseAddr(strings.TrimSuffix(target.Hostname(), ".")); err == nil && !directLinkIPAllowed(ip) {
			return raw
		}
	}
	return strings.TrimSuffix(publicBase, "/") + "/" + raw
}
