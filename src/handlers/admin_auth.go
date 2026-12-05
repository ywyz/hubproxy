package handlers

import (
	"net/http"
	"net/url"

	"github.com/gin-gonic/gin"
)

// AdminOnly accepts the server-side role of the HTTPS browser session. Basic
// credentials can authorize downloads but never authorize management requests.
func AdminOnly(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	switch {
	case !c.GetBool(adminEnabledContextKey):
		c.AbortWithStatus(http.StatusNotFound)
	case !DownloadAuthenticated(c):
		c.AbortWithStatus(http.StatusUnauthorized)
	case !c.GetBool(adminSessionContextKey):
		c.AbortWithStatus(http.StatusForbidden)
	case !adminBrowserOrigin(c.Request, false):
		c.AbortWithStatus(http.StatusForbidden)
	default:
		c.Next()
	}
}

// AdminMutationGuard requires browser evidence of a same-origin write.
// Validate the HTTPS Origin independently when both browser headers exist.
func AdminMutationGuard(c *gin.Context) {
	switch c.Request.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		c.Next()
		return
	}
	if !adminBrowserOrigin(c.Request, true) {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.Next()
}

func adminBrowserOrigin(r *http.Request, requireEvidence bool) bool {
	sites, origins := r.Header.Values("Sec-Fetch-Site"), r.Header.Values("Origin")
	if len(sites) > 1 || len(origins) > 1 {
		return false
	}
	if len(sites) == 1 && sites[0] != "same-origin" && (requireEvidence || sites[0] != "none") {
		return false
	}
	if len(origins) == 1 {
		origin, err := url.Parse(origins[0])
		host := &url.URL{Scheme: "https", Host: r.Host}
		return err == nil && origin.EscapedPath() == "" && origin.RawQuery == "" && !origin.ForceQuery &&
			origin.Fragment == "" && sameOrigin(host, origin)
	}
	return !requireEvidence || len(sites) == 1
}
