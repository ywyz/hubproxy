package winget

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
)

const sourceIdentifier = "HubProxy.WinGet.Community"

// WinGet negotiates the highest common contract at /information. The later
// contracts add manifest fields and installer types to the same read API.
var restContracts = []string{"1.10.0", "1.12.0", "1.28.0"}

// Do not advertise the normalized name/publisher inclusion as unsupported.
// WinGet 1.29 removes it before serialization and can turn an installed-only
// correlation with no remaining keys into a FetchAllManifests request.
var unsupportedMatchFields = []string{"Market"}

func Register(group *gin.RouterGroup, cat *Catalog, rewrite func(string) string) {
	RegisterWithInstallerHash(group, cat, func(raw, _ string) string { return rewrite(raw) })
}

func RegisterWithInstallerHash(group *gin.RouterGroup, cat *Catalog, rewrite func(raw, sha string) string) {
	group.GET("/status", func(c *gin.Context) { c.JSON(http.StatusOK, cat.Status()) })
	group.GET("/information", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"Data": gin.H{
			"SourceIdentifier": sourceIdentifier, "ServerSupportedVersions": restContracts,
			"UnsupportedPackageMatchFields": unsupportedMatchFields,
			"UnsupportedQueryParameters":    []string{"Market"},
		}})
	})
	api := group.Group("", func(c *gin.Context) {
		if version := c.GetHeader("Version"); version != "" && !slices.Contains(restContracts, version) {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"code": "UnsupportedVersion", "message": "Negotiate a supported contract at /information."})
		}
	})
	api.POST("/manifestSearch", func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
		var request searchRequest
		decoder := json.NewDecoder(c.Request.Body)
		if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF || !request.valid() {
			c.JSON(http.StatusBadRequest, gin.H{"code": "InvalidSearch", "message": "Invalid manifest search request."})
			return
		}
		var response searchPage
		err := cat.View(func(snapshot *Snapshot) error {
			var err error
			response, err = searchCatalog(c.Request.Context(), snapshot, request, c.GetHeader("ContinuationToken"))
			return err
		})
		if errors.Is(err, errInvalidCursor) {
			c.JSON(http.StatusBadRequest, gin.H{"code": "InvalidContinuationToken", "message": "Restart the search with the current snapshot."})
			return
		}
		if catalogError(c, err) {
			return
		}
		if len(response.Data) == 0 {
			c.Status(http.StatusNoContent)
			return
		}
		c.JSON(http.StatusOK, response)
	})
	api.GET("/packageManifests/:id", func(c *gin.Context) {
		// Query parameter names are case insensitive in the reference service.
		var version, channel string
		for key, values := range c.Request.URL.Query() {
			switch strings.ToLower(key) {
			case "version":
				version = values[0]
			case "channel":
				channel = values[0]
			case "market":
				c.JSON(http.StatusOK, gin.H{"UnsupportedQueryParameters": []string{"Market"}})
				return
			}
		}
		var response bytes.Buffer
		err := cat.View(func(snapshot *Snapshot) error {
			return packageManifest(c.Request.Context(), snapshot, c.Param("id"), version, channel, rewrite, &response)
		})
		if errors.Is(err, errManifestNotFound) {
			// WinGet recognizes this exact 404 shape as an empty search result.
			c.JSON(http.StatusNotFound, gin.H{"code": "NotFound", "message": "No matching package manifest."})
			return
		}
		if !catalogError(c, err) {
			c.Data(http.StatusOK, "application/json; charset=utf-8", response.Bytes())
		}
	})
}

func catalogError(c *gin.Context, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrNotReady) {
		c.Header("Retry-After", "60")
		c.JSON(http.StatusServiceUnavailable, gin.H{"code": "CatalogNotReady", "message": "The first snapshot is pending. See /winget/status."})
	} else {
		_ = c.Error(err)
		c.JSON(http.StatusInternalServerError, gin.H{"code": "CatalogReadError", "message": "Cannot read the active catalog."})
	}
	return true
}

var errManifestNotFound = errors.New("no matching package manifest")

func packageManifest(ctx context.Context, snapshot *Snapshot, id, version, channel string, rewrite func(raw, sha string) string, out *bytes.Buffer) error {
	pkg := snapshot.Package(id)
	if pkg == nil {
		return errManifestNotFound
	}
	// The client reads all versions in one GET and does not follow a manifest
	// continuation token. Encode each version separately to bound working memory.
	idJSON, err := json.Marshal(pkg.ID)
	if err != nil {
		return err
	}
	out.WriteString(`{"Data":{"PackageIdentifier":`)
	out.Write(idJSON)
	out.WriteString(`,"Versions":[`)
	count := 0
	encoder := json.NewEncoder(out)
	for i := range pkg.Versions {
		v := &pkg.Versions[i]
		if version != "" && !strings.EqualFold(v.Version, version) || channel != "" && !strings.EqualFold(v.Channel, channel) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		manifest, err := snapshot.Manifest(pkg.ID, v.Version)
		if err != nil {
			return err
		}
		installers, ok := manifest["Installers"].([]any)
		if !ok || len(installers) == 0 {
			return errors.New("invalid installers in snapshot")
		}
		for _, item := range installers {
			installer, ok := item.(map[string]any)
			if !ok {
				return errors.New("invalid installer in snapshot")
			}
			if url, ok := installer["InstallerUrl"].(string); ok {
				installer["InstallerUrl"] = rewrite(url, str(installer, "InstallerSha256"))
			}
		}
		if count > 0 {
			out.WriteByte(',')
		}
		if err := encoder.Encode(manifest); err != nil {
			return err
		}
		count++
	}
	if count == 0 {
		return errManifestNotFound
	}
	out.WriteString("]}}")
	return nil
}
