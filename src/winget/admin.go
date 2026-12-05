package winget

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
)

var errInvalidSelection = errors.New("choose only eligible installers from the current manifest")

type adminHit struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type adminInstaller struct {
	installerTarget
	Key          string `json:"key"`
	Architecture string `json:"architecture"`
	Locale       string `json:"locale"`
	Scope        string `json:"scope"`
	Type         string `json:"type"`
	Selected     bool   `json:"selected"`  // explicit choice on this package/version
	Effective    bool   `json:"effective"` // shared selection across any package/version
	Eligible     bool   `json:"eligible"`
}

type adminPackage struct {
	adminHit
	Versions   []string         `json:"versions"`
	Version    string           `json:"version"`
	Revision   string           `json:"revision"`
	Installers []adminInstaller `json:"installers"`
}

type selectionEdit struct {
	ID       string   `json:"id"`
	Version  string   `json:"version"`
	Revision string   `json:"revision"`
	Keys     []string `json:"keys"`
}

type selectionSummary struct {
	adminHit
	Version  string `json:"version"`
	Count    int    `json:"count"`
	Revision string `json:"revision"`
}

func readAdminPackage(s *Snapshot, id, version string, eligible func(string) bool) (adminPackage, error) {
	var result adminPackage
	p := s.Package(id)
	if p == nil || len(p.Versions) == 0 {
		return result, errSelectionNotFound
	}
	result.adminHit = adminHit{ID: p.ID, Name: p.Name}
	if version == "" {
		version = p.Versions[0].Version
	}
	result.Versions = make([]string, 0, len(p.Versions))
	for _, v := range p.Versions {
		result.Versions = append(result.Versions, v.Version)
		if strings.EqualFold(v.Version, version) {
			result.Version = v.Version
		}
	}
	if result.Version == "" {
		return result, errSelectionNotFound
	}
	manifest, err := s.Manifest(p.ID, result.Version)
	if err != nil {
		return result, err
	}
	rows, err := objects(manifest["Installers"])
	if err != nil {
		return result, err
	}
	result.Installers = make([]adminInstaller, 0, len(rows))
	for _, row := range rows {
		target := installerTarget{URL: str(row, "InstallerUrl"), SHA256: str(row, "InstallerSha256")}
		result.Installers = append(result.Installers, adminInstaller{
			installerTarget: target, Key: target.key(), Architecture: str(row, "Architecture"),
			Locale: str(row, "InstallerLocale"), Scope: str(row, "Scope"), Type: str(row, "InstallerType"),
			Eligible: target.URL != "" && validInstallerHash(target.SHA256) && eligible != nil && eligible(target.URL),
		})
	}
	return result, nil
}

// describe is called with the store locked, so all rows and the revision come
// from the same state. Mirrored URLs shared by architectures have the same key.
func (s *Selections) describe(commit string, p *adminPackage) {
	i := s.recordIndex(p.ID, p.Version)
	selected := map[string]bool{}
	if i >= 0 {
		for _, target := range s.state.Packages[i].Targets {
			selected[target.key()] = true
		}
	}
	for i := range p.Installers {
		row := &p.Installers[i]
		row.Selected = selected[row.Key]
		row.Effective = s.byURL[row.URL][strings.ToLower(row.SHA256)]
	}
	p.Revision = s.revision(commit, p.ID, p.Version)
}

func (p *adminPackage) choice(keys []string) (selectedVersion, error) {
	wanted := make(map[string]bool, len(keys))
	for _, key := range keys {
		wanted[key] = true
	}
	r := selectedVersion{ID: p.ID, Name: p.Name, Version: p.Version}
	for _, row := range p.Installers {
		if !wanted[row.Key] {
			continue
		}
		if !row.Eligible {
			return r, errInvalidSelection
		}
		target := row.installerTarget
		target.SHA256 = strings.ToLower(target.SHA256)
		r.Targets = append(r.Targets, target)
		delete(wanted, row.Key)
	}
	if len(wanted) != 0 {
		return r, errInvalidSelection
	}
	return r, nil
}

func adminError(c *gin.Context, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, ErrNotReady):
		return catalogError(c, err)
	case errors.Is(err, errSelectionsUnavailable):
		c.JSON(http.StatusServiceUnavailable, gin.H{"code": "SelectionsUnavailable", "message": "Installer selections are unavailable."})
	case errors.Is(err, errSelectionDurability):
		_ = c.Error(err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"code": "SelectionDurabilityUnconfirmed", "message": "The change is active, but persistence could not be confirmed. Reload the selection and check the server storage."})
	case errors.Is(err, errSelectionConflict):
		c.JSON(http.StatusConflict, gin.H{"code": "RevisionChanged", "message": "The catalog or selections changed. Reload before saving."})
	case errors.Is(err, errSelectionNotFound):
		c.JSON(http.StatusNotFound, gin.H{"code": "NotFound", "message": "Package, version or saved selection not found."})
	case errors.Is(err, errInvalidSelection):
		c.JSON(http.StatusBadRequest, gin.H{"code": "InvalidSelection", "message": err.Error()})
	default:
		_ = c.Error(err)
		c.JSON(http.StatusInternalServerError, gin.H{"code": "SelectionError", "message": "Could not read or save the installer selections."})
	}
	return true
}

func validID(v string) bool { return strings.TrimSpace(v) != "" && len(v) <= 1024 }

// RegisterAdmin expects the supplied group to enforce admin authentication and
// cross-origin protections. The client sends opaque keys, never target URLs.
func RegisterAdmin(group *gin.RouterGroup, catalog *Catalog, selections *Selections, eligible func(string) bool) {
	api := group.Group("", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		if selections == nil || catalog == nil {
			adminError(c, errSelectionsUnavailable)
			c.Abort()
			return
		}
	})
	api.GET("/search", func(c *gin.Context) {
		query := strings.TrimSpace(c.Query("q"))
		if !utf8.ValidString(query) || utf8.RuneCountInString(query) > 255 {
			c.JSON(http.StatusBadRequest, gin.H{"message": "Search text must be at most 255 characters."})
			return
		}
		hits := []adminHit{}
		err := catalog.View(func(s *Snapshot) error {
			if query == "" {
				return nil
			}
			exact := s.Package(query)
			if exact != nil {
				hits = append(hits, adminHit{ID: exact.ID, Name: exact.Name})
			}
			req := searchRequest{Query: &searchMatch{KeyWord: query, MatchType: "Substring"}}
			for i := range s.Packages {
				if i%64 == 0 && c.Request.Context().Err() != nil {
					return c.Request.Context().Err()
				}
				p := &s.Packages[i]
				if p != exact && req.matches(p) {
					hits = append(hits, adminHit{ID: p.ID, Name: p.Name})
					if len(hits) == searchPageSize {
						break
					}
				}
			}
			return nil
		})
		if !adminError(c, err) {
			c.JSON(http.StatusOK, gin.H{"packages": hits})
		}
	})
	api.GET("/package", func(c *gin.Context) {
		id := c.Query("id")
		if !validID(id) {
			c.JSON(http.StatusBadRequest, gin.H{"message": "Package ID is required."})
			return
		}
		var p adminPackage
		err := catalog.View(func(s *Snapshot) error {
			var err error
			p, err = readAdminPackage(s, id, c.Query("version"), eligible)
			if err != nil {
				return err
			}
			selections.mu.RLock()
			defer selections.mu.RUnlock()
			selections.describe(s.Commit, &p)
			return nil
		})
		if !adminError(c, err) {
			c.JSON(http.StatusOK, p)
		}
	})
	api.PUT("/package", func(c *gin.Context) {
		var edit selectionEdit
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<20)
		dec := json.NewDecoder(c.Request.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&edit); err != nil || dec.Decode(new(any)) != io.EOF || !validID(edit.ID) || !validID(edit.Version) || edit.Revision == "" || edit.Keys == nil {
			c.JSON(http.StatusBadRequest, gin.H{"message": "Provide id, version, revision and a keys array."})
			return
		}
		var p adminPackage
		err := catalog.View(func(s *Snapshot) error {
			selections.mu.RLock()
			stale := edit.Revision != selections.revision(s.Commit, edit.ID, edit.Version)
			selections.mu.RUnlock()
			if stale {
				return errSelectionConflict
			}
			var err error
			p, err = readAdminPackage(s, edit.ID, edit.Version, eligible)
			if err != nil {
				return err
			}
			record, err := p.choice(edit.Keys)
			if err != nil {
				return err
			}
			selections.mu.Lock()
			defer selections.mu.Unlock()
			if err = selections.replace(s.Commit, edit.Revision, record, false); err != nil {
				return err
			}
			selections.describe(s.Commit, &p)
			return nil
		})
		if !adminError(c, err) {
			c.JSON(http.StatusOK, p)
		}
	})
	api.GET("/selections", func(c *gin.Context) {
		catalog.mu.RLock()
		commit := catalog.status.Commit
		selections.mu.RLock()
		rows := make([]selectionSummary, 0, len(selections.state.Packages))
		for _, r := range selections.state.Packages {
			rows = append(rows, selectionSummary{adminHit: adminHit{ID: r.ID, Name: r.Name}, Version: r.Version,
				Count: len(r.Targets), Revision: selections.revision(commit, r.ID, r.Version)})
		}
		selections.mu.RUnlock()
		catalog.mu.RUnlock()
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].ID == rows[j].ID {
				return compareVersion(rows[i].Version, rows[j].Version) > 0
			}
			return strings.ToLower(rows[i].ID) < strings.ToLower(rows[j].ID)
		})
		c.JSON(http.StatusOK, gin.H{"packages": rows})
	})
	api.DELETE("/package", func(c *gin.Context) {
		id, version, revision := c.Query("id"), c.Query("version"), c.Query("revision")
		if !validID(id) || !validID(version) || revision == "" {
			c.JSON(http.StatusBadRequest, gin.H{"message": "Package ID, version and revision are required."})
			return
		}
		catalog.mu.RLock()
		selections.mu.Lock()
		err := selections.replace(catalog.status.Commit, revision, selectedVersion{ID: id, Version: version}, true)
		selections.mu.Unlock()
		catalog.mu.RUnlock()
		if !adminError(c, err) {
			c.Status(http.StatusNoContent)
		}
	})
}
