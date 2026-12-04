package winget

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const searchPageSize = 50

type searchMatch struct {
	KeyWord   string
	MatchType string
}

type packageMatch struct {
	PackageMatchField string
	RequestMatch      searchMatch
}

type searchRequest struct {
	Query             *searchMatch
	Inclusions        []packageMatch
	Filters           []packageMatch
	MaximumResults    int
	FetchAllManifests bool
}

type searchVersion struct {
	PackageVersion               string
	Channel                      string   `json:",omitempty"`
	ProductCodes                 []string `json:",omitempty"`
	PackageFamilyNames           []string `json:",omitempty"`
	UpgradeCodes                 []string `json:",omitempty"`
	AppsAndFeaturesEntryVersions []string `json:",omitempty"`
}

type searchPackage struct {
	PackageIdentifier string
	PackageName       string
	Publisher         string
	Versions          []searchVersion
}

type searchPage struct {
	Data              []searchPackage
	ContinuationToken string `json:",omitempty"`
}

var knownFields = []string{
	"PackageIdentifier", "PackageName", "Publisher", "Moniker", "Tag", "Command",
	"HasInstallerType", "ProductCode", "PackageFamilyName", "UpgradeCode",
	"NormalizedPackageNameAndPublisher", "Market",
}

func (m searchMatch) valid() bool {
	if m.KeyWord == "" || utf8.RuneCountInString(m.KeyWord) > 255 {
		return false
	}
	// These are the four match types implemented by Microsoft's reference source.
	switch m.MatchType {
	case "Exact", "CaseInsensitive", "StartsWith", "Substring":
		return true
	}
	return false
}

func (r *searchRequest) valid() bool {
	if r.MaximumResults < 0 || len(r.Inclusions)+len(r.Filters) > 256 {
		return false
	}
	if r.Query != nil && !r.Query.valid() {
		return false
	}
	for _, group := range [][]packageMatch{r.Inclusions, r.Filters} {
		for _, match := range group {
			if !slices.Contains(knownFields, match.PackageMatchField) || !match.RequestMatch.valid() {
				return false
			}
		}
	}
	return r.Query != nil || len(r.Inclusions)+len(r.Filters) > 0 || r.FetchAllManifests
}

func (m searchMatch) matches(value string) bool {
	switch m.MatchType {
	case "Exact":
		return value == m.KeyWord
	case "CaseInsensitive":
		return strings.EqualFold(value, m.KeyWord)
	case "StartsWith":
		return strings.HasPrefix(strings.ToLower(value), strings.ToLower(m.KeyWord))
	case "Substring":
		return strings.Contains(strings.ToLower(value), strings.ToLower(m.KeyWord))
	}
	return false
}

func (m searchMatch) matchesAny(values []string) bool {
	return slices.ContainsFunc(values, m.matches)
}

func matchesField(p *PackageSummary, field string, m searchMatch) bool {
	switch field {
	case "PackageIdentifier":
		return m.matches(p.ID)
	case "PackageName":
		return m.matches(p.Name) || m.matchesAny(p.Names)
	case "Publisher":
		return m.matches(p.Publisher) || m.matchesAny(p.Publishers)
	case "Moniker":
		return m.matches(p.Moniker)
	case "Tag":
		return m.matchesAny(p.Tags)
	case "Command":
		return m.matchesAny(p.Commands)
	case "HasInstallerType":
		return m.matchesAny(p.InstallerTypes)
	case "PackageFamilyName", "ProductCode", "UpgradeCode":
		// The installed-source correlation request sends case-folded IDs with
		// match type Exact. Codes/PFNs on the manifests retain upstream casing.
		if m.MatchType == "Exact" {
			m.MatchType = "CaseInsensitive"
		}
		for i := range p.Versions {
			v := &p.Versions[i]
			var values []string
			switch field {
			case "PackageFamilyName":
				values = v.PackageFamilyNames
			case "ProductCode":
				values = v.ProductCodes
			case "UpgradeCode":
				values = v.UpgradeCodes
			}
			if m.matchesAny(values) {
				return true
			}
		}
	}
	// The REST wire format drops the publisher of a normalized name/publisher
	// pair. An unqualified ARP name cannot establish this composite match.
	return false
}

var queryFields = []string{"PackageIdentifier", "PackageName", "Moniker", "Command", "Tag", "Publisher"}

func (r searchRequest) matches(p *PackageSummary) bool {
	for _, f := range r.Filters {
		if !matchesField(p, f.PackageMatchField, f.RequestMatch) {
			return false
		}
	}
	if r.Query != nil {
		for _, field := range queryFields {
			if matchesField(p, field, *r.Query) {
				return true
			}
		}
	}
	for _, inclusion := range r.Inclusions {
		if matchesField(p, inclusion.PackageMatchField, inclusion.RequestMatch) {
			return true
		}
	}
	return r.Query == nil && len(r.Inclusions) == 0
}

var errInvalidCursor = errors.New("invalid search continuation token")

func searchCatalog(ctx context.Context, s *Snapshot, request searchRequest, token string) (searchPage, error) {
	// Bind offsets to the immutable snapshot and request. A synchronization
	// between pages must not silently duplicate or skip packages.
	body, err := json.Marshal(request)
	if err != nil {
		return searchPage{}, err
	}
	digest := sha256.Sum256(append(body, s.Commit...))
	fingerprint := hex.EncodeToString(digest[:12])
	start, returned := 0, 0
	if token != "" {
		parts := strings.SplitN(token, ".", 3)
		if len(parts) != 3 || parts[0] != fingerprint {
			return searchPage{}, errInvalidCursor
		}
		var offsetErr, countErr error
		start, offsetErr = strconv.Atoi(parts[1])
		returned, countErr = strconv.Atoi(parts[2])
		if offsetErr != nil || countErr != nil || start <= 0 || start >= len(s.Packages) || returned <= 0 || returned > start ||
			(request.MaximumResults > 0 && returned >= request.MaximumResults) {
			return searchPage{}, errInvalidCursor
		}
	}
	var page searchPage
	for i := start; i < len(s.Packages); i++ {
		if i%64 == 0 && ctx.Err() != nil {
			return searchPage{}, ctx.Err()
		}
		pkg := &s.Packages[i]
		if !request.matches(pkg) {
			continue
		}
		if len(page.Data) == searchPageSize {
			page.ContinuationToken = fingerprint + "." + strconv.Itoa(i) + "." + strconv.Itoa(returned)
			break
		}
		hit := searchPackage{PackageIdentifier: pkg.ID, PackageName: pkg.Name, Publisher: pkg.Publisher, Versions: make([]searchVersion, len(pkg.Versions))}
		for j := range pkg.Versions {
			v := &pkg.Versions[j]
			hit.Versions[j] = searchVersion{
				PackageVersion: v.Version, Channel: v.Channel, ProductCodes: v.ProductCodes,
				PackageFamilyNames: v.PackageFamilyNames, UpgradeCodes: v.UpgradeCodes, AppsAndFeaturesEntryVersions: v.ARPVersions,
			}
		}
		page.Data = append(page.Data, hit)
		returned++
		if returned == request.MaximumResults {
			break
		}
	}
	return page, nil
}
