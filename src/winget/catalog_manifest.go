package winget

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// YAML's inferred scalar type is not the WinGet schema type. In particular
// versions such as 3.10, numeric product codes and dates must stay strings.
func manifestValue(node *yaml.Node, key string, depth int, budget *int) (any, error) {
	*budget--
	if depth > 100 || *budget < 0 {
		return nil, fmt.Errorf("manifest exceeds YAML nesting or expansion limit")
	}
	switch node.Kind {
	case yaml.AliasNode:
		return manifestValue(node.Alias, key, depth+1, budget)
	case yaml.MappingNode:
		out := make(map[string]any, len(node.Content)/2)
		seen := make(map[string]bool)
		for i := 0; i < len(node.Content); i += 2 {
			k := node.Content[i].Value
			if seen[k] {
				return nil, fmt.Errorf("duplicate YAML key %q", k)
			}
			seen[k] = true
			value, err := manifestValue(node.Content[i+1], k, depth+1, budget)
			if err != nil {
				return nil, err
			}
			if node.Content[i].ShortTag() == "!!merge" {
				merged := []any{value}
				if list, ok := value.([]any); ok {
					merged = list
				}
				for _, v := range merged {
					m, ok := v.(map[string]any)
					if !ok {
						return nil, fmt.Errorf("invalid YAML merge")
					}
					for name, field := range m {
						if _, exists := out[name]; !exists {
							out[name] = field
						}
					}
				}
			} else if value != nil {
				out[k] = value
			}
		}
		return out, nil
	case yaml.SequenceNode:
		values := make([]any, 0, len(node.Content))
		for _, item := range node.Content {
			value, err := manifestValue(item, key, depth+1, budget)
			if err != nil {
				return nil, err
			}
			values = append(values, value)
		}
		return values, nil
	case yaml.ScalarNode:
		if node.ShortTag() == "!!null" {
			return nil, nil
		}
		switch key {
		case "InstallerSuccessCodes", "InstallerReturnCode":
			if n, err := strconv.ParseInt(node.Value, 10, 64); err == nil {
				return n, nil
			}
			return strconv.ParseInt(node.Value, 0, 64)
		case "InstallerAbortsTerminal", "InstallLocationRequired", "RequireExplicitUpgrade",
			"DisplayInstallWarnings", "DownloadCommandProhibited", "ArchiveBinariesDependOnPath":
			return strconv.ParseBool(node.Value)
		default:
			return node.Value, nil
		}
	default:
		return nil, fmt.Errorf("unsupported YAML node %d", node.Kind)
	}
}

func decodeManifest(r io.Reader) (map[string]any, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(r)
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("expected one manifest mapping")
	}
	budget := 1_000_000
	v, err := manifestValue(doc.Content[0], "", 0, &budget)
	if err != nil {
		return nil, err
	}
	if err := dec.Decode(&doc); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing YAML document")
	}
	return v.(map[string]any), nil
}

func str(m map[string]any, key string) string { s, _ := m[key].(string); return s }

func objects(v any) ([]map[string]any, error) {
	values, ok := v.([]any)
	if !ok && v != nil {
		return nil, fmt.Errorf("expected array, got %T", v)
	}
	out := make([]map[string]any, 0, len(values))
	for _, value := range values {
		m, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("expected object, got %T", value)
		}
		out = append(out, m)
	}
	return out, nil
}

func extendStrings(dst []string, v any) []string {
	switch v := v.(type) {
	case []any:
		for _, s := range v {
			dst = extendStrings(dst, s)
		}
	case string:
		if v != "" && !slices.Contains(dst, v) {
			dst = append(dst, v)
		}
	case []string:
		for _, s := range v {
			dst = extendStrings(dst, s)
		}
	}
	return dst
}

func isHeader(k string) bool {
	switch k {
	case "PackageIdentifier", "PackageVersion", "ManifestType", "ManifestVersion", "DefaultLocale", "Channel":
		return true
	}
	return false
}

func singletonLocaleKey(k string) bool {
	switch k {
	case "PackageLocale", "Publisher", "PublisherUrl", "PublisherSupportUrl", "PrivacyUrl", "Author", "PackageName",
		"PackageUrl", "License", "LicenseUrl", "Copyright", "CopyrightUrl", "ShortDescription", "Description", "Moniker",
		"Tags", "Agreements", "ReleaseNotes", "ReleaseNotesUrl", "PurchaseUrl", "InstallationNotes", "Documentations", "Icons":
		return true
	}
	return false
}

func mergeObject(base, override any) any {
	m, ok := base.(map[string]any)
	o, ok2 := override.(map[string]any)
	if !ok || !ok2 {
		return override
	}
	result := make(map[string]any, len(m)+len(o))
	for k, v := range m {
		result[k] = v
	}
	for k, v := range o {
		result[k] = v
	}
	return result
}

// ManifestYamlPopulator.cpp conditions system-reference inheritance on each
// effective installer type (including the inner type of an archive).
func effectiveInstaller(defaults, specific map[string]any) (map[string]any, error) {
	m := make(map[string]any, len(defaults)+len(specific))
	for k, v := range defaults {
		m[k] = v
	}
	for k, v := range specific {
		switch k {
		case "InstallerSwitches", "InstallationMetadata":
			m[k] = mergeObject(m[k], v)
		default:
			m[k] = v
		}
	}
	t := strings.ToLower(str(m, "InstallerType"))
	if t == "zip" {
		t = strings.ToLower(str(m, "NestedInstallerType"))
	} else {
		for _, k := range []string{"NestedInstallerFiles", "NestedInstallerType"} {
			if specific[k] == nil {
				delete(m, k)
			}
		}
	}
	switch t {
	case "exe", "inno", "msi", "nullsoft", "wix", "burn", "portable":
	default:
		for _, k := range []string{"ProductCode", "AppsAndFeaturesEntries"} {
			if specific[k] == nil {
				delete(m, k)
			}
		}
	}
	entries, err := objects(m["AppsAndFeaturesEntries"])
	if err != nil {
		return nil, err
	}
	usePFN := func(t string) bool {
		return strings.EqualFold(t, "msix") || strings.EqualFold(t, "appx") || strings.EqualFold(t, "msstore")
	}
	if !usePFN(t) && !slices.ContainsFunc(entries, func(entry map[string]any) bool { return usePFN(str(entry, "InstallerType")) }) && specific["PackageFamilyName"] == nil {
		delete(m, "PackageFamilyName")
	}
	if str(m, "Architecture") == "" || str(m, "InstallerType") == "" || (str(m, "InstallerUrl") == "" || str(m, "InstallerSha256") == "") && t != "msstore" {
		return nil, fmt.Errorf("incomplete installer")
	}
	return m, nil
}

func assemble(docs []map[string]any) (row indexRow, result map[string]any, err error) {
	var version, def, installer map[string]any
	var locales []map[string]any
	singleton := false
	for i, doc := range docs {
		id, v, t := str(doc, "PackageIdentifier"), str(doc, "PackageVersion"), str(doc, "ManifestType")
		if i == 0 {
			row.ID = id
			row.Version = v
		}
		if id == "" || v == "" || id != row.ID || v != row.Version {
			return row, nil, fmt.Errorf("inconsistent manifest identity %q %q", id, v)
		}
		switch t {
		case "singleton":
			if len(docs) != 1 {
				return row, nil, fmt.Errorf("singleton alongside other manifests")
			}
			singleton = true
			version, def, installer = doc, doc, doc
		case "version":
			if version != nil {
				return row, nil, fmt.Errorf("duplicate version manifest")
			}
			version = doc
		case "defaultLocale":
			if def != nil {
				return row, nil, fmt.Errorf("duplicate default locale")
			}
			def = doc
		case "installer":
			if installer != nil {
				return row, nil, fmt.Errorf("duplicate installer manifest")
			}
			installer = doc
		case "locale":
			locales = append(locales, doc)
		default:
			return row, nil, fmt.Errorf("unknown manifest type %q", t)
		}
	}
	if version == nil || def == nil || installer == nil || !singleton && !strings.EqualFold(str(version, "DefaultLocale"), str(def, "PackageLocale")) {
		return row, nil, fmt.Errorf("missing or inconsistent version/defaultLocale/installer")
	}
	if str(def, "PackageLocale") == "" || str(def, "PackageName") == "" {
		return row, nil, fmt.Errorf("missing default locale or package name")
	}
	localeFields := func(doc map[string]any) map[string]any {
		fields := make(map[string]any)
		for k, v := range doc {
			if !isHeader(k) && (!singleton || singletonLocaleKey(k)) {
				fields[k] = v
			}
		}
		row.Names = extendStrings(row.Names, doc["PackageName"])
		row.Publishers = extendStrings(row.Publishers, doc["Publisher"])
		row.Tags = extendStrings(row.Tags, doc["Tags"])
		return fields
	}
	row.Name, row.Publisher, row.Moniker = str(def, "PackageName"), str(def, "Publisher"), str(def, "Moniker")
	row.Channel = str(version, "Channel")
	result = map[string]any{"PackageVersion": row.Version, "DefaultLocale": localeFields(def)}
	if row.Channel != "" {
		result["Channel"] = row.Channel
	}
	if len(locales) > 0 {
		list := make([]map[string]any, 0, len(locales))
		for _, l := range locales {
			list = append(list, localeFields(l))
		}
		result["Locales"] = list
	}
	defaults := make(map[string]any)
	for k, v := range installer {
		if !isHeader(k) && k != "Installers" && (!singleton || !singletonLocaleKey(k)) {
			defaults[k] = v
		}
	}
	installers, err := objects(installer["Installers"])
	if err != nil || len(installers) == 0 {
		return row, nil, fmt.Errorf("missing installers")
	}
	for i, entry := range installers {
		m, err := effectiveInstaller(defaults, entry)
		if err != nil {
			return row, nil, err
		}
		installers[i] = m
		row.Commands = extendStrings(row.Commands, m["Commands"])
		row.InstallerTypes = extendStrings(extendStrings(row.InstallerTypes, m["InstallerType"]), m["NestedInstallerType"])
		row.ProductCodes = extendStrings(row.ProductCodes, m["ProductCode"])
		row.PackageFamilyNames = extendStrings(row.PackageFamilyNames, m["PackageFamilyName"])
		arp, _ := objects(m["AppsAndFeaturesEntries"])
		for _, a := range arp {
			row.ProductCodes = extendStrings(row.ProductCodes, a["ProductCode"])
			row.UpgradeCodes = extendStrings(row.UpgradeCodes, a["UpgradeCode"])
			row.ARPVersions = extendStrings(row.ARPVersions, a["DisplayVersion"])
			row.Names = extendStrings(row.Names, a["DisplayName"])
			row.Publishers = extendStrings(row.Publishers, a["Publisher"])
		}
	}
	result["Installers"] = installers
	return row, result, nil
}
