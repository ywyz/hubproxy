package winget

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

type VersionSummary struct {
	Version            string   `json:"version"`
	Channel            string   `json:"channel,omitempty"`
	ProductCodes       []string `json:"productCodes,omitempty"`
	PackageFamilyNames []string `json:"packageFamilyNames,omitempty"`
	UpgradeCodes       []string `json:"upgradeCodes,omitempty"`
	ARPVersions        []string `json:"arpVersions,omitempty"`
	Offset             int64    `json:"offset"`
	Length             int64    `json:"length"`
}

type PackageSummary struct {
	ID             string           `json:"id"`
	Name           string           `json:"name"`
	Publisher      string           `json:"publisher,omitempty"`
	Moniker        string           `json:"moniker,omitempty"`
	Tags           []string         `json:"tags,omitempty"`
	Commands       []string         `json:"commands,omitempty"`
	Names          []string         `json:"names,omitempty"`
	Publishers     []string         `json:"publishers,omitempty"`
	InstallerTypes []string         `json:"installerTypes,omitempty"`
	Versions       []VersionSummary `json:"-"`
}

type indexRow struct {
	PackageSummary
	VersionSummary
}

type snapshotInfo struct {
	Format   int       `json:"format"`
	Commit   string    `json:"commit"`
	Versions int       `json:"versions"`
	Size     int64     `json:"manifestBytes"`
	SHA256   string    `json:"manifestSHA256"`
	Created  time.Time `json:"created"`
}

type Snapshot struct {
	snapshotInfo
	Packages []PackageSummary
	file     *os.File
}

func (s *Snapshot) Package(id string) *PackageSummary {
	id = strings.ToLower(id)
	i, found := slices.BinarySearchFunc(s.Packages, id, func(p PackageSummary, id string) int {
		return strings.Compare(strings.ToLower(p.ID), id)
	})
	if !found {
		return nil
	}
	return &s.Packages[i]
}

func (s *Snapshot) Manifest(id, version string) (map[string]any, error) {
	p := s.Package(id)
	if p == nil {
		return nil, os.ErrNotExist
	}
	for _, v := range p.Versions {
		if !strings.EqualFold(v.Version, version) {
			continue
		}
		reader, err := gzip.NewReader(io.NewSectionReader(s.file, v.Offset, v.Length))
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		data, err := io.ReadAll(reader)
		if err != nil {
			return nil, err
		}
		var manifest map[string]any
		err = json.Unmarshal(data, &manifest)
		return manifest, err
	}
	return nil, os.ErrNotExist
}

// Community versions use WinGet's dot-delimited numeric part plus an optional
// case-folded suffix. A release sorts after a suffixed prerelease of the same part.
func compareVersion(a, b string) int {
	rank := func(s string) int {
		switch strings.ToLower(s) {
		case "latest":
			return 2
		case "unknown":
			return 0
		}
		return 1
	}
	if ra, rb := rank(a), rank(b); ra != rb {
		return ra - rb
	}
	trimPrefix := func(s string) string {
		s = strings.TrimSpace(s)
		i := strings.IndexAny(s, "0123456789")
		if dot := strings.IndexByte(s, '.'); i >= 0 && (dot < 0 || i < dot) {
			return s[i:]
		}
		return s
	}
	part := func(s string) (uint64, string) {
		s = strings.TrimSpace(s)
		i := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == 0 {
			return 0, strings.ToLower(s)
		}
		n, err := strconv.ParseUint(s[:i], 10, 64)
		if err != nil {
			return 0, strings.ToLower(s)
		}
		return n, strings.ToLower(s[i:])
	}
	a, b = trimPrefix(a), trimPrefix(b)
	for a != "" || b != "" {
		var x, y string
		x, a, _ = strings.Cut(a, ".")
		y, b, _ = strings.Cut(b, ".")
		na, sa := part(x)
		nb, sb := part(y)
		switch {
		case na < nb:
			return -1
		case na > nb:
			return 1
		case sa == sb:
			continue
		case sa == "":
			return 1
		case sb == "":
			return -1
		default:
			return strings.Compare(sa, sb)
		}
	}
	return 0
}

type countWriter struct {
	w io.Writer
	n int64
}

func (w *countWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	w.n += int64(n)
	return n, err
}

func buildSnapshot(ctx context.Context, dir, commit string, archive io.Reader, progress func(int)) error {
	archiveGzip, err := gzip.NewReader(archive)
	if err != nil {
		return err
	}
	defer archiveGzip.Close()
	tr := tar.NewReader(archiveGzip)
	bin, err := os.Create(filepath.Join(dir, "manifest.bin"))
	if err != nil {
		return err
	}
	defer bin.Close()
	idx, err := os.Create(filepath.Join(dir, "index.jsonl.gz"))
	if err != nil {
		return err
	}
	defer idx.Close()
	buffer := bufio.NewWriterSize(bin, 256<<10)
	digest := sha256.New()
	counter := &countWriter{w: io.MultiWriter(buffer, digest)}
	recordZip, _ := gzip.NewWriterLevel(counter, gzip.BestSpeed)
	indexZip := gzip.NewWriter(idx)
	index := json.NewEncoder(indexZip)
	var currentDir string
	var docs []map[string]any
	var count int
	flush := func() error {
		if len(docs) == 0 {
			return nil
		}
		row, manifest, err := assemble(docs)
		if err != nil {
			return fmt.Errorf("%s: %w", currentDir, err)
		}
		row.Offset = counter.n
		recordZip.Reset(counter)
		if err = json.NewEncoder(recordZip).Encode(manifest); err != nil {
			return err
		}
		if err = recordZip.Close(); err != nil {
			return err
		}
		row.Length = counter.n - row.Offset
		if err = index.Encode(row); err != nil {
			return err
		}
		docs = nil
		count++
		if count%1000 == 0 {
			progress(count)
		}
		return nil
	}
	prefix := "winget-pkgs-" + commit + "/manifests/"
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg || !strings.HasPrefix(h.Name, prefix) {
			continue
		}
		ext := strings.ToLower(path.Ext(h.Name))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		d := path.Dir(h.Name)
		if d != currentDir {
			if err := flush(); err != nil {
				return err
			}
			currentDir = d
		}
		if h.Size > 32<<20 {
			return fmt.Errorf("%s: manifest exceeds 32 MiB", h.Name)
		}
		doc, err := decodeManifest(tr)
		if err != nil {
			return fmt.Errorf("%s: %w", h.Name, err)
		}
		docs = append(docs, doc)
	}
	// tar ends before its enclosing gzip stream. Read the trailer to verify CRC
	// and catch a disconnect even when all tar members have already arrived.
	if _, err = io.Copy(io.Discard, archiveGzip); err != nil {
		return err
	}
	if err = flush(); err != nil {
		return err
	}
	if count == 0 {
		return fmt.Errorf("archive contained no versions under %s", prefix)
	}
	if err = indexZip.Close(); err != nil {
		return err
	}
	if err = buffer.Flush(); err != nil {
		return err
	}
	if err = bin.Sync(); err != nil {
		return err
	}
	if err = idx.Sync(); err != nil {
		return err
	}
	meta := snapshotInfo{Format: 1, Commit: commit, Versions: count, Size: counter.n, SHA256: hex.EncodeToString(digest.Sum(nil)), Created: time.Now().UTC()}
	return writeJSON(filepath.Join(dir, "metadata.json"), meta)
}

func loadSnapshot(dir, commit string) (result *Snapshot, err error) {
	var info snapshotInfo
	meta, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(meta, &info); err != nil {
		return nil, err
	}
	if info.Format != 1 || info.Commit != commit || info.Versions < 1 || info.Created.IsZero() {
		return nil, fmt.Errorf("invalid snapshot metadata")
	}
	file, err := os.Open(filepath.Join(dir, "manifest.bin"))
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			file.Close()
		}
	}()
	digest := sha256.New()
	n, err := io.Copy(digest, file)
	if err != nil {
		return nil, err
	}
	if n != info.Size || hex.EncodeToString(digest.Sum(nil)) != info.SHA256 {
		return nil, fmt.Errorf("manifest file failed integrity check")
	}
	idx, err := os.Open(filepath.Join(dir, "index.jsonl.gz"))
	if err != nil {
		return nil, err
	}
	defer idx.Close()
	gz, err := gzip.NewReader(idx)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	dec := json.NewDecoder(gz)
	s := &Snapshot{snapshotInfo: info, file: file}
	byID := map[string]int{}
	bestVersion := map[string]string{}
	var offset int64
	var count int
	for {
		var row indexRow
		err := dec.Decode(&row)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if row.ID == "" || row.Version == "" || row.Offset != offset || row.Length <= 0 || row.Length > n-offset {
			return nil, fmt.Errorf("invalid index row at offset %d", offset)
		}
		offset += row.Length
		count++
		key := strings.ToLower(row.ID)
		i, ok := byID[key]
		if !ok {
			i = len(s.Packages)
			byID[key] = i
			s.Packages = append(s.Packages, row.PackageSummary)
			bestVersion[key] = row.Version
		} else {
			p := &s.Packages[i]
			if compareVersion(row.Version, bestVersion[key]) > 0 {
				p.Name, p.Publisher, p.Moniker = row.Name, row.Publisher, row.Moniker
				bestVersion[key] = row.Version
			}
			p.Names = extendStrings(p.Names, row.Names)
			p.Publishers = extendStrings(p.Publishers, row.Publishers)
			p.Tags = extendStrings(p.Tags, row.Tags)
			p.Commands = extendStrings(p.Commands, row.Commands)
			p.InstallerTypes = extendStrings(p.InstallerTypes, row.InstallerTypes)
		}
		s.Packages[i].Versions = append(s.Packages[i].Versions, row.VersionSummary)
	}
	if count != info.Versions || offset != n {
		return nil, fmt.Errorf("incomplete index: %d/%d versions", count, info.Versions)
	}
	for i := range s.Packages {
		p := &s.Packages[i]
		sort.SliceStable(p.Versions, func(i, j int) bool { return compareVersion(p.Versions[i].Version, p.Versions[j].Version) > 0 })
		seen := make(map[string]bool, len(p.Versions))
		for _, v := range p.Versions {
			key := strings.ToLower(v.Version)
			if seen[key] {
				return nil, fmt.Errorf("duplicate package version %s %s", p.ID, v.Version)
			}
			seen[key] = true
		}
	}
	sort.Slice(s.Packages, func(i, j int) bool { return strings.ToLower(s.Packages[i].ID) < strings.ToLower(s.Packages[j].ID) })
	return s, nil
}
