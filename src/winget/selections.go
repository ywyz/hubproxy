package winget

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const selectionsFile = "installer-selections.json"

var errSelectionConflict = errors.New("selection revision changed")
var errSelectionDurability = errors.New("installer selections changed but crash durability is unconfirmed")
var errSelectionsUnavailable = errors.New("installer selections are unavailable")
var errSelectionNotFound = errors.New("package, version or saved selection not found")

type installerTarget struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

func (t installerTarget) key() string {
	return fingerprint(t.URL, strings.ToLower(t.SHA256))
}

func validInstallerHash(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func fingerprint(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		h.Write([]byte(strconv.Itoa(len(part)) + ":"))
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

type selectedVersion struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Version string            `json:"version"`
	Targets []installerTarget `json:"installers"`
}

// The revision advances even when the final record is removed. This also
// detects an intervening edit/delete when a client previously read an empty set.
type selectionState struct {
	Format   int               `json:"format"`
	Revision uint64            `json:"revision"`
	Packages []selectedVersion `json:"packages"`
}

type Selections struct {
	mu         sync.RWMutex
	path       string
	lock       *os.File
	state      selectionState
	byURL      map[string]map[string]bool
	syncParent func(string) error
}

func OpenSelections(dir string) (_ *Selections, err error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "installer-selections.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			lock.Close()
		}
	}()
	if err := lockCatalogFile(lock); err != nil {
		return nil, fmt.Errorf("locking WinGet installer selections: %w", err)
	}
	s := &Selections{path: filepath.Join(dir, selectionsFile), lock: lock, syncParent: syncDir}
	b, err := os.ReadFile(s.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(b, &s.state); err != nil {
			return nil, err
		}
		if s.state.Format != 1 {
			return nil, fmt.Errorf("unsupported WinGet selection format %d", s.state.Format)
		}
		seen := make(map[[2]string]bool)
		for _, r := range s.state.Packages {
			id := [2]string{strings.ToLower(r.ID), strings.ToLower(r.Version)}
			if r.ID == "" || r.Version == "" || seen[id] || len(r.Targets) == 0 {
				return nil, fmt.Errorf("invalid saved WinGet package selection")
			}
			seen[id] = true
			targets := make(map[string]bool, len(r.Targets))
			for _, target := range r.Targets {
				if target.URL == "" || !validInstallerHash(target.SHA256) || targets[target.key()] {
					return nil, fmt.Errorf("invalid saved WinGet installer selection")
				}
				targets[target.key()] = true
			}
		}
	} else {
		s.state.Format = 1
	}
	s.buildURLIndex()
	return s, nil
}

func (s *Selections) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil
	}
	err := s.lock.Close()
	s.lock = nil
	s.byURL = nil
	return err
}

func (s *Selections) buildURLIndex() {
	index := make(map[string]map[string]bool)
	for _, r := range s.state.Packages {
		for _, t := range r.Targets {
			if index[t.URL] == nil {
				index[t.URL] = make(map[string]bool)
			}
			index[t.URL][strings.ToLower(t.SHA256)] = true
		}
	}
	s.byURL = index
}

// AllowsURL is for the byte-transfer route, which receives the original URL.
// Manifest rewriting must use AllowsInstaller so a new hash on a reused URL
// cannot inherit an old selection. Ordinary proxy ACLs still apply separately.
func (s *Selections) AllowsURL(raw string) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byURL[raw]) != 0
}

func (s *Selections) AllowsInstaller(raw, sha string) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.byURL[raw][strings.ToLower(sha)]
}

func (s *Selections) recordIndex(id, version string) int {
	return slices.IndexFunc(s.state.Packages, func(r selectedVersion) bool {
		return strings.EqualFold(r.ID, id) && strings.EqualFold(r.Version, version)
	})
}

func (s *Selections) revision(commit, id, version string) string {
	return fingerprint(commit, strings.ToLower(id), strings.ToLower(version), strconv.FormatUint(s.state.Revision, 10))
}

// The caller holds s.mu for writing. Align the live index with the published
// file even if the directory sync after publication fails.
func (s *Selections) replace(commit, revision string, record selectedVersion, deleting bool) error {
	if s.lock == nil {
		return errSelectionsUnavailable
	}
	if revision != s.revision(commit, record.ID, record.Version) {
		return errSelectionConflict
	}
	i := s.recordIndex(record.ID, record.Version)
	if deleting && i < 0 {
		return errSelectionNotFound
	}
	if i < 0 && len(record.Targets) == 0 {
		return nil
	}
	if i >= 0 && slices.Equal(s.state.Packages[i].Targets, record.Targets) {
		return nil
	}
	next := s.state
	next.Revision++
	next.Packages = slices.Clone(next.Packages)
	switch {
	case len(record.Targets) == 0:
		next.Packages = slices.Delete(next.Packages, i, i+1)
	case i < 0:
		next.Packages = append(next.Packages, record)
	default:
		next.Packages[i] = record
	}
	renamed, err := replaceJSON(s.path, next, s.syncParent)
	if !renamed {
		return err
	}
	s.state = next
	s.buildURLIndex()
	if err != nil {
		return fmt.Errorf("%w: %w", errSelectionDurability, err)
	}
	return nil
}
