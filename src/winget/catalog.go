// Package winget maintains an immutable, on-disk copy of the WinGet community catalog.
package winget

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// InitialCommit pins the first import independently of the moving master ref.
const InitialCommit = "129db7751ab3a3f45e2857004cb6e9a7119eae73"

var commitPattern = regexp.MustCompile("^[0-9a-f]{40}$")
var ErrNotReady = errors.New("WinGet community catalog has no complete snapshot")

type Status struct {
	Commit           string    `json:"commit"`
	Packages         int       `json:"packages"`
	Versions         int       `json:"versions"`
	LastSuccess      time.Time `json:"lastSuccess"`
	LastError        string    `json:"lastError"`
	Syncing          bool      `json:"syncing"`
	ImportedVersions int       `json:"importedVersions"`
}

type Catalog struct {
	dir     string
	mu      sync.RWMutex
	update  sync.Mutex
	current *Snapshot
	lock    *os.File
	status  Status
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func atomicWrite(path string, b []byte) error {
	_, err := replaceFile(path, b, syncDir)
	return err
}

// renamed reports whether the new contents are already visible at path. After
// rename, a directory-sync error only leaves crash durability unconfirmed.
func replaceFile(path string, b []byte, syncParent func(string) error) (renamed bool, err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".atomic-")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return false, err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return false, err
	}
	return true, syncParent(dir)
}

func writeJSON(path string, v any) error {
	_, err := replaceJSON(path, v, syncDir)
	return err
}

func replaceJSON(path string, v any, syncParent func(string) error) (bool, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return false, err
	}
	return replaceFile(path, b, syncParent)
}

func Open(dir string) (_ *Catalog, err error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "catalog.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			lock.Close()
		}
	}()
	if err = lockCatalogFile(lock); err != nil {
		return nil, fmt.Errorf("locking WinGet catalog: %w", err)
	}
	c := &Catalog{dir: dir, lock: lock}
	pointer, err := os.ReadFile(filepath.Join(dir, "current"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		commit := strings.TrimSpace(string(pointer))
		if !commitPattern.MatchString(commit) {
			return nil, fmt.Errorf("invalid WinGet snapshot pointer")
		}
		c.current, err = loadSnapshot(filepath.Join(dir, "snap-"+commit), commit)
		if err != nil {
			return nil, err
		}
		c.status = Status{Commit: commit, Packages: len(c.current.Packages), Versions: c.current.Versions, LastSuccess: c.current.Created}
	}
	if data, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
		var last Status
		if err = json.Unmarshal(data, &last); err != nil {
			log.Printf("winget: ignoring invalid sync state: %v", err)
		} else if c.status.Commit == last.Commit {
			c.status.LastError = last.LastError
			if last.Syncing {
				c.status.LastError = "previous synchronization was interrupted"
			}
			if last.LastSuccess.After(c.status.LastSuccess) {
				c.status.LastSuccess = last.LastSuccess
			}
		}
	}
	return c, nil
}

// Start returns immediately so disk I/O and verification never delay the
// existing proxy routes. WinGet reports its own startup and retry status.
func Start(ctx context.Context, dir string, interval time.Duration) *Catalog {
	c := &Catalog{dir: dir, status: Status{Syncing: true}}
	go func() {
		for ctx.Err() == nil {
			loaded, err := Open(dir)
			if err == nil {
				c.mu.Lock()
				c.current, c.status, c.lock = loaded.current, loaded.status, loaded.lock
				c.mu.Unlock()
				c.Run(ctx, interval)
				c.Close()
				return
			}
			c.mu.Lock()
			c.status.Syncing = false
			c.status.LastError = err.Error()
			c.mu.Unlock()
			log.Printf("winget: opening catalog: %v", err)
			timer := time.NewTimer(time.Minute)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
	return c
}

func (c *Catalog) Status() Status {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.status
}

func (c *Catalog) View(fn func(*Snapshot) error) error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.current == nil {
		return ErrNotReady
	}
	return fn(c.current)
}

func (c *Catalog) Close() error {
	c.update.Lock()
	defer c.update.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	var err error
	if c.current != nil {
		err = c.current.file.Close()
		c.current = nil
	}
	if c.lock != nil {
		err = errors.Join(err, c.lock.Close())
		c.lock = nil
	}
	return err
}

// Catalog writers are serialized. Persist only operation boundaries, not per-file progress.
func (c *Catalog) updating(fn func() error) error {
	c.update.Lock()
	defer c.update.Unlock()
	c.mu.Lock()
	if c.lock == nil {
		c.mu.Unlock()
		return fmt.Errorf("WinGet catalog is not open")
	}
	c.status.Syncing = true
	c.status.ImportedVersions = 0
	state := c.status
	c.mu.Unlock()
	c.saveState(state)
	err := fn()
	c.mu.Lock()
	c.status.Syncing = false
	if err != nil {
		c.status.LastError = err.Error()
	} else {
		c.status.LastError = ""
		c.status.LastSuccess = time.Now().UTC()
	}
	state = c.status
	c.mu.Unlock()
	c.saveState(state)
	return err
}

func (c *Catalog) saveState(s Status) {
	if err := writeJSON(filepath.Join(c.dir, "state.json"), s); err != nil {
		log.Printf("winget: saving synchronization status: %v", err)
	}
}

// Import activates a complete commit-pinned codeload tar.gz. The source is
// never unpacked and install payloads are never fetched by the catalog.
func (c *Catalog) Import(ctx context.Context, commit string, archive io.Reader) error {
	return c.updating(func() error { return c.importArchive(ctx, commit, archive) })
}

func (c *Catalog) importArchive(ctx context.Context, commit string, archive io.Reader) error {
	if !commitPattern.MatchString(commit) {
		return fmt.Errorf("invalid upstream commit %q", commit)
	}
	current := c.Status().Commit
	if current == commit {
		return nil
	}
	// A previously interrupted build can leave an incomplete staging directory.
	// This directory is exclusively mounted by one catalog writer.
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() {
			continue
		}
		if strings.HasPrefix(name, ".winget-build-") || strings.HasPrefix(name, "snap-") && commitPattern.MatchString(strings.TrimPrefix(name, "snap-")) && name != "snap-"+current {
			if err = os.RemoveAll(filepath.Join(c.dir, name)); err != nil {
				return err
			}
		}
	}
	tmp, err := os.MkdirTemp(c.dir, ".winget-build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	progress := func(n int) { c.mu.Lock(); c.status.ImportedVersions = n; c.mu.Unlock() }
	if err = buildSnapshot(ctx, tmp, commit, archive, progress); err != nil {
		return err
	}
	final := filepath.Join(c.dir, "snap-"+commit)
	if err = os.Rename(tmp, final); err != nil {
		return err
	}
	snapshot, err := loadSnapshot(final, commit)
	if err != nil {
		os.RemoveAll(final)
		return err
	}
	if err = ctx.Err(); err != nil {
		snapshot.file.Close()
		os.RemoveAll(final)
		return err
	}
	c.mu.Lock()
	if err = atomicWrite(filepath.Join(c.dir, "current"), []byte(commit+"\n")); err != nil {
		c.mu.Unlock()
		snapshot.file.Close()
		// On a directory fsync failure the pointer may already reference final.
		// Keep both generations available for recovery.
		return err
	}
	old := c.current
	c.current = snapshot
	c.status.Commit = commit
	c.status.Packages = len(snapshot.Packages)
	c.status.Versions = snapshot.Versions
	c.status.ImportedVersions = snapshot.Versions
	c.mu.Unlock()
	if old != nil {
		old.file.Close()
		if err := os.RemoveAll(filepath.Join(c.dir, "snap-"+old.Commit)); err != nil {
			log.Printf("winget: retiring previous snapshot: %v", err)
		}
	}
	return nil
}

func fetch(ctx context.Context, client *http.Client, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "HubProxy-WinGet-Catalog/1")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("download %s: HTTP %s", url, resp.Status)
	}
	return resp.Body, nil
}

func (c *Catalog) synchronize(ctx context.Context) error {
	return c.updating(func() error {
		commit := InitialCommit
		state := c.Status()
		if state.Commit != "" {
			body, err := fetch(ctx, &http.Client{Timeout: time.Minute}, "https://api.github.com/repos/microsoft/winget-pkgs/git/ref/heads/master")
			if err != nil {
				return err
			}
			defer body.Close()
			var ref struct {
				Object struct {
					SHA string `json:"sha"`
				} `json:"object"`
			}
			if err = json.NewDecoder(io.LimitReader(body, 65536)).Decode(&ref); err != nil {
				return err
			}
			commit = ref.Object.SHA
			if !commitPattern.MatchString(commit) {
				return fmt.Errorf("upstream supplied invalid commit %q", commit)
			}
			if commit == state.Commit {
				return nil
			}
		}
		body, err := fetch(ctx, &http.Client{Timeout: 2 * time.Hour}, "https://codeload.github.com/microsoft/winget-pkgs/tar.gz/"+commit)
		if err != nil {
			return err
		}
		defer body.Close()
		return c.importArchive(ctx, commit, body)
	})
}

// Run waits until a pre-seeded catalog is due for refresh. Every subsequent
// rebuild uses one immutable upstream archive and atomically replaces the index.
func (c *Catalog) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	s := c.Status()
	var delay time.Duration
	if s.Commit != "" && s.LastError == "" {
		delay = time.Until(s.LastSuccess.Add(interval))
	}
	for {
		timer := time.NewTimer(max(delay, 0))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if err := c.synchronize(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("winget: catalog synchronization failed: %v", err)
			delay = min(interval, 5*time.Minute)
		} else {
			s = c.Status()
			log.Printf("winget: catalog at %s, %d packages, %d versions", s.Commit, s.Packages, s.Versions)
			delay = interval
		}
	}
}
