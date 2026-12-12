package main

import (
	"container/list"
	"crypto/sha256"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Only catalog URLs that were actually rewritten are eligible. This is a
// classification hint, never an authorization grant. A client may query the
// catalog and download via different addresses (e.g. Delivery Optimization).
// Store digests instead of retaining potentially signed URLs.
type installerQuotaCache struct {
	mu       sync.Mutex
	capacity int
	ttl      time.Duration
	now      func() time.Time
	entries  map[[sha256.Size]byte]*list.Element
	issued   list.List // newest manifest issuance first, not refreshed by downloads
}

type installerQuotaEntry struct {
	key     [sha256.Size]byte
	expires time.Time
}

func newInstallerQuotaCache(capacity int, ttl time.Duration) *installerQuotaCache {
	return &installerQuotaCache{
		capacity: capacity, ttl: ttl, now: time.Now,
		entries: make(map[[sha256.Size]byte]*list.Element),
	}
}

func (q *installerQuotaCache) remember(path string) {
	// Match the same escaped path and unmodified raw query the proxy handles.
	u, err := url.ParseRequestURI(path)
	if err != nil || !strings.HasPrefix(path, "/https://") {
		return
	}
	key := sha256.Sum256([]byte(u.RequestURI()))
	q.mu.Lock()
	defer q.mu.Unlock()
	if old := q.entries[key]; old != nil {
		q.issued.Remove(old)
	}
	q.entries[key] = q.issued.PushFront(installerQuotaEntry{key, q.now().Add(q.ttl)})
	if q.issued.Len() > q.capacity {
		q.remove(q.issued.Back())
	}
}

func (q *installerQuotaCache) remove(e *list.Element) {
	delete(q.entries, e.Value.(installerQuotaEntry).key)
	q.issued.Remove(e)
}

func (q *installerQuotaCache) matches(r *http.Request) bool {
	if q == nil || !strings.HasPrefix(r.URL.Path, "/https://") {
		return false
	}
	key := sha256.Sum256([]byte(r.URL.RequestURI()))
	q.mu.Lock()
	defer q.mu.Unlock()
	e := q.entries[key]
	if e == nil {
		return false
	}
	if !q.now().Before(e.Value.(installerQuotaEntry).expires) {
		q.remove(e)
		return false
	}
	return true
}
