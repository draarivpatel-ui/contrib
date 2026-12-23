package spnego

import (
	"context"
	"crypto/sha256"
	"sync"
	"time"
)

// ReplayCache remembers which authenticators have been presented, so that a
// captured request cannot be sent again. RFC 4120 section 3.2.3 requires one,
// shared by every server that answers to the same service principal: replace
// the built-in one, which lives in this process, where there is more than one.
type ReplayCache interface {
	// Add records id until the given time and reports whether it was new. It
	// must be atomic: of any number of calls with one id, exactly one is told
	// true. An id is 64 hexadecimal digits and says nothing about the client.
	//
	// An error fails the request with 500, since a replay cannot be ruled out.
	Add(ctx context.Context, id string, until time.Time) (added bool, err error)
}

// replayMargin is how long a request may be held up between the check of its
// time and a ReplayCache. The cache remembers for this much longer than twice the
// skew: once for the client's clock, and once for those of the servers sharing it.
const replayMargin = time.Minute

// processReplays serves every middleware without a ReplayCache of its own. One
// for the process, because two of them may share a service key.
var processReplays = replayMemory{start: time.Now()}

// replayBucketSpan is the span of client time, in seconds, that a bucket holds,
// and so how much longer than needed an id may be kept.
const replayBucketSpan = 60

// replayMemory is the built-in cache. Ids are grouped by the minute their
// authenticator was made in, which every middleware agrees on, and a minute is
// dropped whole: nothing walks the ids, and no goroutine is needed. The keys
// hold no pointers for the garbage collector to follow.
type replayMemory struct {
	mu      sync.Mutex
	buckets map[int64]map[[16]byte]struct{}
	// oldest is the earliest bucket that is still of use.
	oldest int64
	// forgotten is the latest bucket that has been dropped.
	forgotten int64
	// skew is the widest clock skew of any middleware, in seconds.
	skew int64
	// start is when the memory began. An authenticator older than that may have
	// been presented to the process before this one, and is not to be accepted.
	start time.Time
}

// cover makes the cache remember for as long as a middleware needs.
func (m *replayMemory) cover(skew time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.skew = max(m.skew, int64(skew/time.Second)+1)
}

// add records an authenticator made at ctime and reports whether it is new. Of a
// minute it has forgotten it cannot tell, and says no, as RFC 4120 section 3.2.3
// demands. None of those is still good unless the clock has been set back.
func (m *replayMemory) add(id [sha256.Size]byte, ctime, now time.Time) bool {
	key := [16]byte(id[:16])
	bucket := ctime.Unix() / replayBucketSpan

	m.mu.Lock()
	defer m.mu.Unlock()
	if oldest := (now.Unix() - m.skew) / replayBucketSpan; oldest != m.oldest {
		m.oldest = oldest
		for held := range m.buckets {
			if held < oldest {
				delete(m.buckets, held)
				m.forgotten = max(m.forgotten, held)
			}
		}
	}
	if bucket <= m.forgotten {
		return false
	}
	ids := m.buckets[bucket]
	if _, seen := ids[key]; seen {
		return false
	}
	if ids == nil {
		ids = make(map[[16]byte]struct{})
		if m.buckets == nil {
			m.buckets = make(map[int64]map[[16]byte]struct{})
		}
		m.buckets[bucket] = ids
	}
	ids[key] = struct{}{}
	return true
}
