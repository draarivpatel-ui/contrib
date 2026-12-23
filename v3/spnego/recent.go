package spnego

import "sync"

// recent remembers what was last put in it: limit entries at least, and twice
// that at most. Forgetting is by dropping the older half whole, so its cost
// does not grow with what callers fill it with.
type recent[K comparable, V any] struct {
	limit int
	mu    sync.Mutex
	newer map[K]V
	older map[K]V
}

func (r *recent[K, V]) put(key K, value V) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.add(key, value)
}

func (r *recent[K, V]) add(key K, value V) {
	if len(r.newer) >= r.limit {
		r.older, r.newer = r.newer, nil
	}
	if r.newer == nil {
		r.newer = make(map[K]V)
	}
	r.newer[key] = value
}

// get counts as use, which keeps an entry from being forgotten.
func (r *recent[K, V]) get(key K) (value V, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if value, ok = r.newer[key]; ok {
		return value, true
	}
	if value, ok = r.older[key]; ok {
		r.add(key, value)
	}
	return value, ok
}

// take returns an entry and forgets it.
func (r *recent[K, V]) take(key K) (value V, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if value, ok = r.newer[key]; !ok {
		value, ok = r.older[key]
	}
	delete(r.newer, key)
	delete(r.older, key)
	return value, ok
}
