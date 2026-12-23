package spnego

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRecentRemembersTheLatest(t *testing.T) {
	r := recent[int, string]{limit: 3}
	_, ok := r.get(1)
	require.False(t, ok)

	r.put(1, "one")
	r.put(1, "uno")
	value, ok := r.get(1)
	require.True(t, ok)
	require.Equal(t, "uno", value)

	for i := 2; i < 1000; i++ {
		r.put(i, "")
		for j := max(1, i-2); j <= i; j++ {
			_, ok := r.get(j)
			require.True(t, ok, "%d is among the last three as of %d", j, i)
		}
		require.LessOrEqual(t, len(r.newer)+len(r.older), 2*r.limit)
	}
	_, ok = r.get(1)
	require.False(t, ok)
}

// Something in use stays, however much comes and goes around it.
func TestRecentKeepsWhatIsUsed(t *testing.T) {
	r := recent[int, string]{limit: 3}
	r.put(0, "zero")
	for i := 1; i < 100; i++ {
		r.put(i, "")
		value, ok := r.get(0)
		require.True(t, ok, "as of %d", i)
		require.Equal(t, "zero", value)
	}
}

func TestRecentTakesOnce(t *testing.T) {
	r := recent[int, string]{limit: 1}
	r.put(1, "old")
	r.put(2, "")
	r.put(1, "new")
	value, ok := r.take(1)
	require.True(t, ok)
	require.Equal(t, "new", value)
	_, ok = r.take(1)
	require.False(t, ok, "nor may an older one come to light")

	r.put(3, "three")
	r.put(4, "") // which is one more than the newer half holds
	value, ok = r.take(3)
	require.True(t, ok)
	require.Equal(t, "three", value)
	_, ok = r.take(3)
	require.False(t, ok)
}

func TestRecentIsSafeForConcurrentUse(t *testing.T) {
	r := recent[int, int]{limit: 8}
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for i := range 1000 {
				key := worker*1000 + i
				r.put(key, key)
				if value, ok := r.get(key); ok && value != key {
					t.Errorf("%d under %d", value, key)
				}
				r.take(key)
			}
		})
	}
	wg.Wait()
}
