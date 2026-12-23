package spnego

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/require"
)

func replayID(s string) [sha256.Size]byte { return sha256.Sum256([]byte(s)) }

func TestReplayMemoryRemembersWhileAnAuthenticatorIsGood(t *testing.T) {
	const skew = 5*time.Minute + time.Second/2
	// Wherever in a bucket the authenticator falls.
	for second := range int64(replayBucketSpan) {
		var memory replayMemory
		memory.cover(skew)
		ctime := time.Unix(1_800_000_000+second, 0)
		// From as early as a fast client clock allows to as late as a slow one does.
		require.True(t, memory.add(replayID("a"), ctime, ctime.Add(-skew)))
		for elapsed := -skew; elapsed <= skew; elapsed += time.Second {
			require.False(t, memory.add(replayID("a"), ctime, ctime.Add(elapsed)), "after %s, made at %d", elapsed, second)
		}
		require.True(t, memory.add(replayID("b"), ctime, ctime), "another authenticator is not a replay")
	}
}

// Middlewares in one process may share a service key and differ in skew. The
// same authenticator must be found whichever of them saw it first.
func TestReplayMemoryServesDifferentSkews(t *testing.T) {
	var memory replayMemory
	memory.cover(10 * time.Minute)
	memory.cover(time.Minute)
	ctime := time.Unix(1_800_000_000, 0)
	require.True(t, memory.add(replayID("a"), ctime, ctime))
	require.False(t, memory.add(replayID("a"), ctime, ctime.Add(10*time.Minute)), "the widest skew decides")
}

// All middlewares share one cache unless told otherwise, and it remembers for as
// long as the one with the widest skew needs.
func TestTheProcessRemembersForEveryMiddleware(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	wide, narrow := newAcceptor(Config{MaxClockSkew: time.Hour}), newAcceptor(Config{})
	now := time.Now()
	request := kdc.forge(t)
	require.NoError(t, kdc.judgeAt(t, narrow, now, request.header).reason)
	require.ErrorContains(t, kdc.judgeAt(t, wide, now.Add(50*time.Minute), request.header).reason, "KRB_AP_ERR_REPEAT")
}

func TestReplayMemoryForgetsTheExpired(t *testing.T) {
	var memory replayMemory
	memory.cover(5 * time.Minute)
	start := time.Unix(1_800_000_000, 0)
	for i := range 10_000 {
		at := start.Add(time.Duration(i) * time.Second)
		require.True(t, memory.add(replayID(strconv.Itoa(i)), at, at))
	}
	held := 0
	for _, bucket := range memory.buckets {
		held += len(bucket)
	}
	require.LessOrEqual(t, held, 5*60+60, "five minutes of one a second, and what is left of a bucket")
}

// A clock that jumps ahead and is set right again makes the cache forget what is
// still good. RFC 4120 section 3.2.3 has a server that lost track reject all
// requests that it may have seen.
func TestReplayMemoryOutlivesAClockJump(t *testing.T) {
	var memory replayMemory
	memory.cover(5 * time.Minute)
	now := time.Unix(1_800_000_000, 0)
	require.True(t, memory.add(replayID("a"), now, now))
	ahead := now.AddDate(10, 0, 0)
	require.True(t, memory.add(replayID("b"), ahead, ahead))
	require.False(t, memory.add(replayID("a"), now, now), "a replay")

	// What was made since is good, and is forgotten in its time.
	for i := range 10_000 {
		at := now.Add(time.Minute + time.Duration(i)*time.Second)
		require.True(t, memory.add(replayID(strconv.Itoa(i)), at, at))
	}
	require.LessOrEqual(t, len(memory.buckets), 8)
}

func TestReplayMemoryAcceptsOneOfManyAtOnce(t *testing.T) {
	var memory replayMemory
	memory.cover(time.Minute)
	now := time.Now()
	for i := range 200 {
		var accepted atomic.Int32
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				if memory.add(replayID(strconv.Itoa(i)), now, now) {
					accepted.Add(1)
				}
			})
		}
		wg.Wait()
		require.EqualValues(t, 1, accepted.Load())
	}
}

// sharedReplays is a ReplayCache of the kind several servers share.
type sharedReplays struct {
	mu    sync.Mutex
	seen  map[string]time.Time
	ctx   context.Context
	fails error
}

func (s *sharedReplays) Add(ctx context.Context, id string, until time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fails != nil {
		return false, s.fails
	}
	s.ctx = ctx
	if _, ok := s.seen[id]; ok {
		return false, nil
	}
	if s.seen == nil {
		s.seen = make(map[string]time.Time)
	}
	s.seen[id] = until
	return true, nil
}

// RFC 4120 section 3.2.3: "If multiple servers [...] share a service principal
// [...], either they MUST share this replay cache, or the application protocol
// MUST be designed so as to eliminate the need for it."
func TestServersShareAReplayCache(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	replays := &sharedReplays{}
	cfg := Config{KeytabLookup: kdc.lookup, ReplayCache: replays, MaxClockSkew: 2 * time.Minute}
	one, two := protectedApp(t, cfg), protectedApp(t, cfg)

	request := kdc.forge(t)
	requireAccepted(t, one(request.header), "alice@"+testRealm)
	requireRejected(t, two(request.header))
	requireAccepted(t, two(kdc.forge(t).header), "alice@"+testRealm)

	require.Len(t, replays.seen, 2)
	for id, until := range replays.seen {
		require.Regexp(t, "^[0-9a-f]{64}$", id)
		// Good for the skew, by a clock that may be as much behind this one, and a
		// minute for a request that is held up.
		require.WithinDuration(t, time.Now().Add(5*time.Minute), until, 10*time.Second)
	}
	require.NotNil(t, replays.ctx)
}

// expiringReplays is the store of the README's example: the server that adds an
// id says how long to keep it, counting from the time on its own clock.
type expiringReplays struct {
	now  time.Time
	gone map[string]time.Time
	// ahead is how much the clock of the server asking is.
	ahead time.Duration
}

func (s *expiringReplays) Add(_ context.Context, id string, until time.Time) (bool, error) {
	if gone, held := s.gone[id]; held && s.now.Before(gone) {
		return false, nil
	}
	s.gone[id] = s.now.Add(until.Sub(s.now.Add(s.ahead)))
	return true, nil
}

func TestServersSharingAReplayCacheMayDisagreeOnTheTime(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	const half = defaultClockSkew / 2
	made := time.Now()
	replays := &expiringReplays{now: made, gone: map[string]time.Time{}}
	acceptor := newAcceptor(Config{ReplayCache: replays})
	request := kdc.forge(t)
	judge := func(after, ahead time.Duration) verdict {
		replays.now, replays.ahead = made.Add(after), ahead
		return kdc.judgeAt(t, acceptor, replays.now.Add(ahead), request.header)
	}
	require.NoError(t, judge(0, half).reason)
	for after := time.Duration(0); after < 4*defaultClockSkew; after += time.Second {
		require.Error(t, judge(after, -half).reason, "a replay after %s", after)
	}
}

// RFC 4120 section 3.2.3: "If a server loses track of authenticators presented
// within the allowable clock skew, it MUST reject all requests until the clock
// skew interval has passed". The built-in memory is lost with its process, so
// what is older than the process may have been presented to the one before.
func TestRefusesWhatIsOlderThanTheMemory(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	now := time.Now().UTC()
	judge := func(acceptor *acceptor, age time.Duration) error {
		made := now.Add(-age)
		return kdc.judgeAt(t, acceptor, now, kdc.forge(t, func(f *forgery) {
			f.authenticator.CTime, f.authenticator.Cusec = made, made.Nanosecond()/1000
		}).header).reason
	}
	acceptor := newIsolatedAcceptor(Config{})
	acceptor.replays.start = now.Add(-time.Minute)
	require.NoError(t, judge(acceptor, time.Minute-time.Millisecond))
	require.ErrorContains(t, judge(acceptor, time.Minute+time.Millisecond), "KRB_AP_ERR_SKEW")
	require.NoError(t, judge(acceptor, -time.Minute), "a clock that is ahead")

	lenient := Config{MaxClockSkew: 24 * time.Hour}
	require.ErrorContains(t, judge(newAcceptor(lenient), 23*time.Hour), "before this service started")
	lenient.ReplayCache = &sharedReplays{}
	require.NoError(t, judge(newAcceptor(lenient), 23*time.Hour), "what another store has lost is for it to say")
}

// Without the cache a replay cannot be ruled out, so nobody gets in. That is a
// failure of this service, and says so.
func TestAFailingReplayCacheLetsNobodyIn(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	down := errors.New("connection refused")
	var reported error
	send := protectedApp(t, Config{
		KeytabLookup: kdc.lookup,
		ReplayCache:  &sharedReplays{fails: down},
		OnError:      func(_ fiber.Ctx, err error) { reported = err },
		OnReject:     func(fiber.Ctx, error) { t.Error("the client did nothing wrong") },
	})
	ctx := send(kdc.forge(t).header)
	require.Equal(t, fiber.StatusInternalServerError, ctx.Response.StatusCode())
	require.Equal(t, "Internal Server Error", string(ctx.Response.Body()))
	require.Empty(t, wwwAuthenticate(ctx))
	require.ErrorIs(t, reported, ErrReplayCacheFailed)
	require.ErrorIs(t, reported, down)
}

func BenchmarkReplayMemory(b *testing.B) {
	var memory replayMemory
	memory.cover(5 * time.Minute)
	ids := make([][sha256.Size]byte, b.N)
	for i := range ids {
		ids[i] = replayID(strconv.Itoa(i))
	}
	start := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i, id := range ids {
		now := start.Add(time.Duration(i) * 100 * time.Microsecond) // ten thousand a second
		if !memory.add(id, now, now) {
			b.Fatal("not a replay")
		}
	}
}
