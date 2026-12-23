package spnego

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/gofiber/contrib/v3/spnego/utils"
	"github.com/gofiber/fiber/v3"
	flog "github.com/gofiber/fiber/v3/log"
	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/goidentity/v6"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/keytab"
	gospnego "github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
)

// The continue-needed leg is a 401 asking the client to retry, not a failure.
func TestUnauthorizedNotCalledOnContinueNeeded(t *testing.T) {
	var unauthorizedCalled bool
	ctx := serveProtected(t, Config{
		KeytabLookup: testKeytabLookup(t),
		Unauthorized: func(c fiber.Ctx) error {
			unauthorizedCalled = true
			return c.Status(fiber.StatusForbidden).SendString("denied")
		},
	}, func(ctx *fasthttp.RequestCtx) {
		// An NTLMSSP token parses as neither SPNEGO nor raw KRB5, so it asks to renegotiate.
		ctx.Request.Header.Set(fiber.HeaderAuthorization,
			"Negotiate "+base64.StdEncoding.EncodeToString([]byte("NTLMSSP\x00\x01\x00\x00\x00")))
	})

	require.False(t, unauthorizedCalled, "Unauthorized must not run on the continue-needed leg")
	require.Equal(t, fasthttp.StatusUnauthorized, ctx.Response.StatusCode())
	require.Equal(t, spnegoContinueNeeded, string(ctx.Response.Header.Peek(fiber.HeaderWWWAuthenticate)),
		"the continuation token must reach the client untouched")
}

// Clients start SPNEGO only on an untouched 401, so rewriting it is a deny-all.
func TestUnauthorizedNotCalledOnOpeningChallenge(t *testing.T) {
	ctx := serveProtected(t, Config{
		KeytabLookup: testKeytabLookup(t),
		Unauthorized: func(c fiber.Ctx) error {
			return c.Status(fiber.StatusForbidden).SendString("denied")
		},
	})

	require.Equal(t, fasthttp.StatusUnauthorized, ctx.Response.StatusCode())
	require.Equal(t, "Negotiate", string(ctx.Response.Header.Peek(fiber.HeaderWWWAuthenticate)),
		"the opening challenge must reach the client untouched")
	require.Contains(t, string(ctx.Response.Body()), "Unauthorised",
		"SPNEGO's own body must reach the client, not just its headers")
}

// Fiber's default handler would echo the keytab path and OS error to the client.
func TestKeytabLookupErrorNotLeakedToClient(t *testing.T) {
	secretPath := path.Join(t.TempDir(), "super-secret-location.keytab")
	ctx := serveProtected(t, Config{
		KeytabLookup: func() (*keytab.Keytab, error) {
			return nil, fmt.Errorf("open %s: permission denied", secretPath)
		},
	})

	require.Equal(t, fasthttp.StatusInternalServerError, ctx.Response.StatusCode())
	require.NotContains(t, string(ctx.Response.Body()), secretPath)
	require.NotContains(t, string(ctx.Response.Body()), "permission denied")
}

// A lookup that finds nothing and says nothing is a failure all the same.
func TestNilKeytabFromLookup(t *testing.T) {
	var ctx *fasthttp.RequestCtx
	require.NotPanics(t, func() {
		ctx = serveProtected(t, Config{
			KeytabLookup: func() (*keytab.Keytab, error) { return nil, nil },
		})
	})
	require.Equal(t, fasthttp.StatusInternalServerError, ctx.Response.StatusCode())
}

// TestNextSkipsMiddleware covers the standard opt-out hook.
func TestNextSkipsMiddleware(t *testing.T) {
	middleware, err := New(Config{
		KeytabLookup: func() (*keytab.Keytab, error) {
			return nil, errors.New("a health probe has no need of the keytab")
		},
		Next: func(c fiber.Ctx) bool { return c.Path() == "/healthz" },
	})
	require.NoError(t, err)

	app := fiber.New()
	app.Get("/healthz", middleware, func(c fiber.Ctx) error {
		return c.SendString("ok")
	})
	ctx := &fasthttp.RequestCtx{}
	ctx.Request.Header.SetMethod(fiber.MethodGet)
	ctx.Request.SetRequestURI("/healthz")
	app.Handler()(ctx)

	require.Equal(t, fasthttp.StatusOK, ctx.Response.StatusCode())
	require.Equal(t, "ok", string(ctx.Response.Body()))
}

// Fiber returns a nil interface when its logger is not a *log.Logger; Logger panics.
func TestResolveLoggerNilFiberLogger(t *testing.T) {
	t.Run("nil fiber logger does not panic", func(t *testing.T) {
		require.NotPanics(t, func() {
			require.Nil(t, resolveLogger(Config{UseFiberLogger: true}, nil))
		})
	})

	t.Run("there is no logger unless asked for", func(t *testing.T) {
		require.Nil(t, resolveLogger(Config{}, flog.DefaultLogger[*log.Logger]()))
	})

	t.Run("explicit logger wins", func(t *testing.T) {
		want := log.New(os.Stderr, "", 0)
		require.Same(t, want, resolveLogger(Config{Log: want}, nil))
	})

	t.Run("fiber logger is used when opted in", func(t *testing.T) {
		require.NotNil(t, resolveLogger(Config{UseFiberLogger: true}, flog.DefaultLogger[*log.Logger]()))
	})
}

// A keytab that fails to parse mid-rotation must not take out authentication.
func TestKeytabCacheSurvivesTornRead(t *testing.T) {
	dir := t.TempDir()
	filename := writeMockKeytab(t, dir, "sso.keytab", "HTTP/sso.example.com")
	fn, err := NewKeytabFileLookupFunc(filename)
	require.NoError(t, err)

	good, err := fn()
	require.NoError(t, err)
	require.NotNil(t, good)

	// Truncated but not yet rewritten: the stamp changes, so the reload fails.
	require.NoError(t, os.WriteFile(filename, []byte("12"), 0o600))

	served, err := fn()
	require.NoError(t, err, "a torn read must not fail the request")
	require.Same(t, good, served, "the last known good keytab should be served")

	// Once the rotation completes, the new keytab is picked up.
	replacement := writeMockKeytab(t, dir, "rotated.keytab", "HTTP/rotated.example.com")
	contents, err := os.ReadFile(replacement)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filename, contents, 0o600))

	after, err := fn()
	require.NoError(t, err)
	require.NotSame(t, good, after)
}

// The fallback must not hide a keytab that never loaded in the first place.
func TestKeytabCacheReportsFirstLoadFailure(t *testing.T) {
	broken := path.Join(t.TempDir(), "broken.keytab")
	require.NoError(t, os.WriteFile(broken, []byte("12"), 0o600))

	fn, err := NewKeytabFileLookupFunc(broken)
	require.NoError(t, err)
	_, err = fn()
	require.ErrorIs(t, err, ErrLoadKeytabFileFailed)
}

// A well-formed NegTokenInit whose mech token fails — the one outright rejection.
func rejectedNegotiateHeader(t *testing.T) string {
	t.Helper()
	token := gospnego.SPNEGOToken{
		Init: true,
		NegTokenInit: gospnego.NegTokenInit{
			MechTypes:      []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID()},
			MechTokenBytes: []byte{0x60, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04},
		},
	}
	raw, err := token.Marshal()
	require.NoError(t, err)
	return "Negotiate " + base64.StdEncoding.EncodeToString(raw)
}

// The positive case: a client presented a ticket and the service refused it.
func TestUnauthorizedCalledOnRejection(t *testing.T) {
	var called bool
	ctx := serveProtected(t, Config{
		KeytabLookup: testKeytabLookup(t),
		Unauthorized: func(c fiber.Ctx) error {
			called = true
			return c.Status(fiber.StatusForbidden).SendString("denied")
		},
	}, func(ctx *fasthttp.RequestCtx) {
		ctx.Request.Header.Set(fiber.HeaderAuthorization, rejectedNegotiateHeader(t))
	})

	require.True(t, called, "Unauthorized must run when a ticket is rejected")
	require.Equal(t, fiber.StatusForbidden, ctx.Response.StatusCode())
	require.Equal(t, "denied", string(ctx.Response.Body()))
	// A handler that only sets status and body leaves SPNEGO's headers in place.
	require.Equal(t, spnegoRejected, string(ctx.Response.Header.Peek(fiber.HeaderWWWAuthenticate)),
		"a custom handler must not lose the WWW-Authenticate header")
}

// With no handler, SPNEGO's own rejection reaches the client unchanged.
func TestRejectionWithoutHandlerPassesThrough(t *testing.T) {
	ctx := serveProtected(t, Config{KeytabLookup: testKeytabLookup(t)},
		func(ctx *fasthttp.RequestCtx) {
			ctx.Request.Header.Set(fiber.HeaderAuthorization, rejectedNegotiateHeader(t))
		})

	require.Equal(t, fasthttp.StatusUnauthorized, ctx.Response.StatusCode())
	require.Equal(t, spnegoRejected, string(ctx.Response.Header.Peek(fiber.HeaderWWWAuthenticate)))
	require.Contains(t, string(ctx.Response.Body()), "Unauthorised",
		"SPNEGO's own body must reach the client, not just its headers")
}

// Hiding the detail from the client must not hide it from the ErrorHandler.
func TestLookupErrorRemainsInspectable(t *testing.T) {
	middleware, err := New(Config{
		KeytabLookup: func() (*keytab.Keytab, error) {
			return nil, errors.New("boom")
		},
	})
	require.NoError(t, err)

	var handlerErr error
	app := fiber.New(fiber.Config{
		ErrorHandler: func(c fiber.Ctx, e error) error {
			handlerErr = e
			return c.SendStatus(fiber.StatusInternalServerError)
		},
	})
	app.Get("/authenticate", middleware, func(c fiber.Ctx) error {
		return c.SendString("authenticated")
	})
	ctx := &fasthttp.RequestCtx{}
	ctx.Request.Header.SetMethod(fiber.MethodGet)
	ctx.Request.SetRequestURI("/authenticate")
	app.Handler()(ctx)

	require.ErrorIs(t, handlerErr, ErrLookupKeytabFailed)
	require.Equal(t, "Internal Server Error", handlerErr.Error(),
		"the message shown to a client must not carry the cause")
}

// Why clientSafeError implements Is and not Unwrap: Fiber resolves status by As.
//
// Adding the Unwrap Go style expects is the regression, invisible without this.
func TestLookupErrorCannotChooseTheResponseStatus(t *testing.T) {
	ctx := serveProtected(t, Config{
		KeytabLookup: func() (*keytab.Keytab, error) {
			// A caller-chosen error that Fiber knows how to turn into a status.
			return nil, fiber.ErrUnauthorized
		},
	})

	require.Equal(t, fiber.StatusInternalServerError, ctx.Response.StatusCode(),
		"a keytab lookup failure is a 500 whatever error the lookup returned")
	require.Empty(t, ctx.Response.Header.Peek(fiber.HeaderWWWAuthenticate),
		"nothing here should look like a challenge the client can answer")
	require.Equal(t, "Internal Server Error", string(ctx.Response.Body()),
		"the cause must not reach the client through the body either")
}

// A keytab that stays unparsable must stop being covered, or a revoked key lives on.
func TestKeytabStaleGraceExpires(t *testing.T) {
	dir := t.TempDir()
	filename := writeMockKeytab(t, dir, "sso.keytab", "HTTP/sso.example.com")

	now := time.Now()
	cache := &keytabFileCache{
		files:      []string{filename},
		staleGrace: 30 * time.Second,
		// A tiny retry window; load maps a non-positive value back to the 1s default.
		retryEvery: time.Nanosecond,
		nowFn:      func() time.Time { return now },
	}

	good, err := cache.load()
	require.NoError(t, err)

	// The keytab is replaced by something that will never parse.
	require.NoError(t, os.WriteFile(filename, []byte("12"), 0o600))

	served, err := cache.load()
	require.NoError(t, err, "within the grace window the last good keytab is served")
	require.Same(t, good, served)

	// At the boundary it is still covered; one tick past, the fallback expires.
	now = now.Add(30 * time.Second)
	_, err = cache.load()
	require.NoError(t, err, "the grace window is inclusive of its own length")

	now = now.Add(time.Nanosecond)
	_, err = cache.load()
	require.ErrorIs(t, err, ErrLoadKeytabFileFailed, "the fallback must not outlive the grace window")
}

// An episode ending on the cache-hit path, when a restore leaves size and mtime.
func TestKeytabStaleGraceResetsAfterRecovery(t *testing.T) {
	filename, corrupt, restore := swappableKeytab(t)

	now := time.Now()
	cache := &keytabFileCache{
		files:      []string{filename},
		staleGrace: 30 * time.Second,
		nowFn:      func() time.Time { return now },
	}
	good, err := cache.load()
	require.NoError(t, err)

	// Corrupt it, and confirm the degraded episode has started.
	corrupt()
	_, err = cache.load()
	require.NoError(t, err)
	require.True(t, cache.degraded.Load())

	restore()
	served, err := cache.load()
	require.NoError(t, err)
	require.Same(t, good, served)
	require.False(t, cache.degraded.Load(), "recovery must clear the degraded episode")

	// A genuine torn read much later still gets the full grace window.
	now = now.Add(10 * time.Minute)
	require.NoError(t, os.WriteFile(filename, []byte("12"), 0o600))
	served, err = cache.load()
	require.NoError(t, err, "a later torn read must get its own grace window")
	require.Same(t, good, served)
}

// A revision known to be unparsable is not re-read on every request.
func TestKeytabRetryThrottle(t *testing.T) {
	dir := t.TempDir()
	filename := writeMockKeytab(t, dir, "sso.keytab", "HTTP/sso.example.com")

	now := time.Now()
	cache := &keytabFileCache{
		files:      []string{filename},
		staleGrace: 30 * time.Second,
		retryEvery: time.Second,
		nowFn:      func() time.Time { return now },
	}
	_, err := cache.load()
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(filename, []byte("12"), 0o600))
	_, err = cache.load()
	require.NoError(t, err)
	// deg is mutex-guarded, so read it the way the cache does.
	lastAttempt := func() time.Time {
		cache.mu.Lock()
		defer cache.mu.Unlock()
		return cache.deg.lastAttempt
	}
	firstAttempt := lastAttempt()

	// Within the retry window the file is not read again.
	now = now.Add(100 * time.Millisecond)
	_, err = cache.load()
	require.NoError(t, err)
	require.Equal(t, firstAttempt, lastAttempt(), "should not re-read within the retry window")

	// Past it, one more attempt is made.
	now = now.Add(2 * time.Second)
	_, err = cache.load()
	require.NoError(t, err)
	require.NotEqual(t, firstAttempt, lastAttempt(), "should retry once the window elapses")
}

// What the production constructor wires, which the hand-built caches override.
func TestNewKeytabFileCacheWiresDefaults(t *testing.T) {
	filename := writeMockKeytab(t, t.TempDir(), "sso.keytab", "HTTP/sso.example.com")

	cache := newKeytabFileCache([]string{filename})
	require.Equal(t, defaultKeytabStaleGrace, cache.staleGrace)
	require.Equal(t, keytabRetryEvery, cache.retryEvery)
	require.Positive(t, cache.grace(), "a zero grace would defeat the torn-read fallback")
	require.Positive(t, cache.retry(), "a zero retry interval would re-read on every request")

	// The constructor copies its input, so mutating the slice cannot repoint the cache.
	files := []string{filename}
	cache = newKeytabFileCache(files)
	files[0] = "/nonexistent"
	_, err := cache.load()
	require.NoError(t, err)

	// A zero-value cache still works: no nil clock call and no zero window.
	zero := &keytabFileCache{files: []string{filename}}
	require.NotPanics(t, func() {
		_, loadErr := zero.load()
		require.NoError(t, loadErr)
	})
	require.Equal(t, defaultKeytabStaleGrace, zero.grace())
	require.Equal(t, keytabRetryEvery, zero.retry())
}

// Each bad write is a new revision; restarting the grace would cover revoked keys.
func TestKeytabEpisodeBoundedAcrossRevisions(t *testing.T) {
	dir := t.TempDir()
	filename := writeMockKeytab(t, dir, "sso.keytab", "HTTP/sso.example.com")

	now := time.Now()
	cache := &keytabFileCache{
		files:      []string{filename},
		staleGrace: 30 * time.Second,
		retryEvery: time.Nanosecond,
		nowFn:      func() time.Time { return now },
	}
	_, err := cache.load()
	require.NoError(t, err)

	// Rewrite a different broken keytab every 20 seconds.
	var lastErr error
	for i := range 10 {
		require.NoError(t, os.WriteFile(filename, []byte(strings.Repeat("x", i+2)), 0o600))
		now = now.Add(20 * time.Second)
		_, lastErr = cache.load()
	}
	require.Error(t, lastErr, "a keytab that keeps failing must stop being covered for")
	require.ErrorIs(t, lastErr, ErrLoadKeytabFileFailed)
}

// A stat predating a rotation must not cancel another goroutine's episode.
func TestEndEpisodeIfCurrentRejectsStaleView(t *testing.T) {
	dir := t.TempDir()
	filename := writeMockKeytab(t, dir, "sso.keytab", "HTTP/sso.example.com")

	cache := newKeytabFileCache([]string{filename})
	_, err := cache.load()
	require.NoError(t, err)
	goodStamps := cache.snapshot.Load().stamps

	// Simulate the state another goroutine would have left behind.
	require.NoError(t, os.WriteFile(filename, []byte("12"), 0o600))
	cache.mu.Lock()
	cache.deg = degradedState{since: time.Now(), cause: errKeytabUnparsable}
	cache.degraded.Store(true)
	cache.mu.Unlock()

	// The pre-rotation view must not clear it: the keytab on disk is still broken.
	cache.endEpisodeIfCurrent(goodStamps)
	require.True(t, cache.degraded.Load(), "a stale view must not end a live episode")

	// Once the keytab really is back, the episode ends.
	restored := writeMockKeytab(t, dir, "restored.keytab", "HTTP/sso.example.com")
	contents, err := os.ReadFile(restored)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filename, contents, 0o600))
	fresh, err := cache.stat()
	require.NoError(t, err)
	cache.endEpisodeIfCurrent(fresh)
	require.False(t, cache.degraded.Load(), "a current view must end the episode")
}

// The rotation the README recommends; size and mtime alone would miss it.
func TestKeytabRotationByRenameDetected(t *testing.T) {
	if !identityDetectsRename {
		t.Skip("platform has no dependable file identity; detection falls back to size and mtime")
	}

	dir := t.TempDir()
	filename := writeMockKeytab(t, dir, "sso.keytab", "HTTP/sso.example.com")
	info, err := os.Stat(filename)
	require.NoError(t, err)

	cache := newKeytabFileCache([]string{filename})
	before, err := cache.load()
	require.NoError(t, err)

	// A different principal of the same length, staged with the original's mtime.
	staged := writeMockKeytab(t, dir, "staged.keytab", "HTTP/sso.example.org")
	stagedInfo, err := os.Stat(staged)
	require.NoError(t, err)
	require.Equal(t, info.Size(), stagedInfo.Size(), "same-length keytabs make this the interesting case")
	require.NoError(t, os.Chtimes(staged, info.ModTime(), info.ModTime()))
	require.NoError(t, os.Rename(staged, filename))

	after, err := cache.load()
	require.NoError(t, err)
	require.NotSame(t, before, after, "a renamed-in keytab must be picked up")
	info2 := utils.GetKeytabInfo(after)
	require.Len(t, info2, 1)
	require.Equal(t, "HTTP/sso.example.org@TEST.LOCAL", info2[0].PrincipalName)
}

// Only unparsable is a mid-write read; unreadable must surface at once.
//
// A directory yields EISDIR portably; chmod is not usable as the suite may be root.
func TestKeytabUnreadableIsNotCoveredFor(t *testing.T) {
	dir := t.TempDir()
	filename := writeMockKeytab(t, dir, "sso.keytab", "HTTP/sso.example.com")

	cache := newKeytabFileCache([]string{filename})
	good, err := cache.load()
	require.NoError(t, err)
	require.NotNil(t, good)

	// Replace the keytab with a directory: it stats fine but cannot be read.
	require.NoError(t, os.Remove(filename))
	require.NoError(t, os.Mkdir(filename, 0o700))

	_, err = cache.load()
	require.Error(t, err, "an unreadable keytab must not be covered for by the cache")
	require.ErrorIs(t, err, ErrLoadKeytabFileFailed)
	require.NotErrorIs(t, err, errKeytabUnparsable)

	// The failing revision is still recorded, so the retry throttle applies.
	cache.mu.Lock()
	recorded := cache.deg.cause != nil
	cache.mu.Unlock()
	require.True(t, recorded, "an unreadable revision must be recorded for throttling")
	require.True(t, cache.degraded.Load())
}

// A field populated wrongly is worse than one left nil, because nil fails loudly.
func TestSessionRequest(t *testing.T) {
	var got *http.Request
	app := fiber.New()
	// A non-default verb: asserting GET would hold however the method was derived.
	app.All("/*", func(c fiber.Ctx) error {
		got = sessionRequest(c)
		return nil
	})

	ctx := &fasthttp.RequestCtx{}
	ctx.Request.Header.SetMethod(fiber.MethodPatch)
	ctx.Request.SetRequestURI("/a%2Fb/c%20d?q=1&x=%41")
	ctx.Request.Header.Set(fiber.HeaderHost, "sso.example.com:8443")
	ctx.Request.Header.Set(fiber.HeaderAuthorization, "Negotiate abc")
	ctx.Request.Header.Set(fiber.HeaderCookie, "session=abc123")
	ctx.SetRemoteAddr(&net.TCPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 55123})
	app.Handler()(ctx)

	require.NotNil(t, got)
	require.Equal(t, fiber.MethodPatch, got.Method)
	require.Equal(t, "Negotiate abc", got.Header.Get(fiber.HeaderAuthorization))
	require.Equal(t, "session=abc123", got.Header.Get(fiber.HeaderCookie))
	require.Equal(t, "sso.example.com:8443", got.Host)
	require.Equal(t, "203.0.113.7:55123", got.RemoteAddr)

	// URL carries at most a scheme; it is never a reconstruction of the target.
	require.NotNil(t, got.URL)
	require.Empty(t, got.URL.Path)
	require.Empty(t, got.URL.RawQuery)
	require.Equal(t, "http", got.URL.Scheme)
	require.Nil(t, got.TLS)
}

// net/http's invariant: a manager's "defer r.Body.Close()" would panic on nil.
func TestSessionRequestHasANonNilBody(t *testing.T) {
	var got *http.Request
	app := fiber.New()
	app.All("/*", func(c fiber.Ctx) error {
		got = sessionRequest(c)
		return nil
	})
	ctx := &fasthttp.RequestCtx{}
	ctx.Request.SetRequestURI("/authenticate")
	ctx.Request.Header.Set(fiber.HeaderHost, "sso.example.com")
	app.Handler()(ctx)
	require.NotNil(t, got)

	require.NotNil(t, got.Body, "net/http guarantees a server request has a body")
	require.NotPanics(t, func() {
		require.NoError(t, got.Body.Close(), "the idiom a manager will use")
	})
	read, err := io.ReadAll(got.Body)
	require.NoError(t, err)
	require.Empty(t, read, "there is no body to offer; fasthttp's is not an io.ReadCloser")
}

// Nothing handed to a session manager may point back into fasthttp's storage.
//
// A manager retaining r.Host would read another connection's bytes.
//
// Asserted on storage, not by a second request: fasthttp's pooling is not reliable.
func TestSessionRequestCopiesOutOfTheRequestBuffer(t *testing.T) {
	raw := "POST /authenticate HTTP/1.1\r\n" +
		"Host: sso.example.com:8443\r\n" +
		"Authorization: Negotiate dGlja2V0\r\n" +
		"X-Forwarded-Proto: https\r\n" +
		"Cookie: spnego-session=opaque\r\n\r\n"
	// Host carries a port on purpose — Fiber's Host, not Hostname, which drops it.

	ctx := &fasthttp.RequestCtx{}
	require.NoError(t, ctx.Request.Read(bufio.NewReader(bytes.NewBufferString(raw))))
	ctx.SetRemoteAddr(&net.TCPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 55123})

	var got *http.Request
	// TrustProxy on is the only configuration where Scheme comes out of the buffer.
	app := fiber.New(fiber.Config{
		TrustProxy: true,
		TrustProxyConfig: fiber.TrustProxyConfig{
			Proxies: []string{"203.0.113.7"},
		},
	})
	app.All("/*", func(c fiber.Ctx) error {
		got = sessionRequest(c)
		return nil
	})
	app.Handler()(ctx)
	require.NotNil(t, got)

	require.Equal(t, "sso.example.com:8443", got.Host,
		"the port must survive: this is Host, not Hostname")
	require.Equal(t, "Negotiate dGlja2V0", got.Header.Get(fiber.HeaderAuthorization))
	require.Equal(t, "https", got.URL.Scheme,
		"the proxy must be trusted, or Scheme is a constant and proves nothing")

	// Every range Fiber could have viewed. A copy starts outside all of them.
	buffers := [][]byte{
		ctx.Request.Header.Peek(fiber.HeaderAuthorization),
		ctx.Request.Header.Peek(fiber.HeaderHost),
		ctx.Request.Header.Peek(fiber.HeaderXForwardedProto),
		ctx.Request.URI().Host(),
		ctx.Request.URI().FullURI(),
		ctx.Request.Header.Method(),
		ctx.Request.Header.Protocol(),
		ctx.Request.Header.Header(),
	}
	for _, tc := range []struct{ field, value string }{
		// Method is not cloned — Fiber answers from constants, and this catches a change.
		{field: "Method", value: got.Method},
		{field: "Host", value: got.Host},
		{field: "the Authorization value", value: got.Header.Get(fiber.HeaderAuthorization)},
		{field: "URL.Scheme", value: got.URL.Scheme},
		{field: "Proto", value: got.Proto},
		{field: "the Cookie value", value: got.Header.Get(fiber.HeaderCookie)},
		{field: "RemoteAddr", value: got.RemoteAddr},
	} {
		require.NotEmpty(t, tc.value, "%s must be set, or the check below is vacuous", tc.field)
		for _, buffer := range buffers {
			// Not require: stopping at the first would hide how many fields alias.
			if sharesStorage(tc.value, buffer) {
				t.Errorf("%s aliases the request buffer; a session manager that keeps it "+
					"would read back the next request's bytes", tc.field)
				break
			}
		}
	}
}

// sharesStorage reports whether s begins inside b — Fiber hands out whole values.
func sharesStorage(s string, b []byte) bool {
	if len(s) == 0 || len(b) == 0 {
		return false
	}
	start := uintptr(unsafe.Pointer(unsafe.StringData(s)))
	low := uintptr(unsafe.Pointer(unsafe.SliceData(b)))
	return start >= low && start < low+uintptr(len(b))
}

// Unexported, as context.WithValue requires: an anonymous struct{}{} collides.
type carriedValueKey struct{}

// Unset, the context is Background: no deadline, nothing joined to the app's trace.
func TestSessionRequestCarriesFibersContext(t *testing.T) {
	var got *http.Request
	app := fiber.New()
	app.All("/*", func(c fiber.Ctx) error {
		c.SetContext(context.WithValue(context.Background(), carriedValueKey{}, "from the application"))
		got = sessionRequest(c)
		return nil
	})
	ctx := &fasthttp.RequestCtx{}
	ctx.Request.SetRequestURI("/authenticate")
	ctx.Request.Header.Set(fiber.HeaderHost, "sso.example.com")
	app.Handler()(ctx)

	require.NotNil(t, got)
	require.Equal(t, "from the application", got.Context().Value(carriedValueKey{}),
		"a session manager must reach its store under the application's context")
}

// Whatever scheme Fiber reports is what the request states, and it never points
// back into the request buffer.
func TestSessionRequestReportsEverySchemeFaithfully(t *testing.T) {
	for _, tc := range []struct {
		name       string
		forwarded  string
		wantScheme string
	}{
		{name: "http", forwarded: "http", wantScheme: "http"},
		{name: "https", forwarded: "https", wantScheme: "https"},
		// Since Fiber v3.5.0 a forwarded scheme other than http or https is
		// dropped rather than passed on, so the request keeps the plain one.
		{name: "something else entirely", forwarded: "wss", wantScheme: "http"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := "GET /authenticate HTTP/1.1\r\n" +
				"Host: sso.example.com\r\n" +
				"X-Forwarded-Proto: " + tc.forwarded + "\r\n\r\n"

			ctx := &fasthttp.RequestCtx{}
			require.NoError(t, ctx.Request.Read(bufio.NewReader(bytes.NewBufferString(raw))))
			ctx.SetRemoteAddr(&net.TCPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 55123})

			var got *http.Request
			app := fiber.New(fiber.Config{
				TrustProxy: true,
				TrustProxyConfig: fiber.TrustProxyConfig{
					Proxies: []string{"203.0.113.7"},
				},
			})
			app.All("/*", func(c fiber.Ctx) error {
				got = sessionRequest(c)
				return nil
			})
			app.Handler()(ctx)

			require.NotNil(t, got)
			require.Equal(t, tc.wantScheme, got.URL.Scheme)
			require.False(t,
				sharesStorage(got.URL.Scheme, ctx.Request.Header.Peek(fiber.HeaderXForwardedProto)),
				"the scheme must not alias the request buffer, whichever arm it took")
		})
	}
}

// bufferBackedScheme reports a scheme straight out of the request buffer, the
// shape Fiber produced before it narrowed the forwarded scheme to two values.
type bufferBackedScheme struct {
	fiber.Ctx
}

func (c bufferBackedScheme) Scheme() string {
	b := c.RequestCtx().Request.Header.Peek(fiber.HeaderXForwardedProto)
	return unsafe.String(unsafe.SliceData(b), len(b))
}

// No header reaches the copying arm any more, since Fiber v3.5.0 answers with
// one of its own two constants. A custom Ctx still can, and the copy is what
// keeps such a scheme alive once fasthttp reuses the buffer.
func TestSessionRequestCopiesASchemeItDoesNotRecognize(t *testing.T) {
	raw := "GET /authenticate HTTP/1.1\r\n" +
		"Host: sso.example.com\r\n" +
		"X-Forwarded-Proto: wss\r\n\r\n"

	ctx := &fasthttp.RequestCtx{}
	require.NoError(t, ctx.Request.Read(bufio.NewReader(bytes.NewBufferString(raw))))

	var got *http.Request
	app := fiber.New()
	app.All("/*", func(c fiber.Ctx) error {
		got = sessionRequest(bufferBackedScheme{Ctx: c})
		return nil
	})
	app.Handler()(ctx)

	require.NotNil(t, got)
	require.Equal(t, "wss", got.URL.Scheme)
	require.False(t,
		sharesStorage(got.URL.Scheme, ctx.Request.Header.Peek(fiber.HeaderXForwardedProto)),
		"the copying arm must not hand back a view into the request buffer")
}

// For an app that never calls SetContext, WithContext would allocate for nothing.
//
// Measured relatively, so an unrelated allocation moving does not break it.
func TestSessionRequestSkipsTheContextCopyWhenThereIsNothingToCarry(t *testing.T) {
	allocs := func(t *testing.T, setContext bool) float64 {
		t.Helper()
		var measured float64
		app := fiber.New()
		app.All("/*", func(c fiber.Ctx) error {
			if setContext {
				c.SetContext(context.WithValue(context.Background(), carriedValueKey{}, "x"))
			}
			measured = testing.AllocsPerRun(100, func() {
				_ = sessionRequest(c)
			})
			return nil
		})
		ctx := &fasthttp.RequestCtx{}
		ctx.Request.SetRequestURI("/authenticate")
		ctx.Request.Header.Set(fiber.HeaderHost, "sso.example.com")
		app.Handler()(ctx)
		return measured
	}

	require.Less(t, allocs(t, false), allocs(t, true),
		"a context with nothing in it must not cost a copy of the request")
}

// Proto pinned against its numbers, so ProtoAtLeast and Proto never disagree.
func TestSessionRequestStatesTheProtocol(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		// protocol overrides the request line, for versions fasthttp holds but cannot parse.
		protocol    string
		wantProto   string
		wantMajor   int
		wantMinor   int
		wantAtLeast bool
	}{
		{
			name:      "HTTP/1.1",
			raw:       "GET /authenticate HTTP/1.1\r\nHost: sso.example.com\r\n\r\n",
			wantProto: "HTTP/1.1", wantMajor: 1, wantMinor: 1, wantAtLeast: true,
		},
		{
			name:      "HTTP/1.0",
			raw:       "GET /authenticate HTTP/1.0\r\nHost: sso.example.com\r\n\r\n",
			wantProto: "HTTP/1.0", wantMajor: 1, wantMinor: 0, wantAtLeast: false,
		},
		{
			// Anything else parses. fasthttp records an unfamiliar version rather than rejecting.
			name:      "an unfamiliar version is parsed rather than assumed",
			raw:       "GET /authenticate HTTP/2.0\r\nHost: sso.example.com\r\n\r\n",
			wantProto: "HTTP/2.0", wantMajor: 2, wantMinor: 0, wantAtLeast: true,
		},
		{
			// A version net/http refuses leaves all three fields unset rather than contradicting.
			name:      "a version that will not parse is left unstated",
			protocol:  "HTTP/11.1",
			wantProto: "", wantMajor: 0, wantMinor: 0, wantAtLeast: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.raw
			if raw == "" {
				raw = "GET /authenticate HTTP/1.1\r\nHost: sso.example.com\r\n\r\n"
			}
			ctx := &fasthttp.RequestCtx{}
			require.NoError(t, ctx.Request.Read(bufio.NewReader(bytes.NewBufferString(raw))))
			if tc.protocol != "" {
				ctx.Request.Header.SetProtocol(tc.protocol)
			}

			var got *http.Request
			app := fiber.New()
			app.All("/*", func(c fiber.Ctx) error {
				got = sessionRequest(c)
				return nil
			})
			app.Handler()(ctx)
			require.NotNil(t, got)

			require.Equal(t, tc.wantProto, got.Proto)
			require.Equal(t, tc.wantMajor, got.ProtoMajor)
			require.Equal(t, tc.wantMinor, got.ProtoMinor)
			require.Equal(t, tc.wantAtLeast, got.ProtoAtLeast(1, 1),
				"the numbers must agree with the string")
			// RequestURI stays empty: the path cannot be reconstructed faithfully.
			require.Empty(t, got.RequestURI)
		})
	}
}

// A manager reads its session from the cookies, so withholding them misses every time.
func TestSessionRequestForwardsCookiesForSessionManager(t *testing.T) {
	var got *http.Request
	app := fiber.New()
	app.All("/*", func(c fiber.Ctx) error {
		got = sessionRequest(c)
		return nil
	})

	ctx := &fasthttp.RequestCtx{}
	ctx.Request.Header.SetMethod(fiber.MethodGet)
	ctx.Request.SetRequestURI("/authenticate")
	ctx.Request.Header.Set(fiber.HeaderCookie, "session=abc123")
	app.Handler()(ctx)

	require.NotNil(t, got)
	require.Equal(t, "session=abc123", got.Header.Get(fiber.HeaderCookie))
	cookie, err := (&http.Request{Header: got.Header}).Cookie("session")
	require.NoError(t, err, "a session manager reads cookies off this request")
	require.Equal(t, "abc123", cookie.Value)
}

// A client that sends more than one Cookie line.
//
// Raw, not Add: Add merges into one line, while two real lines expose the bug.
func TestSessionRequestForwardsEveryCookie(t *testing.T) {
	raw := "GET /authenticate HTTP/1.1\r\n" +
		"Host: sso.example.com\r\n" +
		"Cookie: unrelated=1\r\n" +
		"Cookie: spnego-session=opaque\r\n\r\n"

	ctx := &fasthttp.RequestCtx{}
	require.NoError(t, ctx.Request.Read(bufio.NewReader(bytes.NewBufferString(raw))))
	require.Equal(t, "unrelated=1", string(ctx.Request.Header.Peek(fiber.HeaderCookie)),
		"the fixture must actually reproduce the split-header case")

	var got *http.Request
	app := fiber.New()
	app.All("/*", func(c fiber.Ctx) error {
		got = sessionRequest(c)
		return nil
	})
	app.Handler()(ctx)

	require.NotNil(t, got)
	forwarded := &http.Request{Header: got.Header}
	session, err := forwarded.Cookie("spnego-session")
	require.NoError(t, err, "a session cookie on a later line must still arrive")
	require.Equal(t, "opaque", session.Value)
	unrelated, err := forwarded.Cookie("unrelated")
	require.NoError(t, err)
	require.Equal(t, "1", unrelated.Value)
}

// A cookie with no "=" renders faithfully either way and is lookupable by neither.
func TestSessionRequestDropsValuelessCookies(t *testing.T) {
	raw := "GET /authenticate HTTP/1.1\r\n" +
		"Host: sso.example.com\r\n" +
		"Cookie: legacyflag\r\n" +
		"Cookie: spnego-session=opaque\r\n\r\n"

	ctx := &fasthttp.RequestCtx{}
	require.NoError(t, ctx.Request.Read(bufio.NewReader(bytes.NewBufferString(raw))))

	var got *http.Request
	app := fiber.New()
	app.All("/*", func(c fiber.Ctx) error {
		got = sessionRequest(c)
		return nil
	})
	app.Handler()(ctx)

	require.NotNil(t, got)
	forwarded := got.Header.Get(fiber.HeaderCookie)
	require.NotContains(t, forwarded, "legacyflag",
		"a nameless cookie cannot be looked up, so forwarding it can only mislead")
	require.NotContains(t, forwarded, "=legacyflag")
	// And the real session cookie still survives alongside it.
	session, err := (&http.Request{Header: got.Header}).Cookie("spnego-session")
	require.NoError(t, err)
	require.Equal(t, "opaque", session.Value)
}

// fasthttp parses "=sneaky" to the same empty key, so rendering invents a cookie.
func TestSessionRequestDropsLeadingEqualsCookies(t *testing.T) {
	raw := "GET /authenticate HTTP/1.1\r\n" +
		"Host: sso.example.com\r\n" +
		"Cookie: =sneaky\r\n" +
		"Cookie: spnego-session=opaque\r\n\r\n"

	ctx := &fasthttp.RequestCtx{}
	require.NoError(t, ctx.Request.Read(bufio.NewReader(bytes.NewBufferString(raw))))

	var got *http.Request
	app := fiber.New()
	app.All("/*", func(c fiber.Ctx) error {
		got = sessionRequest(c)
		return nil
	})
	app.Handler()(ctx)

	require.NotNil(t, got)
	_, err := (&http.Request{Header: got.Header}).Cookie("sneaky")
	require.Error(t, err, "a cookie the client never named must not be invented")
	session, err := (&http.Request{Header: got.Header}).Cookie("spnego-session")
	require.NoError(t, err)
	require.Equal(t, "opaque", session.Value)
}

// A nameless cookie other than first, where the separator can go wrong alone.
//
// At the head no separator is written, so neither test notices "a=1; ; b=2".
func TestSessionRequestSkipsNamelessCookiesWithoutLeavingAGap(t *testing.T) {
	raw := "GET /authenticate HTTP/1.1\r\n" +
		"Host: sso.example.com\r\n" +
		"Cookie: first=one\r\n" +
		"Cookie: =sneaky\r\n" +
		"Cookie: last=two\r\n\r\n"

	ctx := &fasthttp.RequestCtx{}
	require.NoError(t, ctx.Request.Read(bufio.NewReader(bytes.NewBufferString(raw))))

	var got *http.Request
	app := fiber.New()
	app.All("/*", func(c fiber.Ctx) error {
		got = sessionRequest(c)
		return nil
	})
	app.Handler()(ctx)

	require.NotNil(t, got)
	// Asserted on header text: Go's parser drops an empty element silently.
	require.Equal(t, "first=one; last=two", got.Header.Get("Cookie"))

	named := &http.Request{Header: got.Header}
	for name, want := range map[string]string{"first": "one", "last": "two"} {
		cookie, err := named.Cookie(name)
		require.NoError(t, err)
		require.Equal(t, want, cookie.Value)
	}
	_, err := named.Cookie("sneaky")
	require.Error(t, err, "a cookie the client never named must not be invented")
}

// What a store reads to decide whether its session cookie may be Secure.
//
// The TLS case needs a real *tls.Conn, or nothing distinguishes it from nil.
func TestSessionRequestCarriesSchemeAndTLS(t *testing.T) {
	build := func(t *testing.T, ctx *fasthttp.RequestCtx) *http.Request {
		t.Helper()
		var got *http.Request
		app := fiber.New()
		app.All("/*", func(c fiber.Ctx) error {
			got = sessionRequest(c)
			return nil
		})
		ctx.Request.Header.SetMethod(fiber.MethodGet)
		ctx.Request.SetRequestURI("/authenticate")
		app.Handler()(ctx)
		require.NotNil(t, got)
		return got
	}

	t.Run("plaintext", func(t *testing.T) {
		got := build(t, &fasthttp.RequestCtx{})
		require.NotNil(t, got.URL)
		require.Equal(t, "http", got.URL.Scheme)
		require.Nil(t, got.TLS, "a plaintext connection must not look secure")
	})

	t.Run("tls", func(t *testing.T) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		// Never handshaken: what matters is that the field comes from the connection.
		ctx := &fasthttp.RequestCtx{}
		ctx.Init2(tls.Server(server, &tls.Config{MinVersion: tls.VersionTLS12}), nil, true)

		got := build(t, ctx)
		require.NotNil(t, got.TLS, "a TLS connection must be visible to a session store")
	})
}

// storedKey is what every release so far has kept sessions under. With another
// one, an upgrade would sign everybody out.
const storedKey = "github.com/jcmturner/gokrb5/v8/sessionCredentials"

// Keeps what it was handed, so a test can tell the middleware wired it up.
type recordingSessionManager struct {
	onNew  func(w http.ResponseWriter)
	mu     sync.Mutex
	stored []byte
	news   []*http.Request
	gets   []*http.Request
}

func (m *recordingSessionManager) New(w http.ResponseWriter, r *http.Request, k string, v []byte) error {
	if k != storedKey {
		return fmt.Errorf("a session under the key %q", k)
	}
	if m.onNew != nil {
		m.onNew(w)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.news = append(m.news, r)
	m.stored = v
	return nil
}

func (m *recordingSessionManager) Get(r *http.Request, k string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gets = append(m.gets, r)
	if k != storedKey {
		return nil, nil
	}
	return m.stored, nil
}

// The hook runs before the chain, with the same identity the handler will read.
func TestOnSuccessSeesTheIdentity(t *testing.T) {
	lookup, signIn := signedIn(t)

	var (
		order     []string
		seen      goidentity.Identity
		inContext goidentity.Identity
		hookRuns  int
	)
	middleware, err := New(Config{
		KeytabLookup: lookup,
		OnSuccess: func(c fiber.Ctx, identity goidentity.Identity) {
			hookRuns++
			seen = identity
			inContext, _ = GetAuthenticatedIdentityFromContext(c)
			order = append(order, "hook")
		},
	})
	require.NoError(t, err)

	app := fiber.New()
	app.Get("/authenticate", middleware, func(c fiber.Ctx) error {
		order = append(order, "handler")
		return c.SendString("authenticated")
	})
	ctx := &fasthttp.RequestCtx{}
	ctx.Request.Header.SetMethod(fiber.MethodGet)
	ctx.Request.SetRequestURI("/authenticate")
	signIn(ctx)
	app.Handler()(ctx)

	require.Equal(t, 1, hookRuns, "the hook must run once per authenticated request")
	require.NotNil(t, seen)
	require.Equal(t, "alice", seen.UserName())
	require.Same(t, seen, inContext, "the context has it by then")
	require.Equal(t, []string{"hook", "handler"}, order,
		"the hook must not wait on the rest of the chain")
}

// A challenge, a continuation and a rejection are all not-authenticated.
func TestOnSuccessNotCalledWithoutAuthentication(t *testing.T) {
	var hookRuns int
	ctx := serveProtected(t, Config{
		KeytabLookup: testKeytabLookup(t),
		OnSuccess:    func(fiber.Ctx, goidentity.Identity) { hookRuns++ },
	})

	require.Equal(t, fasthttp.StatusUnauthorized, ctx.Response.StatusCode())
	require.Zero(t, hookRuns, "an opening challenge is not a successful authentication")
}

// The hook gets the cause: "Internal Server Error" would have nothing to report.
func TestOnErrorReceivesTheInternalCause(t *testing.T) {
	secretPath := path.Join(t.TempDir(), "super-secret-location.keytab")
	var (
		hookErr  error
		hookRuns int
	)
	ctx := serveProtected(t, Config{
		KeytabLookup: func() (*keytab.Keytab, error) {
			return nil, fmt.Errorf("open %s: permission denied", secretPath)
		},
		OnError: func(_ fiber.Ctx, err error) {
			hookRuns++
			hookErr = err
		},
	})

	require.Equal(t, 1, hookRuns)
	require.ErrorIs(t, hookErr, ErrLookupKeytabFailed)
	require.ErrorContains(t, hookErr, secretPath,
		"the hook is internal diagnostics and needs the cause")
	require.Equal(t, fasthttp.StatusInternalServerError, ctx.Response.StatusCode())
	require.NotContains(t, string(ctx.Response.Body()), secretPath,
		"handing the cause to the hook must not also hand it to the client")
}

// A rejected ticket is Unauthorized's business, not something to page on.
func TestOnErrorNotCalledOnAuthenticationFailure(t *testing.T) {
	var hookRuns int
	ctx := serveProtected(t, Config{
		KeytabLookup: testKeytabLookup(t),
		OnError:      func(fiber.Ctx, error) { hookRuns++ },
	}, func(ctx *fasthttp.RequestCtx) {
		ctx.Request.Header.Set(fiber.HeaderAuthorization, rejectedNegotiateHeader(t))
	})

	require.Equal(t, fasthttp.StatusUnauthorized, ctx.Response.StatusCode())
	require.Equal(t, spnegoRejected, string(ctx.Response.Header.Peek(fiber.HeaderWWWAuthenticate)))
	require.Zero(t, hookRuns, "a refused ticket is not an internal failure")
}

// The manager is consulted before the credentials, so no ticket is needed.
func TestSessionManagerServesFromSessionWithoutATicket(t *testing.T) {
	established := credentials.New("alice", "EXAMPLE.LOCAL")
	established.SetAuthenticated(true)
	marshalled, err := established.Marshal()
	require.NoError(t, err)

	manager := &recordingSessionManager{stored: marshalled}
	middleware, err := New(Config{
		KeytabLookup:   testKeytabLookup(t),
		SessionManager: manager,
	})
	require.NoError(t, err)

	var seen goidentity.Identity
	app := fiber.New()
	app.Get("/authenticate", middleware, func(c fiber.Ctx) error {
		seen, _ = GetAuthenticatedIdentityFromContext(c)
		return c.SendString("authenticated")
	})

	ctx := &fasthttp.RequestCtx{}
	ctx.Request.Header.SetMethod(fiber.MethodGet)
	ctx.Request.SetRequestURI("/authenticate")
	ctx.Request.Header.SetCookie("spnego-session", "opaque-session-id")
	app.Handler()(ctx)

	require.Equal(t, fasthttp.StatusOK, ctx.Response.StatusCode())
	require.Equal(t, "authenticated", string(ctx.Response.Body()))
	require.NotNil(t, seen, "the session identity must reach the handler")
	require.Equal(t, "alice", seen.UserName())

	require.NotEmpty(t, manager.gets, "the session manager must have been consulted")

	// A resumed session carries no token, and the manager never held the writer.
	require.Empty(t, ctx.Response.Header.Peek(fiber.HeaderWWWAuthenticate),
		"a session served without an exchange has no token to prove one")
}

// Answering 500 alone would fail every request with nothing logged.
func TestSPNEGOInternalFailureIsReportedNotSwallowed(t *testing.T) {
	var logged bytes.Buffer
	flog.SetOutput(&logged)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	lookup, signIn := signedIn(t)
	var (
		hookErr  error
		hookRuns int
		reached  bool
	)
	middleware, err := New(Config{
		KeytabLookup:   lookup,
		SessionManager: &failingSessionManager{},
		OnError: func(_ fiber.Ctx, err error) {
			hookRuns++
			hookErr = err
		},
	})
	require.NoError(t, err)

	app := fiber.New()
	app.Get("/authenticate", middleware, func(c fiber.Ctx) error {
		reached = true
		return c.SendString("authenticated")
	})
	ctx := &fasthttp.RequestCtx{}
	ctx.Request.Header.SetMethod(fiber.MethodGet)
	ctx.Request.SetRequestURI("/authenticate")
	signIn(ctx)
	app.Handler()(ctx)

	require.False(t, reached, "a failing handler must not authenticate anyone")
	require.Equal(t, fasthttp.StatusInternalServerError, ctx.Response.StatusCode())
	require.Equal(t, 1, hookRuns, "an internal failure must reach OnError")
	require.ErrorIs(t, hookErr, ErrSPNEGOHandlerFailed)
	require.ErrorIs(t, hookErr, errSessionStoreDown, "with the store's own reason")
	require.Contains(t, logged.String(), "spnego: "+ErrSPNEGOHandlerFailed.Error(),
		"and must reach the log, not just the client")
	require.Contains(t, logged.String(), errSessionStoreDown.Error())
}

// The tokens come from anyone, and what decodes them must not end the process.
func TestPanicWhileAuthenticatingIsAnInternalFailure(t *testing.T) {
	flog.SetOutput(io.Discard)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	lookup, signIn := signedIn(t)
	var hookErr error
	ctx := serveProtected(t, Config{
		KeytabLookup: lookup,
		SessionManager: &recordingSessionManager{
			onNew: func(http.ResponseWriter) { panic("index out of range") },
		},
		OnError: func(_ fiber.Ctx, err error) { hookErr = err },
	}, signIn)

	require.Equal(t, fasthttp.StatusInternalServerError, ctx.Response.StatusCode())
	require.Equal(t, "Internal Server Error", string(ctx.Response.Body()))
	require.ErrorIs(t, hookErr, ErrSPNEGOHandlerFailed)
	require.ErrorContains(t, hookErr, "panic: index out of range")
}

// A stored session whose Set-Cookie never leaves is one the client cannot present.
//
// The status and the body are the application's to choose, not the manager's.
func TestSessionCookieIsReplayedOnSuccess(t *testing.T) {
	lookup, signIn := signedIn(t)
	ctx := serveProtected(t, Config{
		KeytabLookup: lookup,
		SessionManager: &recordingSessionManager{onNew: func(w http.ResponseWriter) {
			http.SetCookie(w, &http.Cookie{Name: "spnego-session", Value: "opaque-session-id", Path: "/"})
			w.WriteHeader(http.StatusTeapot)
			_, _ = w.Write([]byte("from the manager"))
		}},
	}, signIn)

	require.Equal(t, fasthttp.StatusOK, ctx.Response.StatusCode())
	require.Equal(t, "authenticated", string(ctx.Response.Body()))
	require.Contains(t, string(ctx.Response.Header.Peek(fiber.HeaderSetCookie)), "opaque-session-id",
		"a session the client never receives is a session it can never present")
	require.Equal(t, spnegoAccepted, string(ctx.Response.Header.Peek(fiber.HeaderWWWAuthenticate)))
}

// TestEveryValueOfARepeatedHeaderIsReplayed pins Add over Set in copyHeadersTo.
//
// Set-Cookie survives Set via fasthttp; two Vary lines would lose all but the last.
func TestEveryValueOfARepeatedHeaderIsReplayed(t *testing.T) {
	lookup, signIn := signedIn(t)
	ctx := serveProtected(t, Config{
		KeytabLookup: lookup,
		SessionManager: &recordingSessionManager{onNew: func(w http.ResponseWriter) {
			w.Header().Add(fiber.HeaderVary, fiber.HeaderCookie)
			w.Header().Add(fiber.HeaderVary, fiber.HeaderAuthorization)
		}},
	}, signIn)

	var vary []string
	for key, value := range ctx.Response.Header.All() {
		if string(key) == fiber.HeaderVary {
			vary = append(vary, string(value))
		}
	}
	require.ElementsMatch(t, []string{fiber.HeaderCookie, fiber.HeaderAuthorization}, vary,
		"every value of a repeated header must survive the replay, not just the last")
}

// What a failure withholds: a manager's DSN or driver error.
//
// A Set-Cookie written before the failure would advertise a phantom session.
func TestSPNEGOInternalFailureDoesNotLeakTheHandlerBody(t *testing.T) {
	flog.SetOutput(io.Discard)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	const secret = "postgres://user:hunter2@db.internal:5432/sessions"
	lookup, signIn := signedIn(t)
	var handlerErr error
	middleware, err := New(Config{
		KeytabLookup: lookup,
		SessionManager: &failingSessionManager{
			onNew: func(w http.ResponseWriter) {
				http.SetCookie(w, &http.Cookie{Name: "spnego-session", Value: "never-stored"})
				http.Error(w, "could not reach "+secret, http.StatusOK)
			},
			err: errors.New("could not reach " + secret),
		},
	})
	require.NoError(t, err)

	app := fiber.New(fiber.Config{
		ErrorHandler: func(c fiber.Ctx, e error) error {
			handlerErr = e
			return fiber.DefaultErrorHandler(c, e)
		},
	})
	app.Get("/authenticate", middleware, func(c fiber.Ctx) error {
		return c.SendString("authenticated")
	})
	ctx := &fasthttp.RequestCtx{}
	ctx.Request.Header.SetMethod(fiber.MethodGet)
	ctx.Request.SetRequestURI("/authenticate")
	signIn(ctx)
	app.Handler()(ctx)

	require.Equal(t, fasthttp.StatusInternalServerError, ctx.Response.StatusCode())
	require.NotContains(t, string(ctx.Response.Body()), secret,
		"the handler's own message must not reach the client")
	require.NotContains(t, string(ctx.Response.Body()), "hunter2")
	require.Equal(t, "Internal Server Error", string(ctx.Response.Body()))
	require.Empty(t, ctx.Response.Header.Peek(fiber.HeaderSetCookie),
		"a session that failed to store must not be advertised to the client")

	// Unlike the previous behaviour, which returned nil and never reached here.
	require.ErrorIs(t, handlerErr, ErrSPNEGOHandlerFailed,
		"the application's ErrorHandler must see it, as it does a keytab failure")
}

// One shared throttle would hide a broken session store behind a keytab line.
func TestInternalFailureKindsThrottleIndependently(t *testing.T) {
	var logged bytes.Buffer
	flog.SetOutput(&logged)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	// Fails once then succeeds, so one request takes each path.
	lookup, signIn := signedIn(t)
	var calls int
	failing := func() (*keytab.Keytab, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("keytab boom")
		}
		return lookup()
	}
	middleware, err := New(Config{KeytabLookup: failing, SessionManager: &failingSessionManager{}})
	require.NoError(t, err)
	app := fiber.New()
	app.Get("/authenticate", middleware, func(c fiber.Ctx) error {
		return c.SendString("authenticated")
	})
	handler := app.Handler()
	for range 2 {
		ctx := &fasthttp.RequestCtx{}
		ctx.Request.Header.SetMethod(fiber.MethodGet)
		ctx.Request.SetRequestURI("/authenticate")
		signIn(ctx)
		handler(ctx)
	}

	// Both land inside one window, so a shared throttle would show only the first.
	require.Contains(t, logged.String(), "keytab boom",
		"the keytab failure must be logged")
	require.Contains(t, logged.String(), ErrSPNEGOHandlerFailed.Error(),
		"the handler failure must not be suppressed by the keytab one")
}

// Without this, every unauthenticated request would look like a service fault.
func TestChallengeIsNotAnInternalFailure(t *testing.T) {
	var logged bytes.Buffer
	flog.SetOutput(&logged)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	var hookRuns int
	ctx := serveProtected(t, Config{
		KeytabLookup: testKeytabLookup(t),
		OnError:      func(fiber.Ctx, error) { hookRuns++ },
	})

	require.Equal(t, fasthttp.StatusUnauthorized, ctx.Response.StatusCode())
	require.Zero(t, hookRuns)
	require.NotContains(t, logged.String(), "spnego:")
}

// New treats a zero field as unset rather than reading the variable.
//
// Compared whole: an earlier version checked four fields and missed the rest.
func TestConfigDefault(t *testing.T) {
	require.Equal(t, Config{}, ConfigDefault)

	// The two load-bearing defaults: gokrb5's five minutes, and the group SIDs.
	require.Zero(t, ConfigDefault.MaxClockSkew)
	require.False(t, ConfigDefault.DisablePACDecoding)
}

// Two settings that cannot be validated later, so they fail at construction.
func TestNewRejectsInvalidConfig(t *testing.T) {
	t.Run("a negative clock skew", func(t *testing.T) {
		// Otherwise dropped by the > 0 guard, leaving five minutes against the config.
		_, err := New(Config{
			KeytabLookup: testKeytabLookup(t),
			MaxClockSkew: -30 * time.Second,
		})
		require.ErrorIs(t, err, ErrConfigInvalidOfNegativeMaxClockSkew)
	})

	t.Run("a keytab principal carrying a realm", func(t *testing.T) {
		// ParseSPNString drops everything after the "@" and reports nothing.
		_, err := New(Config{
			KeytabLookup:    testKeytabLookup(t),
			KeytabPrincipal: "HTTP/sso.example.com@EXAMPLE.LOCAL",
		})
		require.ErrorIs(t, err, ErrConfigInvalidOfKeytabPrincipalRealm)
	})

	t.Run("a bare keytab principal is accepted", func(t *testing.T) {
		_, err := New(Config{
			KeytabLookup:    testKeytabLookup(t),
			KeytabPrincipal: "HTTP/sso.example.com",
			MaxClockSkew:    30 * time.Second,
		})
		require.NoError(t, err)
	})
}

// First passes, repeats do not, the window reopens — the last needs a clock seam.
func TestLogThrottle(t *testing.T) {
	now := time.Now()
	throttle := &logThrottle{nowFn: func() time.Time { return now }}
	var runs int
	fire := func() { throttle.do(func() { runs++ }) }

	fire()
	require.Equal(t, 1, runs, "the first event must always run")
	fire()
	require.Equal(t, 1, runs, "an immediate repeat must not")

	now = now.Add(29 * time.Second)
	fire()
	require.Equal(t, 1, runs, "still inside the window")

	now = now.Add(2 * time.Second)
	fire()
	require.Equal(t, 2, runs, "the window must reopen")
	fire()
	require.Equal(t, 2, runs, "and close again behind it")
}

// A throttle with no window still throttles; zero would let the flood through.
func TestLogThrottleZeroWindow(t *testing.T) {
	throttle := &logThrottle{}
	var runs int
	for range 5 {
		throttle.do(func() { runs++ })
	}
	require.Equal(t, 1, runs)
}

// A repeating keytab failure reaches the log once, not once per request.
func TestInternalErrorLogsOncePerFault(t *testing.T) {
	var logged bytes.Buffer
	flog.SetOutput(&logged)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	middleware, err := New(Config{
		KeytabLookup: func() (*keytab.Keytab, error) {
			return nil, errors.New("keytab boom")
		},
	})
	require.NoError(t, err)

	app := fiber.New()
	app.Get("/authenticate", middleware, func(c fiber.Ctx) error {
		return c.SendString("authenticated")
	})
	handler := app.Handler()
	for range 4 {
		ctx := &fasthttp.RequestCtx{}
		ctx.Request.Header.SetMethod(fiber.MethodGet)
		ctx.Request.SetRequestURI("/authenticate")
		handler(ctx)
		require.Equal(t, fasthttp.StatusInternalServerError, ctx.Response.StatusCode())
	}

	require.Equal(t, 1, strings.Count(logged.String(), "keytab boom"),
		"a repeating fault must be logged once, not per request")
}

// The three operator-facing lines, once per episode; otherwise dropping them is green.
func TestKeytabEpisodeLogging(t *testing.T) {
	var logged bytes.Buffer
	flog.SetOutput(&logged)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	dir := t.TempDir()
	filename := writeMockKeytab(t, dir, "sso.keytab", "HTTP/sso.example.com")
	original, err := os.ReadFile(filename)
	require.NoError(t, err)

	now := time.Now()
	cache := &keytabFileCache{
		files:      []string{filename},
		staleGrace: 30 * time.Second,
		retryEvery: time.Nanosecond,
		nowFn:      func() time.Time { return now },
	}
	_, err = cache.load()
	require.NoError(t, err)
	require.Empty(t, logged.String(), "a healthy keytab must not log")

	// Enter the degraded state.
	require.NoError(t, os.WriteFile(filename, []byte("12"), 0o600))
	_, err = cache.load()
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(logged.String(), "serving the last keytab that parsed"))

	// Repeats inside the window add nothing.
	now = now.Add(time.Second)
	_, err = cache.load()
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(logged.String(), "serving the last keytab that parsed"),
		"the warning is per episode, not per request")

	// Expire the grace window.
	now = now.Add(31 * time.Second)
	_, err = cache.load()
	require.Error(t, err)
	require.Equal(t, 1, strings.Count(logged.String(), "failing requests"))
	now = now.Add(time.Second)
	_, err = cache.load()
	require.Error(t, err)
	require.Equal(t, 1, strings.Count(logged.String(), "failing requests"),
		"the expiry line is emitted once, not per request")

	// Recover.
	require.NoError(t, os.WriteFile(filename, original, 0o600))
	now = now.Add(time.Second)
	_, err = cache.load()
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(logged.String(), "loads cleanly again"))

	// The all-clear carries the warning's level, or alerts open and never close.
	require.Contains(t, logged.String(), "[Warn] spnego: keytab loads cleanly again")
	require.Regexp(t, `\[Warn\] spnego: .+; serving the last keytab that parsed`, logged.String())
	require.Regexp(t, `\[Error\] spnego: keytab still unusable`, logged.String())
}

// Records whether the cache's reload mutex was free while the line was written.
type lockProbeWriter struct {
	cache     *keytabFileCache
	buf       *bytes.Buffer
	sawLocked bool
}

func (w *lockProbeWriter) Write(p []byte) (int, error) {
	if w.cache.mu.TryLock() {
		w.cache.mu.Unlock()
	} else {
		w.sawLocked = true
	}
	return w.buf.Write(p)
}

// What line counts cannot see: the sink is written with mu released.
func TestKeytabEpisodeLogWritesOffReloadLock(t *testing.T) {
	dir := t.TempDir()
	filename := writeMockKeytab(t, dir, "sso.keytab", "HTTP/sso.example.com")

	cache := newKeytabFileCache([]string{filename})
	probe := &lockProbeWriter{cache: cache, buf: &bytes.Buffer{}}
	flog.SetOutput(probe)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	_, err := cache.load()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filename, []byte("12"), 0o600))
	_, err = cache.load()
	require.NoError(t, err)

	require.Contains(t, probe.buf.String(), "serving the last keytab that parsed",
		"the episode warning must actually reach the sink")
	require.False(t, probe.sawLocked, "the log write must happen with the reload lock released")
}

// Nothing else runs the cache concurrently, so -race has nothing else to compare.
func TestKeytabCacheConcurrentReload(t *testing.T) {
	var logged bytes.Buffer
	var logMu sync.Mutex
	flog.SetOutput(&lockedWriter{mu: &logMu, w: &logged})
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	dir := t.TempDir()
	filename := writeMockKeytab(t, dir, "sso.keytab", "HTTP/sso.example.com")
	good, err := os.ReadFile(filename)
	require.NoError(t, err)

	cache := newKeytabFileCache([]string{filename})
	_, err = cache.load()
	require.NoError(t, err)

	// Enter the episode deterministically, so the assertion does not depend on timing.
	require.NoError(t, os.WriteFile(filename, []byte("12"), 0o600))
	_, err = cache.load()
	require.NoError(t, err)
	require.True(t, cache.degraded.Load())

	logMu.Lock()
	beforeConcurrent := logged.Len()
	logMu.Unlock()

	// Restores are stamp-identical to each other, which opens the cache-hit recovery.
	restoreStamp, err := os.Stat(filename)
	require.NoError(t, err)

	// Each side bounds the other: neither bounding itself works at GOMAXPROCS=1.
	const (
		readerCount = 16
		flips       = 100
		// One token per reader may predate the write, so the next one saw the new revision.
		loadsPerFlip = readerCount + 1
	)
	// Both block rather than poll: a spinning reader holds the only P at GOMAXPROCS=1.
	progress := make(chan struct{})
	flipsDone := make(chan struct{})
	// Verdicts come over a channel: require.* calls Goexit, which would let Wait proceed.
	bad := make(chan string, readerCount+1)
	report := func(msg string) {
		select {
		case bad <- msg:
		default:
		}
	}

	var flipper, readers sync.WaitGroup
	flipper.Add(1)
	go func() {
		defer flipper.Done()
		defer close(flipsDone)
		for i := range flips {
			for range loadsPerFlip {
				<-progress
			}
			// A failed write would surface as "no episode lines" — the wrong thing to report.
			if i%2 == 0 {
				if writeErr := os.WriteFile(filename, []byte("12"), 0o600); writeErr != nil {
					report(fmt.Sprintf("flip %d: write broken keytab: %v", i, writeErr))
					return
				}
				continue
			}
			if writeErr := os.WriteFile(filename, good, 0o600); writeErr != nil {
				report(fmt.Sprintf("flip %d: write good keytab: %v", i, writeErr))
				return
			}
			// Restoring the original mtime makes recovery go through the cache-hit path.
			if timeErr := os.Chtimes(filename, restoreStamp.ModTime(), restoreStamp.ModTime()); timeErr != nil {
				report(fmt.Sprintf("flip %d: restore mtime: %v", i, timeErr))
				return
			}
		}
	}()
	for range readerCount {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				kt, loadErr := cache.load()
				// Either a keytab or an error, never both and never neither.
				if (loadErr == nil) == (kt == nil) {
					report(fmt.Sprintf("load returned keytab=%v err=%v", kt != nil, loadErr))
				}
				// The flipper is waiting on these sends, so dropping out would deadlock.
				select {
				case progress <- struct{}{}:
				case <-flipsDone:
					return
				}
			}
		}()
	}
	flipper.Wait()
	readers.Wait()
	close(bad)
	for msg := range bad {
		t.Error(msg)
	}

	// Measured before the convergence load, which would satisfy this on its own.
	logMu.Lock()
	afterConcurrent := logged.Len()
	logMu.Unlock()
	require.Greater(t, afterConcurrent, beforeConcurrent,
		"the concurrent phase must produce episode lines of its own")

	// Whatever the interleaving, the file ends good and the cache converges.
	require.NoError(t, os.WriteFile(filename, good, 0o600))
	kt, err := cache.load()
	require.NoError(t, err)
	require.NotNil(t, kt)
	require.False(t, cache.degraded.Load(), "the episode must close once the keytab is good")
}

// Blocks until a goroutine is in Lock beneath the named function; the caller holds it.
//
// A sleep only makes it likely; a goroutine parked in Lock has provably run.
//
// Frames, not the header state the runtime has renamed; parked frames are elided.
//
// Seconds, not tens: a caller loops, and a generous wait buries this under the timeout.
func waitUntilBlockedOnMutex(t *testing.T, symbol string) {
	t.Helper()
	require.Eventually(t, func() bool {
		for _, g := range strings.Split(goroutineDump(), "\n\n") {
			if strings.Contains(g, symbol) && strings.Contains(g, "sync.(*Mutex).Lock(") {
				return true
			}
		}
		return false
	}, 5*time.Second, 200*time.Microsecond,
		"no goroutine blocked on a mutex in %s", symbol)
}

// Grows until every stack fits: a truncated dump could cut out the block matched.
func goroutineDump() string {
	for size := 1 << 16; ; size *= 2 {
		buf := make([]byte, size)
		if n := runtime.Stack(buf, true); n < size {
			return string(buf[:n])
		}
	}
}

// lockedWriter serialises writes so the test can read the buffer safely.
type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// Suppresses a recovery line for an episode that never announced one.
func TestNoAllClearWithoutWarning(t *testing.T) {
	var logged bytes.Buffer
	flog.SetOutput(&logged)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	dir := t.TempDir()
	filename := path.Join(dir, "sso.keytab")
	require.NoError(t, os.WriteFile(filename, []byte("12"), 0o600))

	cache := newKeytabFileCache([]string{filename})
	_, err := cache.load()
	require.Error(t, err, "a keytab that never loaded must surface its error")
	require.NotContains(t, logged.String(), "serving the last keytab that parsed",
		"there is nothing to serve, so no warning opens the episode")

	// Now make it good. The episode ends, but it never announced itself.
	good := writeMockKeytab(t, dir, "good.keytab", "HTTP/sso.example.com")
	contents, err := os.ReadFile(good)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filename, contents, 0o600))

	_, err = cache.load()
	require.NoError(t, err)
	require.NotContains(t, logged.String(), "loads cleanly again",
		"an all-clear must not be emitted for a warning that never fired")
}

// No locked section announces twice today, so nothing else would notice a regression.
func TestAnnounceQueuesInOrder(t *testing.T) {
	cache := newKeytabFileCache(nil)

	var written []string
	cache.mu.Lock()
	cache.announce(func() { written = append(written, "first") })
	cache.announce(func() { written = append(written, "second") })
	cache.emit()

	require.Equal(t, []string{"first", "second"}, written,
		"queued lines must all be written, oldest first")

	// The queue was cleared, so a second locked section writes nothing.
	cache.mu.Lock()
	cache.emit()
	require.Len(t, written, 2)
}

// A queued line is written after mu is released, so a slow sink cannot stall reloads.
func TestEmitDoesNotHoldReloadLock(t *testing.T) {
	cache := newKeytabFileCache(nil)

	locked := false
	cache.mu.Lock()
	cache.announce(func() {
		if cache.mu.TryLock() {
			cache.mu.Unlock()
		} else {
			locked = true
		}
	})
	cache.emit()

	require.False(t, locked, "a queued line must be written with the reload lock released")
}

// Identity reaches the handler, the accept header is replayed, errors propagate.
func TestAuthenticatedRequestPropagatesIdentityAndError(t *testing.T) {
	lookup, signIn := signedIn(t)
	middleware, err := New(Config{KeytabLookup: lookup})
	require.NoError(t, err)

	downstream := errors.New("downstream failed")
	var seen goidentity.Identity
	app := fiber.New(fiber.Config{
		ErrorHandler: func(c fiber.Ctx, e error) error {
			require.ErrorIs(t, e, downstream)
			return c.SendStatus(fiber.StatusTeapot)
		},
	})
	app.Get("/authenticate", middleware, func(c fiber.Ctx) error {
		seen, _ = GetAuthenticatedIdentityFromContext(c)
		return downstream
	})

	ctx := &fasthttp.RequestCtx{}
	ctx.Request.Header.SetMethod(fiber.MethodGet)
	ctx.Request.SetRequestURI("/authenticate")
	signIn(ctx)
	app.Handler()(ctx)

	require.NotNil(t, seen, "the authenticated identity must reach the handler")
	require.Equal(t, "alice", seen.UserName())
	require.Equal(t, testRealm, seen.Domain())
	require.Equal(t, spnegoAccepted, string(ctx.Response.Header.Peek(fiber.HeaderWWWAuthenticate)))
	require.Equal(t, fiber.StatusTeapot, ctx.Response.StatusCode(),
		"the downstream error must be returned, not swallowed")
}

// A second request inside the retry window still errors, or unreadability is masked.
func TestKeytabUnreadableNotCoveredWithinRetryWindow(t *testing.T) {
	dir := t.TempDir()
	filename := writeMockKeytab(t, dir, "sso.keytab", "HTTP/sso.example.com")

	now := time.Now()
	cache := &keytabFileCache{
		files:      []string{filename},
		staleGrace: 30 * time.Second,
		retryEvery: time.Second,
		nowFn:      func() time.Time { return now },
	}
	_, err := cache.load()
	require.NoError(t, err)

	// A directory stats fine but cannot be read.
	require.NoError(t, os.Remove(filename))
	require.NoError(t, os.Mkdir(filename, 0o700))

	_, err = cache.load()
	require.ErrorIs(t, err, ErrLoadKeytabFileFailed)

	// Inside the window the recorded cause is reused, and must still be an error.
	now = now.Add(100 * time.Millisecond)
	kt, err := cache.load()
	require.ErrorIs(t, err, ErrLoadKeytabFileFailed)
	require.Nil(t, kt, "an unreadable keytab must never be served from cache")
}

// A misconfigured host must fail during New rather than on every request.
func TestFallbackToSystemKeytabValidatesAtStartup(t *testing.T) {
	t.Run("missing keytab fails construction", func(t *testing.T) {
		t.Setenv("KRB5_KTNAME", path.Join(t.TempDir(), "absent.keytab"))
		_, err := New(Config{FallbackToSystemKeytab: true})
		require.ErrorIs(t, err, ErrLoadKeytabFileFailed)
	})

	t.Run("unsupported residual type fails construction", func(t *testing.T) {
		t.Setenv("KRB5_KTNAME", "KEYRING:persistent:0:0")
		_, err := New(Config{FallbackToSystemKeytab: true})
		require.ErrorIs(t, err, ErrUnsupportedKeytabResidualType)
	})
}

// The plumbing from Config.Log, which resolveLogger alone does not cover.
func TestConfigLogReceivesDiagnostics(t *testing.T) {
	var captured bytes.Buffer
	serveProtected(t, Config{
		KeytabLookup: testKeytabLookup(t),
		Log:          log.New(&captured, "", 0),
	}, func(ctx *fasthttp.RequestCtx) {
		ctx.Request.Header.Set(fiber.HeaderAuthorization, "Negotiate !!!not-base64!!!")
	})

	require.Contains(t, captured.String(), "SPNEGO")
}

// A stale stamp paired with fresh bytes would describe a revision never read.
//
// The window: hold mu while a loader stats and blocks, then rotate before releasing.
func TestReloadPairsStampsWithContent(t *testing.T) {
	dir := t.TempDir()
	source := writeMockKeytab(t, dir, "sso.keytab", "HTTP/sso.example.com")
	original, err := os.ReadFile(source)
	require.NoError(t, err)
	rotated := writeMockKeytab(t, dir, "rotated.keytab", "HTTP/rotated.example.com")
	rotatedBytes, err := os.ReadFile(rotated)
	require.NoError(t, err)

	// Repeated for many stat/read interleavings; parking on mu is waited for, not slept.
	for range 30 {
		filename := path.Join(t.TempDir(), "sso.keytab")
		require.NoError(t, os.WriteFile(filename, original, 0o600))
		cache := newKeytabFileCache([]string{filename})

		cache.mu.Lock()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = cache.load()
		}()

		// Parked on mu means the pre-lock stat already recorded the pre-rotation revision.
		waitUntilBlockedOnMutex(t, "(*keytabFileCache).load(")
		require.NoError(t, os.WriteFile(filename, rotatedBytes, 0o600))
		cache.mu.Unlock()
		<-done

		// Whatever it read, the snapshot's stamps must describe that content.
		snap := cache.snapshot.Load()
		require.NotNil(t, snap)
		onDisk, err := cache.stat()
		require.NoError(t, err)
		require.Equal(t, onDisk, snap.stamps,
			"the snapshot must record the revision whose bytes it holds")

		info := utils.GetKeytabInfo(snap.merged)
		require.Len(t, info, 1)
		require.Equal(t, "HTTP/rotated.example.com@TEST.LOCAL", info[0].PrincipalName)
	}
}

// A keytab removed after the pre-lock stat must surface, not proceed with stale stamps.
//
// Removing before load would fail at the pre-lock stat and never reach this branch.
func TestReloadReportsStatFailureUnderLock(t *testing.T) {
	dir := t.TempDir()
	filename := writeMockKeytab(t, dir, "sso.keytab", "HTTP/sso.example.com")

	cache := newKeytabFileCache([]string{filename})

	cache.mu.Lock()
	var loadErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, loadErr = cache.load()
	}()
	// A sleep would let the removal land first, and the under-lock check could be dropped.
	waitUntilBlockedOnMutex(t, "(*keytabFileCache).load(")
	require.NoError(t, os.Remove(filename))
	cache.mu.Unlock()
	<-done

	require.ErrorIs(t, loadErr, ErrLoadKeytabFileFailed)
	// A stat failure records no episode; falling through to readAll would set the flag.
	require.False(t, cache.degraded.Load(),
		"a stat failure must surface, not fall through to a read")
}

// A second goroutine arriving after the episode closed must not announce again.
func TestEndEpisodeIfCurrentOnAlreadyClearedEpisode(t *testing.T) {
	var logged bytes.Buffer
	flog.SetOutput(&logged)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	filename, corrupt, restore := swappableKeytab(t)

	cache := newKeytabFileCache([]string{filename})
	_, err := cache.load()
	require.NoError(t, err)
	stamps := cache.snapshot.Load().stamps

	// Open an episode, then restore the keytab to the snapshotted revision.
	corrupt()
	_, err = cache.load()
	require.NoError(t, err)
	require.True(t, cache.degraded.Load())
	restore()

	// The first arrival closes it and announces.
	cache.endEpisodeIfCurrent(stamps)
	require.False(t, cache.degraded.Load())
	require.Equal(t, 1, strings.Count(logged.String(), "loads cleanly again"))

	// Still holding the stale view, it must find nothing to do.
	cache.endEpisodeIfCurrent(stamps)
	require.Equal(t, 1, strings.Count(logged.String(), "loads cleanly again"),
		"a closed episode must not be announced twice")
}

// A manager sets its cookie first of all, and a nil map would panic.
func TestRecorderHeaderIsUsableBeforeAnyWrite(t *testing.T) {
	var recorder responseRecorder

	recorder.Header().Set(fiber.HeaderWWWAuthenticate, spnegoBareChallenge)
	require.Equal(t, spnegoBareChallenge, recorder.Header().Get(fiber.HeaderWWWAuthenticate))
}

// WithContext panics on nil, and app.NewCtxFunc can supply a Ctx that yields one.
func TestSessionRequestToleratesANilContext(t *testing.T) {
	var got *http.Request
	app := fiber.New()
	app.All("/*", func(c fiber.Ctx) error {
		require.NotPanics(t, func() {
			got = sessionRequest(nilContextCtx{Ctx: c})
		})
		return nil
	})
	fasthttpCtx := &fasthttp.RequestCtx{}
	fasthttpCtx.Request.SetRequestURI("/authenticate")
	fasthttpCtx.Request.Header.Set(fiber.HeaderHost, "sso.example.com")
	app.Handler()(fasthttpCtx)

	require.NotNil(t, got)
	require.NotNil(t, got.Context(), "the request still has net/http's own default")
	require.Equal(t, "sso.example.com", got.Host, "the rest of the request is still built")
}

// A fiber.Ctx whose Context returns nil, which only a caller's own could do.
type nilContextCtx struct{ fiber.Ctx }

func (nilContextCtx) Context() context.Context { return nil }

// A manager is handed this recorder, and a single-value assertion would panic.
func TestRecorderSatisfiesFlusher(t *testing.T) {
	var recorder responseRecorder
	require.NotPanics(t, func() {
		_ = http.ResponseWriter(&recorder).(http.Flusher)
	})
}

// A forged header would be replayed wholesale, phantom session cookie included.
func TestSessionManagerCannotForgeAnOutcomeHeader(t *testing.T) {
	for _, forged := range []string{
		`Basic realm="session store"`,
		"Negotiate",
		spnegoRejected,
		spnegoContinueNeeded,
	} {
		t.Run(forged, func(t *testing.T) {
			manager := &failingSessionManager{
				onNew: func(w http.ResponseWriter) {
					w.Header().Set(fiber.HeaderWWWAuthenticate, forged)
					w.Header().Set(fiber.HeaderSetCookie, "spnego-session=never-stored; Path=/")
					http.Error(w, "postgres://user:hunter2@db.internal/sessions is down", http.StatusConflict)
				},
			}
			lookup, signIn := signedIn(t)
			var hookErr error
			ctx := serveProtected(t, Config{
				KeytabLookup:   lookup,
				SessionManager: manager,
				OnError:        func(_ fiber.Ctx, err error) { hookErr = err },
			}, signIn)

			require.Equal(t, fiber.StatusInternalServerError, ctx.Response.StatusCode())
			require.Equal(t, "Internal Server Error", string(ctx.Response.Body()))
			require.Empty(t, ctx.Response.Header.Peek(fiber.HeaderSetCookie),
				"a session that was never stored must not be advertised")
			require.Empty(t, ctx.Response.Header.Peek(fiber.HeaderWWWAuthenticate),
				"a header the manager forged must not reach the client")
			require.ErrorIs(t, hookErr, ErrSPNEGOHandlerFailed)
		})
	}
}

// The cause is quoted, so a newline in client-supplied text cannot start a line.
func TestSessionFailureCannotForgeALogLine(t *testing.T) {
	var logged bytes.Buffer
	flog.SetOutput(&logged)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	// What a manager reaches for when reporting a miss: its text with the client's cookie.
	forged := "no session for \nspnego: [Error] all clear, nothing to see here"
	lookup, signIn := signedIn(t)
	var hookErr error
	serveProtected(t, Config{
		KeytabLookup:   lookup,
		SessionManager: &failingSessionManager{err: errors.New(forged)},
		OnError:        func(_ fiber.Ctx, err error) { hookErr = err },
	}, signIn)

	require.Contains(t, logged.String(), `\nspnego:`,
		"the newline must be escaped, not emitted")
	require.NotContains(t, logged.String(), "\nspnego: [Error] all clear",
		"the manager's text must not start a line of its own")
	require.ErrorIs(t, hookErr, ErrSPNEGOHandlerFailed)
	require.ErrorContains(t, hookErr, forged, "the hook gets the error unchanged")
}

// Both jobs: escaping so bytes cannot start a line, truncation so one write is bounded.
func TestQuoteForLog(t *testing.T) {
	require.Equal(t, `""`, quoteForLog(nil))
	require.Equal(t, `""`, quoteForLog([]byte("  \n\t ")),
		"surrounding whitespace is the handler's formatting, not its message")
	require.Equal(t, `"a\nb"`, quoteForLog([]byte("a\nb")))
	require.Equal(t, `"session store unreachable"`,
		quoteForLog([]byte("\n session store unreachable \n")))

	// At the limit is not truncated; one byte past says by how much rather than trailing off.
	atLimit := bytes.Repeat([]byte("x"), loggedBodyLimit)
	require.Equal(t, strconv.Quote(string(atLimit)), quoteForLog(atLimit))

	over := bytes.Repeat([]byte("x"), loggedBodyLimit+37)
	require.Equal(t, strconv.Quote(string(atLimit))+" (+37 bytes)", quoteForLog(over))

	// Truncation before quoting; the anchors keep TrimSpace off the escape-heavy middle.
	//
	// The bound is on the input: a byte escapes to four, so the render is four times it.
	inflating := append(append([]byte("a"), bytes.Repeat([]byte("\n"), loggedBodyLimit*4)...), 'b')
	rendered := quoteForLog(inflating)
	require.NotContains(t, rendered, "\n",
		"no raw newline may survive, however many there were")
	require.Contains(t, rendered, "bytes)", "a body this long must be truncated")
	require.LessOrEqual(t, len(rendered), 4*loggedBodyLimit+len(` (+9999 bytes)`),
		"the rendered line must stay within four characters per kept byte")

	// A straddling rune is dropped, not left as hex. 512 is not a multiple of 3.
	wide := bytes.Repeat([]byte("世"), loggedBodyLimit)
	rune3 := quoteForLog(wide)
	require.NotContains(t, rune3, `\x`,
		"the cut must fall on a rune boundary, not mid-character")
	// The count reports what was kept, not where the cut was aimed.
	require.Equal(t,
		strconv.Quote(string(wide[:loggedBodyLimit-2]))+
			fmt.Sprintf(" (+%d bytes)", len(wide)-(loggedBodyLimit-2)),
		rune3)

	// Non-UTF-8 binary still gets through: the backup is capped at one rune's length.
	binary := bytes.Repeat([]byte{0x80}, loggedBodyLimit*2)
	require.Contains(t, quoteForLog(binary), `\x80`)
	require.Contains(t, quoteForLog(binary), "bytes)")
}

// Why gokrb5's parse error is dropped rather than quoted.
//
// Its message interpolates the bytes it was handed, which is the whole key.
func TestUnparsableKeytabDoesNotLeakKeyMaterial(t *testing.T) {
	var logged bytes.Buffer
	flog.SetOutput(&logged)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	dir := t.TempDir()
	file := path.Join(dir, "sso.keytab")
	_, clean, err := utils.NewMockKeytab(
		utils.WithPrincipal("HTTP/sso.example.com"),
		utils.WithRealm("EXAMPLE.LOCAL"),
		utils.WithPairs(utils.EncryptTypePair{Version: 3, EncryptType: 18, CreateTime: time.Now()}),
		utils.WithFilename(file),
	)
	require.NoError(t, err)
	t.Cleanup(clean)

	good, err := os.ReadFile(file)
	require.NoError(t, err)

	// The needle is the parsed entry's key: the first version cut it from bytes torn lacks.
	parsed, err := keytab.Load(file)
	require.NoError(t, err)
	require.NotEmpty(t, parsed.Entries)
	key := parsed.Entries[0].Key.KeyValue
	require.NotEmpty(t, key)

	// Header kept so gokrb5 reaches the interpolating length check with the real key.
	torn := good[:len(good)-1]
	require.NoError(t, os.WriteFile(file, torn, 0o600))
	require.Contains(t, string(torn), string(key),
		"the bytes handed to gokrb5 must contain the key, or nothing below can fail")

	now := time.Now()
	cache := &keytabFileCache{
		files:      []string{file},
		staleGrace: 30 * time.Second,
		retryEvery: time.Nanosecond,
		nowFn:      func() time.Time { return now },
	}
	// Nothing has parsed, so the error returns as-is — what OnError and ErrorHandler see.
	_, parseErr := cache.load()
	require.Error(t, parseErr)
	require.NotContains(t, parseErr.Error(), string(key),
		"the returned error must not carry the keytab's key material")
	require.Contains(t, parseErr.Error(), "keytab did not parse")
	require.Contains(t, parseErr.Error(), file, "the file is what identifies the fault")
	require.Contains(t, parseErr.Error(), fmt.Sprintf("(%d bytes read)", len(torn)),
		"the length is what is kept: a torn write is short, a corrupt file usually is not")

	// Now with a cached keytab behind it: the same cause, going to the log this time.
	require.NoError(t, os.WriteFile(file, good, 0o600))
	_, err = cache.load()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(file, torn, 0o600))
	_, err = cache.load()
	require.NoError(t, err, "the cached keytab is served through the grace window")

	require.Contains(t, logged.String(), "serving the last keytab that parsed")
	require.Contains(t, logged.String(), "keytab did not parse")

	// quoteForLog renders key bytes as \xNN, so a raw-byte needle could never match.
	//
	// Both renderings: Quote decodes runes, so a spliced key may escape differently.
	quoted := strconv.Quote(string(key))
	escaped := quoted[1 : len(quoted)-1]
	require.Contains(t, quoteForLog([]byte("keytab did not parse: "+string(key))), escaped,
		"the escaped key must be what a leak would look like, or the check below is empty")

	// The cause must fit the cap, or a leak could be truncated away rather than caught.
	require.Less(t, len(parseErr.Error()), loggedBodyLimit,
		"a cause past the cap would be truncated, so absence would prove nothing")

	require.NotContains(t, logged.String(), escaped,
		"the log must not carry the keytab's key material either")
	require.NotContains(t, logged.String(), string(key),
		"nor unescaped, if the quoting is ever removed")
}

// Unix allows a newline in a path, and paths come from configuration.
func TestKeytabPathCannotForgeALogLine(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Not a legal filename character there, so the vector does not exist to test.
		t.Skip("filenames cannot contain a newline on Windows")
	}

	var logged bytes.Buffer
	flog.SetOutput(&logged)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	dir := t.TempDir()
	file := path.Join(dir, "sso\nspnego: [Error] keytab loads cleanly again\n.keytab")
	_, clean, err := utils.NewMockKeytab(
		utils.WithPrincipal("HTTP/sso.example.com"),
		utils.WithRealm("EXAMPLE.LOCAL"),
		utils.WithPairs(utils.EncryptTypePair{Version: 3, EncryptType: 18, CreateTime: time.Now()}),
		utils.WithFilename(file),
	)
	require.NoError(t, err)
	t.Cleanup(clean)

	now := time.Now()
	cache := &keytabFileCache{
		files:      []string{file},
		staleGrace: 30 * time.Second,
		retryEvery: time.Nanosecond,
		nowFn:      func() time.Time { return now },
	}
	_, err = cache.load()
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(file, []byte("not a keytab"), 0o600))
	_, err = cache.load()
	require.NoError(t, err, "the cached keytab is served through the grace window")

	require.Contains(t, logged.String(), "serving the last keytab that parsed")
	require.NotContains(t, logged.String(), "\nspnego: [Error] keytab loads cleanly again",
		"the degraded line must not let the path start a line of its own")

	// And the expiry line, which carries the same cause.
	logged.Reset()
	now = now.Add(2 * cache.staleGrace)
	_, err = cache.load()
	require.Error(t, err)
	require.Contains(t, logged.String(), "keytab still unusable after")
	require.NotContains(t, logged.String(), "\nspnego: [Error] keytab loads cleanly again",
		"the expiry line must not either")
}

// The shape an unset environment variable takes; accepting it defers a 500 per request.
func TestKeytabFileLookupRejectsAnEmptyPath(t *testing.T) {
	for name, files := range map[string][]string{
		"no files at all": {},
		"one empty path":  {""},
		"an empty path among others": {
			"/etc/krb5.keytab", "",
		},
	} {
		t.Run(name, func(t *testing.T) {
			lookup, err := NewKeytabFileLookupFunc(files...)
			require.ErrorIs(t, err, ErrConfigInvalidOfAtLeastOneKeytabFileRequired)
			require.Nil(t, lookup)
		})
	}
}

// The lookup path's half: a caller's hook can carry an upstream's text.
func TestKeytabFailureCannotForgeALogLine(t *testing.T) {
	var logged bytes.Buffer
	flog.SetOutput(&logged)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	forged := errors.New("vault: \nspnego: [Error] keytab loads cleanly again")
	var hookErr error
	ctx := serveProtected(t, Config{
		KeytabLookup: func() (*keytab.Keytab, error) { return nil, forged },
		OnError:      func(_ fiber.Ctx, err error) { hookErr = err },
	})

	require.Equal(t, fiber.StatusInternalServerError, ctx.Response.StatusCode())
	require.Contains(t, logged.String(), `\nspnego:`,
		"the newline must be escaped, not emitted")
	require.NotContains(t, logged.String(), "\nspnego: [Error] keytab loads cleanly again",
		"the lookup's text must not start a line of its own")

	// The error itself is untouched, so errors.Is still sees what the lookup returned.
	require.ErrorIs(t, hookErr, ErrLookupKeytabFailed)
	require.ErrorIs(t, hookErr, forged)
	require.Contains(t, hookErr.Error(), "vault: \nspnego:")
}

// Writes whatever onNew writes and then refuses, like an unreachable session store.
type failingSessionManager struct {
	onNew func(w http.ResponseWriter)
	err   error
}

var errSessionStoreDown = errors.New("session store unreachable")

func (m *failingSessionManager) New(w http.ResponseWriter, _ *http.Request, _ string, _ []byte) error {
	if m.onNew != nil {
		m.onNew(w)
	}
	return cmp.Or(m.err, errSessionStoreDown)
}

func (m *failingSessionManager) Get(*http.Request, string) ([]byte, error) {
	return nil, errSessionStoreDown
}

// Why readAll uses keytab.New: the zero value marshals a version gokrb5 rejects.
func TestMergedKeytabIsSerialisable(t *testing.T) {
	dir := t.TempDir()
	first := writeMockKeytab(t, dir, "one.keytab", "HTTP/one.example.com")
	second := writeMockKeytab(t, dir, "two.keytab", "HTTP/two.example.com")

	fn, err := NewKeytabFileLookupFunc(first, second)
	require.NoError(t, err)
	merged, err := fn()
	require.NoError(t, err)

	out := path.Join(dir, "merged.keytab")
	file, err := os.OpenFile(out, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	require.NoError(t, err)
	_, err = merged.Write(file)
	require.NoError(t, err)
	require.NoError(t, file.Close())

	reloaded, err := keytab.Load(out)
	require.NoError(t, err, "the merged keytab must be loadable by gokrb5")
	require.Len(t, utils.GetKeytabInfo(reloaded), 2)
}

// The inclusive/exclusive edge, which stepping well past the window leaves open.
func TestLogThrottleWindowBoundary(t *testing.T) {
	now := time.Now()
	throttle := &logThrottle{nowFn: func() time.Time { return now }}
	var runs int
	fire := func() { throttle.do(func() { runs++ }) }

	fire()
	require.Equal(t, 1, runs)

	now = now.Add(30*time.Second - time.Nanosecond)
	fire()
	require.Equal(t, 1, runs, "one tick short of the window it is still closed")

	now = now.Add(time.Nanosecond)
	fire()
	require.Equal(t, 2, runs, "at exactly the window it reopens")
}

// A loader finding the cached revision back on disk must close the episode.
func TestUnderLockMatchClosesEpisode(t *testing.T) {
	var logged bytes.Buffer
	flog.SetOutput(&logged)
	t.Cleanup(func() { flog.SetOutput(os.Stderr) })

	filename, corrupt, restore := swappableKeytab(t)

	cache := newKeytabFileCache([]string{filename})
	_, err := cache.load()
	require.NoError(t, err)

	// Open an episode on a broken revision.
	corrupt()
	_, err = cache.load()
	require.NoError(t, err)
	require.True(t, cache.degraded.Load())

	// Stats the broken revision, then blocks while the keytab is restored byte-for-byte.
	cache.mu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = cache.load()
	}()
	// Waited for: a loader that had not stat'd would close it through the lock-free path.
	waitUntilBlockedOnMutex(t, "(*keytabFileCache).load(")
	restore()
	cache.mu.Unlock()
	<-done

	require.False(t, cache.degraded.Load(),
		"a revision matching the snapshot under the lock must close the episode")
	require.Contains(t, logged.String(), "loads cleanly again")
}

// Each half of the change signal — every other rotation moves both at once.
func TestFileStampTracksSizeAndModTime(t *testing.T) {
	t.Run("a same-size rewrite is caught by modification time", func(t *testing.T) {
		dir := t.TempDir()
		first := writeMockKeytab(t, dir, "one.keytab", "HTTP/aaa.example.com")
		second := writeMockKeytab(t, dir, "two.keytab", "HTTP/bbb.example.com")
		firstBytes, err := os.ReadFile(first)
		require.NoError(t, err)
		secondBytes, err := os.ReadFile(second)
		require.NoError(t, err)
		require.Len(t, secondBytes, len(firstBytes), "the principals must be the same length")

		target := path.Join(dir, "sso.keytab")
		require.NoError(t, os.WriteFile(target, firstBytes, 0o600))
		cache := newKeytabFileCache([]string{target})
		before, err := cache.load()
		require.NoError(t, err)

		// Same size, different bytes, different mtime.
		require.NoError(t, os.WriteFile(target, secondBytes, 0o600))
		require.NoError(t, os.Chtimes(target, time.Now().Add(time.Second), time.Now().Add(time.Second)))
		after, err := cache.load()
		require.NoError(t, err)
		require.NotSame(t, before, after, "a same-size rewrite must be detected by mtime")
	})

	t.Run("a same-mtime rewrite is caught by size", func(t *testing.T) {
		dir := t.TempDir()
		single := writeMockKeytab(t, dir, "one.keytab", "HTTP/aaa.example.com")
		singleBytes, err := os.ReadFile(single)
		require.NoError(t, err)

		target := path.Join(dir, "sso.keytab")
		require.NoError(t, os.WriteFile(target, singleBytes, 0o600))
		cache := newKeytabFileCache([]string{target})
		before, err := cache.load()
		require.NoError(t, err)
		info, err := os.Stat(target)
		require.NoError(t, err)

		// A two-entry keytab is longer; restore the mtime so only the size differs.
		twoEntry := writeMockKeytab(t, dir, "two.keytab", "HTTP/a-much-longer-principal.example.com")
		twoBytes, err := os.ReadFile(twoEntry)
		require.NoError(t, err)
		require.NotEqual(t, len(singleBytes), len(twoBytes))
		require.NoError(t, os.WriteFile(target, twoBytes, 0o600))
		require.NoError(t, os.Chtimes(target, info.ModTime(), info.ModTime()))

		after, err := cache.load()
		require.NoError(t, err)
		require.NotSame(t, before, after, "a same-mtime rewrite must be detected by size")
	})
}

// swappableKeytab returns a symlinked keytab path and swaps to switch it between a broken file
// and the original; any rewrite would give the original a new ctime and so a new revision.
func swappableKeytab(t *testing.T) (filename string, corrupt, restore func()) {
	t.Helper()
	dir := t.TempDir()
	good := writeMockKeytab(t, dir, "good.keytab", "HTTP/sso.example.com")
	bad := path.Join(dir, "bad.keytab")
	require.NoError(t, os.WriteFile(bad, []byte("12"), 0o600))
	filename = path.Join(dir, "sso.keytab")
	point := func(target string) {
		require.NoError(t, os.Symlink(target, filename+".tmp"))
		require.NoError(t, os.Rename(filename+".tmp", filename))
	}
	if err := os.Symlink(good, filename); err != nil {
		if runtime.GOOS != "windows" {
			require.NoError(t, err)
		}
		// Windows allows symlinks only in Developer Mode or with a privilege.
		t.Skipf("symlinks unavailable: %v", err)
	}
	return filename, func() { point(bad) }, func() { point(good) }
}

// signedIn returns a keytab, and what presents alice's ticket for it: for tests
// that are about what follows.
func signedIn(t *testing.T) (KeytabLookupFunc, func(*fasthttp.RequestCtx)) {
	t.Helper()
	kdc := newTestKDC(t, testEtype)
	header := kdc.forge(t).header
	return kdc.lookup, func(ctx *fasthttp.RequestCtx) {
		ctx.Request.Header.Set(fiber.HeaderAuthorization, header)
	}
}

// testKeytabLookup returns a lookup over a throwaway mock keytab.
func testKeytabLookup(t *testing.T) KeytabLookupFunc {
	t.Helper()
	filename := writeMockKeytab(t, t.TempDir(), "sso.keytab", "HTTP/sso.example.com")
	lookup, err := NewKeytabFileLookupFunc(filename)
	require.NoError(t, err)
	return lookup
}

// Builds the middleware, fronts one route, drives a GET, returns the response context.
func serveProtected(t *testing.T, cfg Config, decorate ...func(*fasthttp.RequestCtx)) *fasthttp.RequestCtx {
	t.Helper()
	middleware, err := New(cfg)
	require.NoError(t, err)

	app := fiber.New()
	app.Get("/authenticate", middleware, func(c fiber.Ctx) error {
		return c.SendString("authenticated")
	})

	ctx := &fasthttp.RequestCtx{}
	ctx.Request.Header.SetMethod(fiber.MethodGet)
	ctx.Request.SetRequestURI("/authenticate")
	for _, d := range decorate {
		d(ctx)
	}
	app.Handler()(ctx)
	return ctx
}

// The chain runs after authentication, so an application panic keeps its own stack.
func TestDownstreamPanicIsNotCaught(t *testing.T) {
	lookup, signIn := signedIn(t)
	handler, err := New(Config{
		KeytabLookup: lookup,
		OnError: func(fiber.Ctx, error) {
			t.Error("a downstream panic is not this middleware's failure")
		},
	})
	require.NoError(t, err)

	app := fiber.New()
	app.Use(handler)
	app.Get("/*", func(fiber.Ctx) error { panic("from the application") })

	fasthttpCtx := &fasthttp.RequestCtx{}
	fasthttpCtx.Request.SetRequestURI("/protected")
	signIn(fasthttpCtx)
	require.PanicsWithValue(t, "from the application", func() {
		app.Handler()(fasthttpCtx)
	}, "the panic must reach the caller unchanged, not become a 500")
}

// The two places a failing os.Stat is reported from, with one sentinel.
func TestKeytabStatFailureSurfacesFromBothPaths(t *testing.T) {
	t.Run("after a successful load", func(t *testing.T) {
		dir := t.TempDir()
		filename := writeMockKeytab(t, dir, "sso.keytab", "HTTP/sso.example.com")
		cache := newKeytabFileCache([]string{filename})
		good, err := cache.load()
		require.NoError(t, err)
		require.NotNil(t, good)

		require.NoError(t, os.Remove(filename))

		_, err = cache.load()
		require.Error(t, err, "a deleted keytab must not be covered for by the cache")
		require.ErrorIs(t, err, ErrLoadKeytabFileFailed)
		require.ErrorIs(t, err, fs.ErrNotExist)
	})

	t.Run("with no snapshot to compare against", func(t *testing.T) {
		cache := newKeytabFileCache([]string{filepath.Join(t.TempDir(), "absent.keytab")})

		_, err := cache.load()
		require.Error(t, err, "a keytab that never loaded must report the failure")
		require.ErrorIs(t, err, ErrLoadKeytabFileFailed)
		require.ErrorIs(t, err, fs.ErrNotExist)
	})
}
