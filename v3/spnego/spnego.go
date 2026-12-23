package spnego

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gofiber/fiber/v3"
	flog "github.com/gofiber/fiber/v3/log"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/types"
)

// unauthorizedBody is what gokrb5's handler answers every 401 with.
const unauthorizedBody = "Unauthorised.\n\n"

// loggedBodyLimit bounds text this package did not write. Not a redaction —
// readAll drops gokrb5's parse errors rather than capping them.
const loggedBodyLimit = 512

// quoteForLog renders untrusted bytes as one quoted token, truncated first so
// escaping cannot inflate past the limit. Quoting stops a newline forging a line.
func quoteForLog(body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) <= loggedBodyLimit {
		return strconv.Quote(string(trimmed))
	}
	// Backed up to a rune boundary, or a split rune renders as hex escapes.
	// Bounded at UTFMax-1: the keytab case is not UTF-8 at all.
	kept := trimmed[:loggedBodyLimit]
	for range utf8.UTFMax - 1 {
		// size, not just r: an empty slice reports RuneError at width zero.
		if r, size := utf8.DecodeLastRune(kept); r != utf8.RuneError || size != 1 {
			break
		}
		kept = kept[:len(kept)-1]
	}
	return strconv.Quote(string(kept)) +
		fmt.Sprintf(" (+%d bytes)", len(trimmed)-len(kept))
}

// nowOr reports fn's time, or the wall clock when fn is nil (a test's seam).
func nowOr(fn func() time.Time) time.Time {
	if fn != nil {
		return fn()
	}
	return time.Now()
}

// internalErrorLogEvery throttles a repeating internal failure, whose rate
// unauthenticated callers would otherwise control.
const internalErrorLogEvery = 30 * time.Second

// logThrottle runs at most one write per internalErrorLogEvery, outside the
// lock so a slow sink is not latency on the request path. Zero value is ready.
type logThrottle struct {
	// Test seam, read without the mutex. Set before the throttle is shared.
	nowFn func() time.Time

	mu   sync.Mutex
	last time.Time
}

// do runs write if the window elapsed, consuming it. Taking the write rather
// than reporting a verdict keeps the consumption at the call site.
func (t *logThrottle) do(write func()) {
	// nowFn is caller-supplied, so it is read outside the lock, like write.
	if t.claimWindow(nowOr(t.nowFn)) {
		write()
	}
}

// claimWindow reports whether the window elapsed and claims it — named for the
// mutation, since claiming without writing swallows a line.
func (t *logThrottle) claimWindow(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now.Sub(t.last) < internalErrorLogEvery {
		return false
	}
	t.last = now
	return true
}

// fault is a failure of this service, not of the client: one of the package's
// sentinels and what lies behind it.
type fault struct{ kind, cause error }

func (f *fault) Error() string { return f.kind.Error() + ": " + f.cause.Error() }

func (f *fault) Unwrap() []error { return []error{f.kind, f.cause} }

// clientSafeError keeps the cause matchable by errors.Is while showing a fixed
// message. Is and not Unwrap: an exposed chain lets a *fiber.Error set status.
type clientSafeError struct{ cause error }

func (e *clientSafeError) Error() string { return "Internal Server Error" }

func (e *clientSafeError) Is(target error) bool { return errors.Is(e.cause, target) }

// resolveLogger picks the logger for the diagnostics, nil when there is none.
// fiberLogger is nil unless Fiber's registered logger is a *log.Logger.
func resolveLogger(cfg Config, fiberLogger flog.AllLogger[*log.Logger]) *log.Logger {
	if cfg.Log != nil || !cfg.UseFiberLogger || fiberLogger == nil {
		return cfg.Log
	}
	return fiberLogger.Logger()
}

func newAcceptor(cfg Config) *acceptor {
	// Whom to let in is not to change under a running server.
	cfg.AllowedRealms = slices.Clone(cfg.AllowedRealms)
	cfg.TransitedRealms = slices.Clone(cfg.TransitedRealms)
	a := &acceptor{
		cfg:     cfg,
		log:     resolveLogger(cfg, flog.DefaultLogger[*log.Logger]()),
		skew:    cfg.MaxClockSkew,
		pending: recent[connection, negotiation]{limit: maxPending},
		tickets: recent[ticketID, *ticket]{limit: maxTickets},
	}
	if a.skew == 0 {
		a.skew = defaultClockSkew
	}
	if cfg.KeytabPrincipal != "" {
		principal, _ := types.ParseSPNString(cfg.KeytabPrincipal)
		a.principal = &principal
	}
	if cfg.ReplayCache == nil {
		a.replays = &processReplays
		a.replays.cover(a.skew)
	}
	return a
}

// authenticate finds out who sent a request, from its session or from its
// credentials.
//
// A panic becomes a fault. fasthttp would let it take the process down, and
// anyone can send the tokens decoded here.
func (a *acceptor) authenticate(ctx fiber.Ctx, kt *keytab.Keytab) (v verdict, failure *fault) {
	defer func() {
		if p := recover(); p != nil {
			v, failure = verdict{}, &fault{kind: ErrSPNEGOHandlerFailed, cause: fmt.Errorf("panic: %v", p)}
		}
	}()
	attempt := attempt{acceptor: a, ctx: ctx, keytab: kt, now: time.Now()}
	var req *http.Request
	if a.cfg.SessionManager != nil {
		req = sessionRequest(ctx)
		if identity := attempt.resume(req); identity != nil {
			a.trace(ctx, "%s - SPNEGO request served under session %s", identity.SessionID())
			return verdict{identity: identity}, nil
		}
		// The store may have taken long, and credentials have to be good by now.
		attempt.now = time.Now()
	}
	if v, failure = attempt.judge(); failure != nil {
		return v, failure
	}
	switch {
	case v.identity != nil:
		if req != nil {
			if failure = attempt.startSession(req, v.identity); failure != nil {
				return verdict{}, failure
			}
		}
		a.trace(ctx, "%s %s@%s - SPNEGO authentication succeeded", printable(v.identity.UserName()), printable(v.identity.Domain()))
	case v.reason != nil:
		a.trace(ctx, "%s - SPNEGO validation error: %v", v.reason)
	}
	return v, nil
}

// trace writes a line about a request to Config.Log, its peer first.
func (a *acceptor) trace(ctx fiber.Ctx, format string, args ...any) {
	if a.log != nil {
		a.log.Printf(format, append([]any{printable(ctx.RequestCtx().RemoteAddr().String())}, args...)...)
	}
}

// printable quotes a name that would not show in a log for what it is.
func printable(name string) string {
	if strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.Quote(name)
	}
	return name
}

// New builds the SPNEGO middleware from a Config, returning a Fiber handler or
// an error if the configuration is invalid.
func New(cfg Config) (fiber.Handler, error) {
	// Validate configuration
	if cfg.MaxClockSkew < 0 {
		return nil, ErrConfigInvalidOfNegativeMaxClockSkew
	}
	if strings.Contains(cfg.KeytabPrincipal, "@") {
		return nil, ErrConfigInvalidOfKeytabPrincipalRealm
	}
	if cfg.RequireChannelBinding && cfg.ChannelBindings == nil {
		return nil, ErrConfigInvalidOfRequiredChannelBinding
	}
	keytabLookup := cfg.KeytabLookup
	if keytabLookup == nil {
		if !cfg.FallbackToSystemKeytab {
			return nil, ErrConfigInvalidOfKeytabLookupFunctionRequired
		}
		var err error
		if keytabLookup, err = NewSystemKeytabLookupFunc(); err != nil {
			return nil, err
		}
		// Nothing named the keytab, so confirm the resolved one loads — otherwise
		// a misconfigured host starts clean and fails every request.
		if _, err = keytabLookup(); err != nil {
			return nil, err
		}
	}
	acceptor := newAcceptor(cfg)

	// Throttled separately: one shared throttle would let a keytab line suppress
	// a session-store line, and vice versa.
	throttles := map[error]*logThrottle{
		ErrLookupKeytabFailed:  {},
		ErrReplayCacheFailed:   {},
		ErrSPNEGOHandlerFailed: {},
	}
	// The client learns nothing of the cause; the log and OnError do.
	fail := func(ctx fiber.Ctx, failure *fault) error {
		throttles[failure.kind].do(func() {
			// Quoted: a caller's lookup or store may carry an upstream's text.
			flog.Errorf("spnego: %v: %s", failure.kind, quoteForLog([]byte(failure.cause.Error())))
		})
		if cfg.OnError != nil {
			cfg.OnError(ctx, failure)
		}
		return &clientSafeError{cause: failure}
	}

	// Return the middleware handler
	return func(ctx fiber.Ctx) error {
		if cfg.Next != nil && cfg.Next(ctx) {
			return ctx.Next()
		}
		// Look up the keytab
		kt, err := keytabLookup()
		if err == nil && kt == nil {
			err = errNilKeytab
		}
		if err != nil {
			return fail(ctx, &fault{kind: ErrLookupKeytabFailed, cause: err})
		}
		result, failure := acceptor.authenticate(ctx, kt)
		if failure != nil {
			return fail(ctx, failure)
		}
		if result.header != "" {
			// Added, so as not to displace another scheme's challenge.
			ctx.Response().Header.Add(fiber.HeaderWWWAuthenticate, result.header)
		}
		if result.identity != nil {
			SetAuthenticatedIdentityToContext(ctx, result.identity)
			// Before ctx.Next, so the hook is not ordered behind the whole chain.
			if cfg.OnSuccess != nil {
				cfg.OnSuccess(ctx, result.identity)
			}
			return ctx.Next()
		}
		if result.reason != nil && cfg.OnReject != nil {
			cfg.OnReject(ctx, result.reason)
		}
		ctx.Set(fiber.HeaderContentType, "text/plain; charset=utf-8")
		ctx.Set(fiber.HeaderXContentTypeOptions, "nosniff")
		ctx.Status(fiber.StatusUnauthorized)
		// Only a refusal reaches the caller's handler: clients renegotiate only
		// when the challenge legs arrive untouched.
		if cfg.Unauthorized != nil && result.refused {
			return cfg.Unauthorized(ctx)
		}
		return ctx.SendString(unauthorizedBody) //nolint:wrapcheck // Fiber's own error
	}, nil
}
