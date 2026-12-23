package spnego

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/jcmturner/gokrb5/v8/credentials"
)

// sessionKey is where gokrb5 keeps credentials in a session. Using the same, in
// the same encoding, is what lets sessions outlive an upgrade.
const sessionKey = "github.com/jcmturner/gokrb5/v8/sessionCredentials"

// Matched in sessionRequest so it stores the constant rather than a view into
// fasthttp's pooled buffer, without allocating a copy.
const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"

	protocolHTTP11 = "HTTP/1.1"
	protocolHTTP10 = "HTTP/1.0"
)

// resume returns the identity of the session a request belongs to, or nil. A
// session is good for as long as the ticket that began it.
func (a attempt) resume(req *http.Request) *credentials.Credentials {
	stored, err := a.cfg.SessionManager.Get(req, sessionKey)
	if err != nil || len(stored) == 0 {
		return nil
	}
	identity := new(credentials.Credentials)
	if err = identity.Unmarshal(stored); err != nil || !identity.Authenticated() || identity.Expired() || !a.admits(identity.Domain()) {
		return nil
	}
	return identity
}

// startSession stores an identity and passes on the headers the manager set, a
// cookie most likely. They are dropped with a session that was not stored.
func (a attempt) startSession(req *http.Request, identity *credentials.Credentials) *fault {
	recorder := &responseRecorder{}
	stored, err := identity.Marshal()
	if err == nil {
		err = a.cfg.SessionManager.New(recorder, req, sessionKey, stored)
	}
	if err != nil {
		return &fault{kind: ErrSPNEGOHandlerFailed, cause: fmt.Errorf("session not stored: %w", err)}
	}
	recorder.copyHeadersTo(a.ctx)
	a.trace(a.ctx, "%s %s@%s - SPNEGO new session (%s) created",
		printable(identity.UserName()), printable(identity.Domain()), identity.SessionID())
	return nil
}

// responseRecorder is the http.ResponseWriter a session manager gets. Only the
// headers count: the status and the body belong to the handler the request is
// being authenticated for.
type responseRecorder struct{ headers http.Header }

func (r *responseRecorder) Header() http.Header {
	if r.headers == nil {
		r.headers = make(http.Header)
	}
	return r.headers
}

func (*responseRecorder) WriteHeader(int) {}

func (*responseRecorder) Write(b []byte) (int, error) { return len(b), nil }

// Flush exists so a session manager asserting w.(http.Flusher) does not panic.
func (*responseRecorder) Flush() {}

// copyHeadersTo replays the recorded headers. Add, since one may repeat.
func (r *responseRecorder) copyHeadersTo(ctx fiber.Ctx) {
	for key, values := range r.headers {
		for _, value := range values {
			ctx.Response().Header.Add(key, value)
		}
	}
}

// sessionRequest builds the net/http request a session manager inspects,
// avoiding adaptor.ConvertRequest. Its strings are copied out of fasthttp's
// pooled buffer, because a manager can outlive that.
func sessionRequest(ctx fiber.Ctx) *http.Request {
	fasthttpCtx := ctx.RequestCtx()
	header := make(http.Header, 2)
	if auth := ctx.Get(fiber.HeaderAuthorization); auth != "" {
		header.Set(fiber.HeaderAuthorization, strings.Clone(auth))
	}
	// Rebuilt from the parsed cookies: fasthttp's Peek returns only the first
	// Cookie line, so a session cookie on a later one would go missing.
	var cookies strings.Builder
	for key, value := range fasthttpCtx.Request.Header.Cookies() {
		// fasthttp parses "Cookie: flag" and "Cookie: =sneaky" alike as an empty
		// key. Neither is lookupable by name, so forwarding either misleads.
		if len(key) == 0 {
			continue
		}
		// After the skip, or a dropped cookie leaves an empty element behind.
		if cookies.Len() > 0 {
			cookies.WriteString("; ")
		}
		cookies.Write(key)
		cookies.WriteByte('=')
		cookies.Write(value)
	}
	if cookies.Len() > 0 {
		header.Set(fiber.HeaderCookie, cookies.String())
	}
	req := &http.Request{
		// Not cloned: Fiber answers this from its own table of constants.
		Method: ctx.Method(),
		// Scheme at most: the path here is not faithfully reconstructible.
		URL:    &url.URL{},
		Header: header,
		// Host, not Hostname: net/http documents this as "host or host:port".
		Host: strings.Clone(ctx.Host()),
		// Not copied: net.Addr.String builds a new string every call.
		RemoteAddr: fasthttpCtx.RemoteAddr().String(),
		TLS:        fasthttpCtx.TLSConnectionState(),
		// net/http guarantees a non-nil Body, and a manager may well hold the
		// usual "defer r.Body.Close()". Nothing to offer, so the empty one.
		Body: http.NoBody,
	}
	// Each arm assigns its own constant, not the matched value: matching does
	// not move a string's bytes out of the request buffer.
	switch scheme := ctx.Scheme(); scheme {
	case schemeHTTP:
		req.URL.Scheme = schemeHTTP
	case schemeHTTPS:
		req.URL.Scheme = schemeHTTPS
	default:
		req.URL.Scheme = strings.Clone(scheme)
	}
	// Same shape and reason. Numbers stated alongside the string, so
	// ProtoAtLeast and Proto never disagree; an unparsable version sets none.
	switch proto := fasthttpCtx.Request.Header.Protocol(); string(proto) {
	case protocolHTTP11:
		req.Proto, req.ProtoMajor, req.ProtoMinor = protocolHTTP11, 1, 1
	case protocolHTTP10:
		req.Proto, req.ProtoMajor, req.ProtoMinor = protocolHTTP10, 1, 0
	default:
		parsed := string(proto)
		if major, minor, ok := http.ParseHTTPVersion(parsed); ok {
			req.Proto, req.ProtoMajor, req.ProtoMinor = parsed, major, minor
		}
	}
	// Skipped when there is nothing to carry, which saves copying the request.
	if requestCtx := requestContext(ctx); requestCtx != req.Context() {
		req = req.WithContext(requestCtx)
	}
	return req
}

// requestContext is the context to call an application's store under. A custom
// fiber.Ctx may have none.
func requestContext(ctx fiber.Ctx) context.Context {
	if requestCtx := ctx.Context(); requestCtx != nil {
		return requestCtx
	}
	return context.Background()
}
