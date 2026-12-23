package spnego

import (
	"net/http"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/valyala/fasthttp"
)

func benchmarkHandler(b *testing.B, cfg Config) fasthttp.RequestHandler {
	b.Helper()
	middleware, err := New(cfg)
	if err != nil {
		b.Fatal(err)
	}
	app := fiber.New()
	app.Get("/authenticate", middleware, func(c fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })
	return app.Handler()
}

func benchmarkRequest(ctx *fasthttp.RequestCtx, handler fasthttp.RequestHandler, header string) int {
	ctx.Request.Reset()
	ctx.Response.Reset()
	ctx.Request.Header.SetMethod(fiber.MethodGet)
	ctx.Request.SetRequestURI("/authenticate")
	if header != "" {
		ctx.Request.Header.Set(fiber.HeaderAuthorization, header)
	}
	handler(ctx)
	return ctx.Response.StatusCode()
}

// The opening leg, which every client that does not send a token first pays for.
func BenchmarkChallenge(b *testing.B) {
	kdc := newTestKDC(b, testEtype)
	handler := benchmarkHandler(b, Config{KeytabLookup: kdc.lookup})
	ctx := &fasthttp.RequestCtx{}
	b.ReportAllocs()
	for b.Loop() {
		if status := benchmarkRequest(ctx, handler, ""); status != fiber.StatusUnauthorized {
			b.Fatal(status)
		}
	}
}

// A ticket sealed with a key this service does not have: the most work a caller
// holding no credentials can cause.
func BenchmarkRejected(b *testing.B) {
	handler := benchmarkHandler(b, Config{KeytabLookup: newTestKDC(b, testEtype).lookup})
	other := newTestKDC(b, testEtype)
	other.keytab.Entries[0].Key = newKey(b, testEtype)
	header := other.forge(b).header
	ctx := &fasthttp.RequestCtx{}
	b.ReportAllocs()
	for b.Loop() {
		if status := benchmarkRequest(ctx, handler, header); status != fiber.StatusUnauthorized {
			b.Fatal(status)
		}
	}
}

func benchmarkAuthenticated(b *testing.B, mutations ...func(*forgery)) {
	b.Helper()
	kdc := newTestKDC(b, testEtype)
	benchmarkRequests(b, kdc, func() string { return kdc.forge(b, mutations...).header })
}

func benchmarkRequests(b *testing.B, kdc *testKDC, request func() string) {
	b.Helper()
	handler := benchmarkHandler(b, Config{KeytabLookup: kdc.lookup})
	// Each authenticator is good for one request, so they are made beforehand.
	headers := make([]string, b.N)
	for i := range headers {
		headers[i] = request()
	}
	ctx := &fasthttp.RequestCtx{}
	b.ReportAllocs()
	b.ResetTimer()
	for _, header := range headers {
		if status := benchmarkRequest(ctx, handler, header); status != fiber.StatusOK {
			b.Fatal(status)
		}
	}
}

func BenchmarkAuthenticated(b *testing.B) { benchmarkAuthenticated(b) }

func BenchmarkAuthenticatedMutual(b *testing.B) {
	benchmarkAuthenticated(b, askMutual)
}

// Active Directory puts the user's groups in every ticket, and a browser sends
// the ticket it has with one request after another.
func BenchmarkActiveDirectory(b *testing.B) {
	kdc := newTestKDC(b, testEtype)
	groups := withLogonInfo(b)
	b.Run("NewTicket", func(b *testing.B) {
		benchmarkRequests(b, kdc, func() string { return kdc.forge(b, groups).header })
	})
	b.Run("SameTicket", func(b *testing.B) {
		first := kdc.forge(b, groups)
		benchmarkRequests(b, kdc, func() string { return kdc.forge(b, first.again).header })
	})
}

func BenchmarkAuthenticatedParallel(b *testing.B) {
	kdc := newTestKDC(b, testEtype)
	handler := benchmarkHandler(b, Config{KeytabLookup: kdc.lookup})
	headers := make(chan string, b.N)
	for range b.N {
		headers <- kdc.forge(b).header
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		ctx := &fasthttp.RequestCtx{}
		for pb.Next() {
			if status := benchmarkRequest(ctx, handler, <-headers); status != fiber.StatusOK {
				b.Error(status)
				return
			}
		}
	})
}

type fixedSession []byte

func (s fixedSession) New(http.ResponseWriter, *http.Request, string, []byte) error { return nil }
func (s fixedSession) Get(*http.Request, string) ([]byte, error)                    { return s, nil }

func BenchmarkSession(b *testing.B) {
	creds := credentials.New("alice", testRealm)
	creds.SetAuthenticated(true)
	creds.SetValidUntil(time.Now().Add(time.Hour))
	stored, err := creds.Marshal()
	if err != nil {
		b.Fatal(err)
	}
	handler := benchmarkHandler(b, Config{
		KeytabLookup:   newTestKDC(b, testEtype).lookup,
		SessionManager: fixedSession(stored),
	})
	ctx := &fasthttp.RequestCtx{}
	b.ReportAllocs()
	for b.Loop() {
		if status := benchmarkRequest(ctx, handler, ""); status != fiber.StatusOK {
			b.Fatal(status)
		}
	}
}
