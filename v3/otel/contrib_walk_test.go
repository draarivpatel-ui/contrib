package otel

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gofiber/fiber/v3"
	fiberrecover "github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/valyala/fasthttp"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func contribWalkOtelProviders() (*tracetest.InMemoryExporter, *sdktrace.TracerProvider, *sdkmetric.ManualReader, *sdkmetric.MeterProvider) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	return exporter, tp, reader, mp
}

func contribWalkOtelApp(tp *sdktrace.TracerProvider, mp *sdkmetric.MeterProvider) *fiber.App {
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	app.Use(fiberrecover.New())
	app.Use(New(
		WithTracerProvider(tp),
		WithMeterProvider(mp),
		WithTraceResponseHeader("X-Trace-Id"),
		WithCapturedRequestHeaders("X-Probe"),
		WithRedactedQueryParams("secret"),
	))
	app.All("/users/:id", func(c fiber.Ctx) error { return c.SendString(c.Params("id")) })
	app.Group("/prefix").All("/users/:id", func(c fiber.Ctx) error { return c.SendString(c.Params("id")) })
	app.Get("/error", func(c fiber.Ctx) error { return fiber.ErrInternalServerError })
	app.Get("/panic", func(c fiber.Ctx) error { panic("contrib walk") })
	return app
}

func contribWalkOtelDo(app *fiber.App, method, target string) (int, string, http.Header, error) {
	req := httptest.NewRequest(method, target, nil)
	req.Header.Set("X-Probe", "present")
	resp, err := app.Test(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header, err
}

func contribWalkOtelAttr(span tracetest.SpanStub, key string) (string, bool) {
	for _, kv := range span.Attributes {
		if string(kv.Key) == key {
			return kv.Value.Emit(), true
		}
	}
	return "", false
}

func TestContribWalkOtelREADMEAndRequests(t *testing.T) {
	exporter, tp, reader, mp := contribWalkOtelProviders()
	defer func() {
		_ = tp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
	}()
	app := contribWalkOtelApp(tp, mp)
	for _, tc := range []struct {
		method, target string
		status         int
	}{
		{http.MethodGet, "/users/123", 200},
		{http.MethodGet, "/users/123?value=", 200},
		{http.MethodGet, "/users/123?value=one&value=two", 200},
		{http.MethodGet, "/users/123?value=wrong", 200},
		{http.MethodGet, "/users/123?value=" + strings.Repeat("x", 8192), 200},
		{http.MethodGet, "/users/123?secret=visible", 200},
		{http.MethodGet, "/prefix/users/123", 200},
		{http.MethodHead, "/users/123", 200},
		{http.MethodOptions, "/users/123", 200},
		{http.MethodGet, "/error", 500},
		{http.MethodGet, "/panic", 500},
	} {
		status, _, headers, err := contribWalkOtelDo(app, tc.method, tc.target)
		if err != nil || status != tc.status {
			t.Errorf("%s %s: got %d, want %d, %v", tc.method, tc.target, status, tc.status, err)
		}
		if status == 200 && len(headers.Get("X-Trace-Id")) != 32 {
			t.Errorf("trace response header option missing: %v", headers)
		}
	}

	spans := exporter.GetSpans()
	if len(spans) == 0 {
		t.Fatal("no exported spans")
	}
	first := spans[0]
	if path, ok := contribWalkOtelAttr(first, "url.path"); !ok || path != "/users/123" {
		t.Errorf("first span path: %q, %v", path, first.Attributes)
	}
	if header, ok := contribWalkOtelAttr(first, "http.request.header.x-probe"); !ok || header != `["present"]` {
		t.Errorf("captured header option: %q, %v", header, first.Attributes)
	}
	redacted := false
	for _, span := range spans {
		if query, ok := contribWalkOtelAttr(span, "url.query"); ok && query == "secret=REDACTED" {
			redacted = true
		}
	}
	if !redacted {
		t.Errorf("query redaction option missing: %v", spans)
	}

	var metrics metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &metrics); err != nil {
		t.Fatal(err)
	}
	foundDuration := false
	for _, scope := range metrics.ScopeMetrics {
		for _, metric := range scope.Metrics {
			if metric.Name == MetricNameHTTPServerRequestDuration {
				foundDuration = true
			}
		}
	}
	if !foundDuration {
		t.Errorf("request duration metric missing: %+v", metrics)
	}
}

func TestContribWalkOtelConcurrent(t *testing.T) {
	exporter, tp, _, mp := contribWalkOtelProviders()
	defer func() {
		_ = tp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
	}()
	app := contribWalkOtelApp(tp, mp)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _, _, err := contribWalkOtelDo(app, http.MethodGet, "/users/123")
			if err == nil && status != 200 {
				err = fmt.Errorf("got %d", status)
			}
			if err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if spans := exporter.GetSpans(); len(spans) != 8 {
		t.Errorf("exported %d spans, want 8", len(spans))
	}
}

func TestContribWalkOtelExportedSpanSurvivesReuse(t *testing.T) {
	exporter, tp, _, mp := contribWalkOtelProviders()
	defer func() {
		_ = tp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
	}()
	app := fiber.New()
	app.Use(New(WithTracerProvider(tp), WithMeterProvider(mp)))
	app.All("/:name", func(c fiber.Ctx) error { return c.SendStatus(200) })
	h := app.Handler()
	fctx := &fasthttp.RequestCtx{}
	for _, target := range []string{"/first?value=alpha", "/second?value=beta"} {
		fctx.Request.Reset()
		fctx.Request.Header.SetMethod(fiber.MethodGet)
		fctx.Request.SetRequestURI(target)
		h(fctx)
		if fctx.Response.StatusCode() != 200 {
			t.Fatalf("status %d", fctx.Response.StatusCode())
		}
	}
	spans := exporter.GetSpans()
	if len(spans) != 2 {
		t.Fatalf("exported %d spans, want 2", len(spans))
	}
	path, pathOK := contribWalkOtelAttr(spans[0], "url.path")
	query, queryOK := contribWalkOtelAttr(spans[0], "url.query")
	if !pathOK || !queryOK || path != "/first" || query != "value=alpha" {
		t.Errorf("first exported span changed: path %q, query %q, %v", path, query, spans[0].Attributes)
	}
}
