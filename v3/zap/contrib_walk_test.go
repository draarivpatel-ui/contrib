package zap

import (
	"bytes"
	"encoding/json"
	"errors"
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
	zaplib "go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func contribWalkZapApp() (*fiber.App, *observer.ObservedLogs) {
	core, logs := observer.New(zaplib.InfoLevel)
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	app.Use(fiberrecover.New())
	app.Use(New(Config{
		Logger: zaplib.New(core),
		Fields: []string{"method", "url", "queryParams", "reqHeaders", "body", "resBody", "requestId", "error"},
		FieldsFunc: func(c fiber.Ctx) []zaplib.Field {
			return []zaplib.Field{zaplib.String("custom", "yes")}
		},
	}))
	app.All("/", func(c fiber.Ctx) error { return c.SendString("ok") })
	app.Post("/echo", func(c fiber.Ctx) error { return c.Send(c.BodyRaw()) })
	app.Group("/prefix").All("/", func(c fiber.Ctx) error { return c.SendString("prefix") })
	app.Get("/error", func(c fiber.Ctx) error { return errors.New("probe error") })
	app.Get("/panic", func(c fiber.Ctx) error { panic("contrib walk") })
	return app, logs
}

func contribWalkZapDo(app *fiber.App, method, target, body string) (int, string, error) {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("X-Probe", "present")
	resp, err := app.Test(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(responseBody), err
}

func TestContribWalkZapREADMEAndRequests(t *testing.T) {
	app, logs := contribWalkZapApp()
	for _, tc := range []struct {
		method, target, body string
		status               int
	}{
		{http.MethodGet, "/", "", 200},
		{http.MethodGet, "/?value=", "", 200},
		{http.MethodGet, "/?value=one&value=two", "", 200},
		{http.MethodPost, "/", "wrong method body", 200},
		{http.MethodGet, "/?value=" + strings.Repeat("x", 8192), "", 200},
		{http.MethodPost, "/echo", "payload", 200},
		{http.MethodGet, "/prefix/", "", 200},
		{http.MethodHead, "/", "", 200},
		{http.MethodOptions, "/", "", 200},
		{http.MethodGet, "/error", "", 500},
		{http.MethodGet, "/panic", "", 500},
	} {
		status, _, err := contribWalkZapDo(app, tc.method, tc.target, tc.body)
		if err != nil || status != tc.status {
			t.Errorf("%s %s: got %d, want %d, %v", tc.method, tc.target, status, tc.status, err)
		}
	}
	entries := logs.All()
	if len(entries) == 0 {
		t.Fatal("no log entries")
	}
	first := entries[0].ContextMap()
	if first["custom"] != "yes" || first["url"] != "/" || first["method"] != "GET" {
		t.Errorf("unexpected first entry: %v", first)
	}
	foundError := false
	for _, entry := range entries {
		if entry.ContextMap()["error"] == "probe error" {
			foundError = true
		}
	}
	if !foundError {
		t.Errorf("next error was not logged: %v", entries)
	}
}

func TestContribWalkZapSkipAndConcurrent(t *testing.T) {
	core, logs := observer.New(zaplib.InfoLevel)
	app := fiber.New()
	app.Use(New(Config{Logger: zaplib.New(core), SkipURIs: []string{"/skip"}}))
	app.All("/:name", func(c fiber.Ctx) error { return c.SendStatus(200) })
	for _, target := range []string{"/skip", "/other"} {
		status, _, err := contribWalkZapDo(app, http.MethodGet, target, "")
		if err != nil || status != 200 {
			t.Fatalf("GET %s: got %d, %v", target, status, err)
		}
	}
	if logs.Len() != 1 {
		t.Errorf("SkipURIs logged %d entries, want 1", logs.Len())
	}

	concurrent, concurrentLogs := contribWalkZapApp()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _, err := contribWalkZapDo(concurrent, http.MethodGet, "/", "")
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
	if concurrentLogs.Len() != 8 {
		t.Errorf("concurrent requests logged %d entries, want 8", concurrentLogs.Len())
	}
}

func TestContribWalkZapJSONOutputSurvivesReuse(t *testing.T) {
	var buf bytes.Buffer
	core := zapcore.NewJSONCore(
		zapcore.NewJSONEncoder(zaplib.NewProductionEncoderConfig()),
		zapcore.AddSync(&buf),
		zaplib.InfoLevel,
	)
	app := fiber.New()
	app.Use(New(Config{Logger: zaplib.New(core), Fields: []string{"url", "queryParams"}}))
	app.All("/:name", func(c fiber.Ctx) error { return c.SendString(c.Query("value")) })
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
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d log lines, want 2", len(lines))
	}
	var first, second map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatal(err)
	}
	if first["url"] != "/first?value=alpha" || first["queryParams"] != "value=alpha" {
		t.Errorf("first retained JSON entry changed: %v", first)
	}
	if second["url"] != "/second?value=beta" || second["queryParams"] != "value=beta" {
		t.Errorf("second JSON entry: %v", second)
	}
}
