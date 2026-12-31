package zerolog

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
	zerologlib "github.com/rs/zerolog"
	"github.com/valyala/fasthttp"
)

func contribWalkZerologApp() (*fiber.App, *bytes.Buffer) {
	buf := &bytes.Buffer{}
	logger := zerologlib.New(zerologlib.SyncWriter(buf))
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	app.Use(fiberrecover.New())
	app.Use(New(Config{
		Logger: &logger,
		GetLogger: func(c fiber.Ctx) zerologlib.Logger {
			return logger.With().Str("custom", "yes").Logger()
		},
		Fields: []string{FieldMethod, FieldURL, FieldQueryParams, FieldReqHeaders, FieldBody, FieldResBody, FieldRequestID, FieldError},
		FieldsSnakeCase: true,
	}))
	app.All("/", func(c fiber.Ctx) error { return c.SendString("ok") })
	app.Post("/echo", func(c fiber.Ctx) error { return c.Send(c.BodyRaw()) })
	app.Group("/prefix").All("/", func(c fiber.Ctx) error { return c.SendString("prefix") })
	app.Get("/error", func(c fiber.Ctx) error { return errors.New("probe error") })
	app.Get("/panic", func(c fiber.Ctx) error { panic("contrib walk") })
	return app, buf
}

func contribWalkZerologDo(app *fiber.App, method, target, body string) (int, string, error) {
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

func contribWalkZerologEntries(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	text := strings.TrimSpace(buf.String())
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	entries := make([]map[string]any, 0, len(lines))
	for _, line := range lines {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry)
	}
	return entries
}

func TestContribWalkZerologREADMEAndRequests(t *testing.T) {
	app, buf := contribWalkZerologApp()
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
		status, _, err := contribWalkZerologDo(app, tc.method, tc.target, tc.body)
		if err != nil || status != tc.status {
			t.Errorf("%s %s: got %d, want %d, %v", tc.method, tc.target, status, tc.status, err)
		}
	}
	entries := contribWalkZerologEntries(t, buf)
	if len(entries) == 0 {
		t.Fatal("no log entries")
	}
	first := entries[0]
	if first["custom"] != "yes" || first["url"] != "/" || first["method"] != "GET" {
		t.Errorf("unexpected first entry: %v", first)
	}
	if _, ok := first["query_params"]; !ok {
		t.Errorf("snake case option missing: %v", first)
	}
	foundError := false
	for _, entry := range entries {
		if entry["error"] == "probe error" {
			foundError = true
		}
	}
	if !foundError {
		t.Errorf("next error was not logged: %v", entries)
	}
}

func TestContribWalkZerologSkipAndConcurrent(t *testing.T) {
	buf := &bytes.Buffer{}
	logger := zerologlib.New(zerologlib.SyncWriter(buf))
	app := fiber.New()
	app.Use(New(Config{
		Logger: &logger,
		Skip:   func(c fiber.Ctx) bool { return c.Path() == "/skip" },
	}))
	app.All("/:name", func(c fiber.Ctx) error { return c.SendStatus(200) })
	for _, target := range []string{"/skip", "/other"} {
		status, _, err := contribWalkZerologDo(app, http.MethodGet, target, "")
		if err != nil || status != 200 {
			t.Fatalf("GET %s: got %d, %v", target, status, err)
		}
	}
	if entries := contribWalkZerologEntries(t, buf); len(entries) != 1 {
		t.Errorf("Skip logged %d entries, want 1", len(entries))
	}

	concurrent, concurrentBuf := contribWalkZerologApp()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _, err := contribWalkZerologDo(concurrent, http.MethodGet, "/", "")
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
	if entries := contribWalkZerologEntries(t, concurrentBuf); len(entries) != 8 {
		t.Errorf("concurrent requests logged %d entries, want 8", len(entries))
	}
}

func TestContribWalkZerologJSONOutputSurvivesReuse(t *testing.T) {
	buf := &bytes.Buffer{}
	logger := zerologlib.New(buf)
	app := fiber.New()
	app.Use(New(Config{
		Logger:          &logger,
		Fields:          []string{FieldURL, FieldQueryParams},
		FieldsSnakeCase: true,
	}))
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
	entries := contribWalkZerologEntries(t, buf)
	if len(entries) != 2 {
		t.Fatalf("got %d log lines, want 2", len(entries))
	}
	if entries[0]["url"] != "/first?value=alpha" || entries[0]["query_params"] != "value=alpha" {
		t.Errorf("first retained JSON entry changed: %v", entries[0])
	}
	if entries[1]["url"] != "/second?value=beta" || entries[1]["query_params"] != "value=beta" {
		t.Errorf("second JSON entry: %v", entries[1])
	}
}
