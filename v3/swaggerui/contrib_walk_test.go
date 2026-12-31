package swaggerui

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gofiber/fiber/v3"
	fiberrecover "github.com/gofiber/fiber/v3/middleware/recover"
)

var contribWalkSpec = []byte(`{"openapi":"3.0.0","info":{"title":"Probe","version":"1"},"paths":{}}`)

func contribWalkSwaggerApp(basePath string, cacheAge int) *fiber.App {
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	app.Use(fiberrecover.New())
	app.Use(New(Config{
		BasePath:    basePath,
		FilePath:    "swagger.json",
		FileContent: contribWalkSpec,
		Path:        "docs",
		Title:       "Probe docs",
		CacheAge:    cacheAge,
	}))
	app.All("/", func(c fiber.Ctx) error { return c.SendString("ok") })
	app.Get("/error", func(c fiber.Ctx) error { return fiber.ErrInternalServerError })
	app.Get("/panic", func(c fiber.Ctx) error { panic("contrib walk") })
	return app
}

func contribWalkSwaggerDo(app *fiber.App, method, target string) (int, string, http.Header, error) {
	resp, err := app.Test(httptest.NewRequest(method, target, nil))
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header, err
}

func TestContribWalkSwaggerREADMEAndRequests(t *testing.T) {
	app := contribWalkSwaggerApp("/", -1)
	for _, tc := range []struct {
		method, target string
		status         int
		contains       string
	}{
		{http.MethodGet, "/docs", 200, "Probe docs"},
		{http.MethodGet, "/swagger.json", 200, `"openapi":"3.0.0"`},
		{http.MethodGet, "/missing", 404, ""},
		{http.MethodGet, "/?value=", 200, "ok"},
		{http.MethodGet, "/?value=one&value=two", 200, "ok"},
		{http.MethodGet, "/swagger.json?value=" + strings.Repeat("x", 8192), 200, `"openapi":"3.0.0"`},
		{http.MethodHead, "/swagger.json", 200, ""},
		{http.MethodGet, "/error", 500, ""},
		{http.MethodGet, "/panic", 500, ""},
	} {
		status, body, _, err := contribWalkSwaggerDo(app, tc.method, tc.target)
		if err != nil || status != tc.status || (tc.contains != "" && !strings.Contains(body, tc.contains)) {
			t.Errorf("%s %s: got %d %q, want %d containing %q, %v", tc.method, tc.target, status, body, tc.status, tc.contains, err)
		}
	}
	status, _, headers, err := contribWalkSwaggerDo(app, http.MethodGet, "/swagger.json")
	if err != nil || status != 200 || headers.Get(fiber.HeaderCacheControl) != "public, max-age=0" {
		t.Errorf("CacheAge override: got %d, %q, %v", status, headers.Get(fiber.HeaderCacheControl), err)
	}
	for _, method := range []string{http.MethodPost, http.MethodOptions} {
		status, _, _, err := contribWalkSwaggerDo(app, method, "/swagger.json")
		if err != nil || status >= 500 {
			t.Errorf("%s spec: got %d, %v", method, status, err)
		}
	}

	prefix := contribWalkSwaggerApp("/prefix", 0)
	for _, target := range []string{"/prefix/docs", "/prefix/swagger.json"} {
		status, _, _, err := contribWalkSwaggerDo(prefix, http.MethodGet, target)
		if err != nil || status != 200 {
			t.Errorf("mounted %s: got %d, %v", target, status, err)
		}
	}
	status, _, headers, err = contribWalkSwaggerDo(prefix, http.MethodGet, "/prefix/swagger.json")
	if err != nil || status != 200 || headers.Get(fiber.HeaderCacheControl) != "public, max-age=3600" {
		t.Errorf("default CacheAge: got %d, %q, %v", status, headers.Get(fiber.HeaderCacheControl), err)
	}
}

func TestContribWalkSwaggerConcurrent(t *testing.T) {
	app := contribWalkSwaggerApp("/", 0)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			target := "/docs"
			if i%2 == 1 {
				target = "/swagger.json"
			}
			status, _, _, err := contribWalkSwaggerDo(app, http.MethodGet, target)
			if err == nil && status != 200 {
				err = fmt.Errorf("GET %s: got %d", target, status)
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
}
