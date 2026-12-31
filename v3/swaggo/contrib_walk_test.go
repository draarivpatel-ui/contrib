package swaggo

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
	"github.com/swaggo/swag"
)

type contribWalkDoc struct{}

func (*contribWalkDoc) ReadDoc() string {
	return `{"openapi":"3.0.0","info":{"title":"Probe","version":"1"},"paths":{}}`
}

var contribWalkRegistration sync.Once

func contribWalkSwagHandler(cfg Config) fiber.Handler {
	contribWalkRegistration.Do(func() { swag.Register("contribwalk", &contribWalkDoc{}) })
	cfg.InstanceName = "contribwalk"
	return New(cfg)
}

func contribWalkSwagApp() *fiber.App {
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	app.Use(fiberrecover.New())
	app.Get("/swagger/*", contribWalkSwagHandler(Config{Title: "Probe", QueryConfigEnabled: true}))
	app.Get("/docs/*", contribWalkSwagHandler(Config{
		URL:          "https://example.com/doc.json",
		DeepLinking:  false,
		DocExpansion: "none",
	}))
	app.Group("/prefix").Get("/swagger/*", contribWalkSwagHandler(Config{Title: "Probe"}))
	app.Get("/error", func(c fiber.Ctx) error { return fiber.ErrInternalServerError })
	app.Get("/panic", func(c fiber.Ctx) error { panic("contrib walk") })
	return app
}

func contribWalkSwagDo(app *fiber.App, method, target string) (int, string, http.Header, error) {
	resp, err := app.Test(httptest.NewRequest(method, target, nil))
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header, err
}

func TestContribWalkSwagREADMEAndRequests(t *testing.T) {
	app := contribWalkSwagApp()
	for _, tc := range []struct {
		method, target string
		status         int
		contains       string
	}{
		{http.MethodGet, "/swagger/index.html", 200, `"url":"/swagger/doc.json"`},
		{http.MethodGet, "/swagger/doc.json", 200, `"openapi":"3.0.0"`},
		{http.MethodGet, "/swagger/", 301, ""},
		{http.MethodGet, "/swagger/missing.txt", 404, ""},
		{http.MethodGet, "/swagger/index.html?value=one&value=two", 200, "Swagger UI"},
		{http.MethodGet, "/swagger/doc.json?value=wrong", 200, `"openapi":"3.0.0"`},
		{http.MethodGet, "/swagger/index.html?value=" + strings.Repeat("x", 8192), 200, "Swagger UI"},
		{http.MethodGet, "/docs/index.html", 200, "https://example.com/doc.json"},
		{http.MethodGet, "/prefix/swagger/index.html", 200, `"url":"/prefix/swagger/doc.json"`},
		{http.MethodHead, "/swagger/index.html", 200, ""},
		{http.MethodGet, "/error", 500, ""},
		{http.MethodGet, "/panic", 500, ""},
	} {
		status, body, _, err := contribWalkSwagDo(app, tc.method, tc.target)
		if err != nil || status != tc.status || (tc.contains != "" && !strings.Contains(body, tc.contains)) {
			t.Errorf("%s %s: got %d, want %d containing %q, %v", tc.method, tc.target, status, tc.status, tc.contains, err)
		}
	}
	status, _, headers, err := contribWalkSwagDo(app, http.MethodGet, "/swagger/")
	if err != nil || status != 301 || headers.Get(fiber.HeaderLocation) != "/swagger/index.html" {
		t.Errorf("index redirect: got %d, %q, %v", status, headers.Get(fiber.HeaderLocation), err)
	}
	status, _, _, err = contribWalkSwagDo(app, http.MethodOptions, "/swagger/index.html")
	if err != nil || status >= 500 {
		t.Errorf("OPTIONS: got %d, %v", status, err)
	}
}

func TestContribWalkSwagConcurrent(t *testing.T) {
	app := contribWalkSwagApp()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			target := "/swagger/index.html"
			if i%2 == 1 {
				target = "/swagger/doc.json"
			}
			status, _, _, err := contribWalkSwagDo(app, http.MethodGet, target)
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
