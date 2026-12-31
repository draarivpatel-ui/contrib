package circuitbreaker

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	fiberrecover "github.com/gofiber/fiber/v3/middleware/recover"
)

func contribWalkCircuitDo(app *fiber.App, method, target string) (int, string, error) {
	resp, err := app.Test(httptest.NewRequest(method, target, nil))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

func contribWalkCircuitApp() (*fiber.App, *atomic.Int32) {
	failures := &atomic.Int32{}
	cb := New(Config{
		FailureThreshold:      1,
		Timeout:               time.Minute,
		SuccessThreshold:      1,
		HalfOpenMaxConcurrent: 1,
		OnOpen: func(c fiber.Ctx) error {
			return c.Status(fiber.StatusServiceUnavailable).SendString("open")
		},
	})
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	app.Use(fiberrecover.New())
	app.Use(Middleware(cb))
	app.All("/", func(c fiber.Ctx) error { return c.SendString("ok") })
	app.Get("/fail", func(c fiber.Ctx) error {
		failures.Add(1)
		return fiber.ErrInternalServerError
	})
	app.Get("/panic", func(c fiber.Ctx) error { panic("contrib walk") })
	app.Group("/prefix").Get("/", func(c fiber.Ctx) error { return c.SendString("prefix") })
	return app, failures
}

func TestContribWalkCircuitREADMEAndRequests(t *testing.T) {
	app, failures := contribWalkCircuitApp()
	for _, target := range []string{
		"/",
		"/?value=",
		"/?value=one&value=two",
		"/?value=wrong",
		"/?value=" + strings.Repeat("x", 8192),
		"/prefix/",
	} {
		status, _, err := contribWalkCircuitDo(app, http.MethodGet, target)
		if err != nil || status != 200 {
			t.Errorf("GET %s: got %d, %v", target, status, err)
		}
	}
	for _, method := range []string{http.MethodHead, http.MethodOptions} {
		status, _, err := contribWalkCircuitDo(app, method, "/")
		if err != nil || status != 200 {
			t.Errorf("%s: got %d, %v", method, status, err)
		}
	}
	if status, _, err := contribWalkCircuitDo(app, http.MethodGet, "/panic"); err != nil || status != 500 {
		t.Errorf("panic: got %d, %v", status, err)
	}
	if status, _, err := contribWalkCircuitDo(app, http.MethodGet, "/fail"); err != nil || status != 500 {
		t.Errorf("next error: got %d, %v", status, err)
	}
	if status, body, err := contribWalkCircuitDo(app, http.MethodGet, "/"); err != nil || status != 503 || body != "open" {
		t.Errorf("open circuit: got %d %q, %v", status, body, err)
	}
	if got := failures.Load(); got != 1 {
		t.Errorf("protected handler ran %d times, want 1", got)
	}
}

func TestContribWalkCircuitConcurrent(t *testing.T) {
	app, _ := contribWalkCircuitApp()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, body, err := contribWalkCircuitDo(app, http.MethodGet, "/")
			if err == nil && (status != 200 || body != "ok") {
				err = fmt.Errorf("got %d %q", status, body)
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
