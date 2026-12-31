package monitor

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	fiberrecover "github.com/gofiber/fiber/v3/middleware/recover"
)

func contribWalkMonitorApp() *fiber.App {
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	app.Use(New(Config{
		Next:       func(c fiber.Ctx) bool { return c.Path() != "/metrics" },
		APIOnly:    true,
		Refresh:    time.Second,
		CustomHead: "deprecated values stay inert",
	}))
	app.Use(fiberrecover.New())
	app.All("/", func(c fiber.Ctx) error { return c.SendString("ok") })
	app.Get("/error", func(c fiber.Ctx) error { return fiber.ErrInternalServerError })
	app.Get("/panic", func(c fiber.Ctx) error { panic("contrib walk") })
	app.Group("/prefix").Get("/", func(c fiber.Ctx) error { return c.SendString("prefix") })
	return app
}

func contribWalkMonitorDo(app *fiber.App, method, target string) (int, string, http.Header, error) {
	resp, err := app.Test(httptest.NewRequest(method, target, nil))
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header, err
}

func TestContribWalkMonitorREADMEAndRequests(t *testing.T) {
	app := contribWalkMonitorApp()
	for _, target := range []string{
		"/",
		"/?value=",
		"/?value=one&value=two",
		"/?value=wrong",
		"/?value=" + strings.Repeat("x", 8192),
		"/prefix/",
	} {
		status, body, _, err := contribWalkMonitorDo(app, http.MethodGet, target)
		if err != nil || status != 200 || (target != "/prefix/" && body != "ok") {
			t.Errorf("GET %s: got %d %q, %v", target, status, body, err)
		}
	}
	for _, target := range []string{"/error", "/panic"} {
		status, _, _, err := contribWalkMonitorDo(app, http.MethodGet, target)
		if err != nil || status != 500 {
			t.Errorf("GET %s: got %d, %v", target, status, err)
		}
	}

	status, body, headers, err := contribWalkMonitorDo(app, http.MethodGet, "/metrics")
	if err != nil || status != 200 {
		t.Fatalf("metrics: got %d, %v", status, err)
	}
	if headers.Get(fiber.HeaderCacheControl) != "no-store" || headers.Get(fiber.HeaderXContentTypeOptions) != "nosniff" {
		t.Errorf("dashboard headers: %v", headers)
	}
	var snap struct {
		HTTP struct {
			Requests uint64            `json:"requests"`
			Status   map[string]uint64 `json:"status"`
		} `json:"http"`
	}
	if err := json.Unmarshal([]byte(body), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.HTTP.Requests < 8 || snap.HTTP.Status["5xx"] != 2 {
		t.Errorf("unexpected HTTP snapshot: %+v", snap.HTTP)
	}

	status, body, _, err = contribWalkMonitorDo(app, http.MethodHead, "/metrics")
	if err != nil || status != 200 || body != "" {
		t.Errorf("HEAD metrics: got %d %q, %v", status, body, err)
	}
	status, _, headers, err = contribWalkMonitorDo(app, http.MethodOptions, "/metrics")
	if err != nil || status != 405 || headers.Get(fiber.HeaderAllow) != "GET, HEAD" {
		t.Errorf("OPTIONS metrics: got %d, Allow %q, %v", status, headers.Get(fiber.HeaderAllow), err)
	}
}

func TestContribWalkMonitorConcurrent(t *testing.T) {
	app := contribWalkMonitorApp()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			target := "/"
			if i%2 == 1 {
				target = "/metrics"
			}
			status, _, _, err := contribWalkMonitorDo(app, http.MethodGet, target)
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
