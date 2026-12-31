package loadshed

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gofiber/fiber/v3"
)

type contribWalkCriteria struct {
	metric float64
	err    error
}

func (c contribWalkCriteria) Metric(context.Context) (float64, error) {
	return c.metric, c.err
}

func (c contribWalkCriteria) ShouldShed(metric float64) bool {
	return metric >= 100
}

func contribWalkLoadshedApp(criteria LoadCriteria) *fiber.App {
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	app.Use(New(Config{
		Criteria: criteria,
		OnShed: func(c fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).SendString("shed")
		},
	}))
	app.All("/", func(c fiber.Ctx) error { return c.SendString("ok") })
	app.Get("/error", func(c fiber.Ctx) error { return fiber.ErrInternalServerError })
	return app
}

func contribWalkLoadshedDo(app *fiber.App, method, target string) (int, string, error) {
	resp, err := app.Test(httptest.NewRequest(method, target, nil))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

func TestContribWalkLoadshedREADMEAndRequests(t *testing.T) {
	allow := contribWalkLoadshedApp(contribWalkCriteria{})
	for _, target := range []string{
		"/",
		"/?value=",
		"/?value=one&value=two",
		"/?value=wrong",
		"/?value=" + strings.Repeat("x", 8192),
	} {
		status, body, err := contribWalkLoadshedDo(allow, http.MethodGet, target)
		if err != nil || status != 200 || body != "ok" {
			t.Errorf("GET %s: got %d %q, %v", target, status, body, err)
		}
	}
	for _, method := range []string{http.MethodHead, http.MethodOptions} {
		status, _, err := contribWalkLoadshedDo(allow, method, "/")
		if err != nil || status != 200 {
			t.Errorf("%s: got %d, %v", method, status, err)
		}
	}
	if status, _, err := contribWalkLoadshedDo(allow, http.MethodGet, "/error"); err != nil || status != 500 {
		t.Errorf("next error: got %d, %v", status, err)
	}

	shed := contribWalkLoadshedApp(contribWalkCriteria{metric: 100})
	if status, body, err := contribWalkLoadshedDo(shed, http.MethodGet, "/"); err != nil || status != 429 || body != "shed" {
		t.Errorf("custom OnShed: got %d %q, %v", status, body, err)
	}
	failOpen := contribWalkLoadshedApp(contribWalkCriteria{err: errors.New("metric unavailable")})
	if status, _, err := contribWalkLoadshedDo(failOpen, http.MethodGet, "/"); err != nil || status != 200 {
		t.Errorf("metric error did not fail open: got %d, %v", status, err)
	}
}

func TestContribWalkLoadshedConcurrent(t *testing.T) {
	app := contribWalkLoadshedApp(contribWalkCriteria{})
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, body, err := contribWalkLoadshedDo(app, http.MethodGet, "/")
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
