package pasetoware

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/extractors"
	fiberrecover "github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/valyala/fasthttp"
)

func contribWalkPasetoToken(t *testing.T, key []byte, subject string) string {
	t.Helper()
	token, err := CreateToken(key, subject, time.Hour, PurposeLocal)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func contribWalkPasetoApp(key []byte) *fiber.App {
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	app.Use(fiberrecover.New())
	app.Get("/public", func(c fiber.Ctx) error { return c.SendString("public") })
	api := app.Group("/api", New(Config{
		SymmetricKey: key,
		Extractor:    extractors.FromAuthHeader("Bearer"),
		SuccessHandler: func(c fiber.Ctx) error {
			c.Set("X-Probe", "yes")
			return c.Next()
		},
	}))
	restricted := func(c fiber.Ctx) error {
		payload := FromContext(c).(string)
		return c.SendString("Welcome " + payload)
	}
	api.All("/restricted", restricted)
	api.Get("/error", func(c fiber.Ctx) error { return fiber.ErrInternalServerError })
	api.Get("/panic", func(c fiber.Ctx) error { panic("contrib walk") })
	return app
}

func contribWalkPasetoDo(app *fiber.App, method, target string, auth ...string) (int, string, http.Header, error) {
	req := httptest.NewRequest(method, target, nil)
	for _, value := range auth {
		req.Header.Add(fiber.HeaderAuthorization, value)
	}
	resp, err := app.Test(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header, err
}

func TestContribWalkPasetoREADMEAndRequests(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	token := contribWalkPasetoToken(t, key, "john")
	app := contribWalkPasetoApp(key)
	valid := "Bearer " + token
	for _, tc := range []struct {
		method, target string
		auth           []string
		status         int
		body           string
	}{
		{http.MethodGet, "/public", nil, 200, "public"},
		{http.MethodGet, "/api/restricted", nil, 400, ""},
		{http.MethodGet, "/api/restricted", []string{""}, 400, ""},
		{http.MethodGet, "/api/restricted", []string{"Bearer wrong"}, 401, ""},
		{http.MethodGet, "/api/restricted", []string{valid, valid}, 200, "Welcome john"},
		{http.MethodGet, "/api/restricted", []string{"Bearer " + strings.Repeat("x", 8192)}, 401, ""},
		{http.MethodGet, "/api/restricted", []string{valid}, 200, "Welcome john"},
		{http.MethodHead, "/api/restricted", []string{valid}, 200, ""},
		{http.MethodOptions, "/api/restricted", []string{valid}, 200, ""},
		{http.MethodGet, "/api/error", []string{valid}, 500, ""},
		{http.MethodGet, "/api/panic", []string{valid}, 500, ""},
	} {
		status, body, headers, err := contribWalkPasetoDo(app, tc.method, tc.target, tc.auth...)
		if err != nil || status != tc.status || (tc.body != "" && body != tc.body) {
			t.Errorf("%s %s: got %d %q, want %d %q, %v", tc.method, tc.target, status, body, tc.status, tc.body, err)
		}
		if tc.status == 200 && tc.target == "/api/restricted" && headers.Get("X-Probe") != "yes" {
			t.Errorf("SuccessHandler option missing: %v", headers)
		}
	}
}

func TestContribWalkPasetoConcurrent(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	token := contribWalkPasetoToken(t, key, "john")
	app := contribWalkPasetoApp(key)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, body, _, err := contribWalkPasetoDo(app, http.MethodGet, "/api/restricted", "Bearer "+token)
			if err == nil && (status != 200 || body != "Welcome john") {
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

func TestContribWalkPasetoPayloadSurvivesReuse(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	app := fiber.New()
	app.Use(New(Config{SymmetricKey: key, Extractor: extractors.FromAuthHeader("Bearer")}))
	var kept []string
	app.Get("/", func(c fiber.Ctx) error {
		kept = append(kept, FromContext(c).(string))
		return c.SendStatus(200)
	})
	h := app.Handler()
	fctx := &fasthttp.RequestCtx{}
	for _, subject := range []string{"first", "second"} {
		token := contribWalkPasetoToken(t, key, subject)
		fctx.Request.Reset()
		fctx.Request.Header.SetMethod(fiber.MethodGet)
		fctx.Request.SetRequestURI("/")
		fctx.Request.Header.Set(fiber.HeaderAuthorization, "Bearer "+token)
		h(fctx)
		if fctx.Response.StatusCode() != 200 {
			t.Fatalf("status %d", fctx.Response.StatusCode())
		}
	}
	if len(kept) != 2 || kept[0] != "first" || kept[1] != "second" {
		t.Errorf("retained payloads changed: %q", kept)
	}
}
