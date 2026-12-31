package hcaptcha

import (
	"encoding/json"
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

func contribWalkHCaptchaDo(app *fiber.App, method, target, body string) (int, string, error) {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	resp, err := app.Test(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(responseBody), err
}

func TestContribWalkHCaptchaREADMEAndRequests(t *testing.T) {
	var mu sync.Mutex
	var verified []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		token := r.Form.Get("response")
		mu.Lock()
		verified = append(verified, token)
		mu.Unlock()
		w.Header().Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": r.Form.Get("secret") == "secret" && token == "good",
		})
	}))
	defer server.Close()

	app := fiber.New()
	app.Use(New(Config{SecretKey: "secret", SiteVerifyURL: server.URL}))
	app.Use(fiberrecover.New())
	app.All("/", func(c fiber.Ctx) error { return c.SendString("ok") })
	app.Group("/prefix").All("/", func(c fiber.Ctx) error { return c.SendString("prefix") })
	app.Get("/error", func(c fiber.Ctx) error { return fiber.ErrInternalServerError })
	app.Get("/panic", func(c fiber.Ctx) error { panic("contrib walk") })

	valid := `{"hcaptcha_token":"good"}`
	for _, tc := range []struct {
		method, target, body string
		status               int
	}{
		{http.MethodPost, "/", valid, 200},
		{http.MethodPost, "/", "", 400},
		{http.MethodPost, "/", `{"hcaptcha_token":""}`, 400},
		{http.MethodPost, "/", `{"hcaptcha_token":"wrong"}`, 403},
		{http.MethodPost, "/", `{"hcaptcha_token":"good","hcaptcha_token":"wrong"}`, 403},
		{http.MethodPost, "/", `{"hcaptcha_token":"` + strings.Repeat("x", 32*1024+1) + `"}`, 400},
		{http.MethodPost, "/prefix/", valid, 200},
		{http.MethodHead, "/", valid, 200},
		{http.MethodOptions, "/", valid, 200},
		{http.MethodGet, "/error", valid, 500},
		{http.MethodGet, "/panic", valid, 500},
	} {
		status, _, err := contribWalkHCaptchaDo(app, tc.method, tc.target, tc.body)
		if err != nil || status != tc.status {
			t.Errorf("%s %s: got %d, want %d, %v", tc.method, tc.target, status, tc.status, err)
		}
	}

	mu.Lock()
	if len(verified) == 0 {
		mu.Unlock()
		t.Fatal("verification server received no tokens")
	}
	first := verified[0]
	mu.Unlock()
	if first != "good" {
		t.Errorf("first verified token changed after later requests: %q", first)
	}
}

func TestContribWalkHCaptchaConcurrent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
		_, _ = io.WriteString(w, `{"success":true}`)
	}))
	defer server.Close()
	app := fiber.New()
	app.Use(New(Config{SecretKey: "secret", SiteVerifyURL: server.URL}))
	app.Post("/", func(c fiber.Ctx) error { return c.SendString("ok") })

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, body, err := contribWalkHCaptchaDo(app, http.MethodPost, "/", `{"hcaptcha_token":"good"}`)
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
