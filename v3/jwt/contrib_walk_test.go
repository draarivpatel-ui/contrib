package jwtware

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
	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/valyala/fasthttp"
)

func contribWalkJWTToken(t *testing.T, key []byte) string {
	t.Helper()
	claims := jwtlib.MapClaims{
		"name":  "John Doe",
		"admin": true,
		"exp":   time.Now().Add(time.Hour).Unix(),
	}
	token, err := jwtlib.NewWithClaims(jwtlib.SigningMethodHS256, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func contribWalkJWTApp(key []byte, token string, processed *[]string) *fiber.App {
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	app.Use(fiberrecover.New())
	app.Get("/public", func(c fiber.Ctx) error { return c.SendString("public") })
	cfg := Config{
		SigningKey: SigningKey{Key: key, JWTAlg: "HS256"},
		Extractor:  extractors.FromAuthHeader("Bearer"),
		Realm:      "Probe",
	}
	if processed != nil {
		cfg.TokenProcessorFunc = func(token string) (string, error) {
			*processed = append(*processed, token)
			return token, nil
		}
	}
	app.Use(New(cfg))
	restricted := func(c fiber.Ctx) error {
		user := FromContext(c)
		claims := user.Claims.(jwtlib.MapClaims)
		name, _ := claims["name"].(string)
		return c.SendString("Welcome " + name)
	}
	app.All("/restricted", restricted)
	app.Group("/prefix").All("/restricted", restricted)
	app.Get("/error", func(c fiber.Ctx) error { return fiber.ErrInternalServerError })
	app.Get("/panic", func(c fiber.Ctx) error { panic("contrib walk") })
	return app
}

func contribWalkJWTDo(app *fiber.App, method, target string, auth ...string) (int, string, http.Header, error) {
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

func TestContribWalkJWTREADMEAndRequests(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	token := contribWalkJWTToken(t, key)
	app := contribWalkJWTApp(key, token, nil)
	valid := "Bearer " + token
	for _, tc := range []struct {
		method, target string
		auth           []string
		status         int
		body           string
	}{
		{http.MethodGet, "/public", nil, 200, "public"},
		{http.MethodGet, "/restricted", nil, 400, ""},
		{http.MethodGet, "/restricted", []string{""}, 400, ""},
		{http.MethodGet, "/restricted", []string{"Bearer wrong"}, 401, ""},
		{http.MethodGet, "/restricted", []string{valid, valid}, 200, "Welcome John Doe"},
		{http.MethodGet, "/restricted", []string{"Bearer " + strings.Repeat("x", 8192)}, 401, ""},
		{http.MethodGet, "/restricted", []string{valid}, 200, "Welcome John Doe"},
		{http.MethodGet, "/prefix/restricted", []string{valid}, 200, "Welcome John Doe"},
		{http.MethodHead, "/restricted", []string{valid}, 200, ""},
		{http.MethodOptions, "/restricted", []string{valid}, 200, ""},
		{http.MethodGet, "/error", []string{valid}, 500, ""},
		{http.MethodGet, "/panic", []string{valid}, 500, ""},
	} {
		status, body, headers, err := contribWalkJWTDo(app, tc.method, tc.target, tc.auth...)
		if err != nil || status != tc.status || (tc.body != "" && body != tc.body) {
			t.Errorf("%s %s: got %d %q, want %d %q, %v", tc.method, tc.target, status, body, tc.status, tc.body, err)
		}
		if tc.status == 400 && !strings.Contains(headers.Get(fiber.HeaderWWWAuthenticate), `realm="Probe"`) {
			t.Errorf("realm option missing: %v", headers)
		}
	}
}

func TestContribWalkJWTConcurrent(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	token := contribWalkJWTToken(t, key)
	app := contribWalkJWTApp(key, token, nil)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, body, _, err := contribWalkJWTDo(app, http.MethodGet, "/restricted", "Bearer "+token)
			if err == nil && (status != 200 || body != "Welcome John Doe") {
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

func TestContribWalkJWTProcessorRetainedValue(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	var processed []string
	app := contribWalkJWTApp(key, "", &processed)
	h := app.Handler()
	fctx := &fasthttp.RequestCtx{}
	for _, value := range []string{"first", "second"} {
		fctx.Request.Reset()
		fctx.Request.Header.SetMethod(fiber.MethodGet)
		fctx.Request.SetRequestURI("/restricted")
		fctx.Request.Header.Set(fiber.HeaderAuthorization, "Bearer "+value)
		h(fctx)
	}
	if len(processed) != 2 || processed[0] != "first" || processed[1] != "second" {
		t.Errorf("processor retained values changed: %q", processed)
	}
}
