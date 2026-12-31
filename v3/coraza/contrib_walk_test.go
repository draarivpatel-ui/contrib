package coraza

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/gofiber/fiber/v3"
	fiberrecover "github.com/gofiber/fiber/v3/middleware/recover"
)

const contribWalkRules = `SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS:value "@streq blocked" "id:1001,phase:2,deny,status:403,msg:'blocked value'"`

func contribWalkCorazaApp() *fiber.App {
	cfg := ConfigDefault
	cfg.DirectivesFile = []string{"coraza.conf"}
	cfg.RootFS = fstest.MapFS{
		"coraza.conf": &fstest.MapFile{Data: []byte(contribWalkRules)},
	}
	cfg.Next = func(c fiber.Ctx) bool { return c.Path() == "/skip" }
	cfg.BlockHandler = func(c fiber.Ctx, details InterruptionDetails) error {
		return c.Status(fiber.StatusTeapot).SendString("custom block")
	}
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	app.Use(fiberrecover.New())
	app.Use(New(cfg))
	app.All("/", func(c fiber.Ctx) error { return c.SendString("ok") })
	app.Post("/echo", func(c fiber.Ctx) error { return c.Send(c.BodyRaw()) })
	app.Group("/prefix").All("/", func(c fiber.Ctx) error { return c.SendString("prefix") })
	app.Get("/skip", func(c fiber.Ctx) error { return c.SendString("skip") })
	app.Get("/error", func(c fiber.Ctx) error { return fiber.ErrInternalServerError })
	app.Get("/panic", func(c fiber.Ctx) error { panic("contrib walk") })
	return app
}

func contribWalkCorazaDo(app *fiber.App, method, target, body string) (int, string, error) {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set(fiber.HeaderContentType, "application/x-www-form-urlencoded")
	}
	resp, err := app.Test(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(responseBody), err
}

func TestContribWalkCorazaREADMEAndRequests(t *testing.T) {
	app := contribWalkCorazaApp()
	for _, tc := range []struct {
		method, target, body string
		status               int
	}{
		{http.MethodGet, "/", "", 200},
		{http.MethodGet, "/?value=", "", 200},
		{http.MethodGet, "/?value=blocked", "", 418},
		{http.MethodGet, "/?value=one&value=two", "", 200},
		{http.MethodGet, "/?value=one&value=blocked", "", 418},
		{http.MethodGet, "/?value=wrong", "", 200},
		{http.MethodGet, "/?value=" + strings.Repeat("x", 8192), "", 200},
		{http.MethodPost, "/echo", "value=blocked", 418},
		{http.MethodPost, "/echo", "value=ok", 200},
		{http.MethodGet, "/prefix/?value=blocked", "", 418},
		{http.MethodGet, "/skip?value=blocked", "", 200},
		{http.MethodHead, "/", "", 200},
		{http.MethodHead, "/?value=blocked", "", 418},
		{http.MethodOptions, "/", "", 200},
		{http.MethodOptions, "/?value=blocked", "", 418},
		{http.MethodGet, "/error", "", 500},
		{http.MethodGet, "/panic", "", 500},
	} {
		status, body, err := contribWalkCorazaDo(app, tc.method, tc.target, tc.body)
		if err != nil || status != tc.status {
			t.Errorf("%s %s: got %d %q, want %d, %v", tc.method, tc.target, status, body, tc.status, err)
		}
		if status == 418 && tc.method != http.MethodHead && body != "custom block" {
			t.Errorf("BlockHandler option missing: %q", body)
		}
	}
}

func TestContribWalkCorazaConcurrent(t *testing.T) {
	app := contribWalkCorazaApp()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			target := "/?value=ok"
			want := 200
			if i%2 == 1 {
				target = "/?value=blocked"
				want = 418
			}
			status, _, err := contribWalkCorazaDo(app, http.MethodGet, target, "")
			if err == nil && status != want {
				err = fmt.Errorf("GET %s: got %d, want %d", target, status, want)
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
