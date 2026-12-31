package i18n

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gofiber/fiber/v3"
	goi18n "github.com/nicksnyder/go-i18n/v2/i18n"
	"github.com/valyala/fasthttp"
	"golang.org/x/text/language"
)

func contribWalkI18nTranslator() *I18n {
	return New(&Config{
		RootPath:        "localize",
		AcceptLanguages: []language.Tag{language.English, language.German},
		DefaultLanguage: language.English,
		Loader: LoaderFunc(func(name string) ([]byte, error) {
			if strings.HasSuffix(name, "de.yaml") {
				return []byte("welcome: Hallo\nwelcomeWithName: \"Hallo {{.name}}\"\n"), nil
			}
			return []byte("welcome: Hello\nwelcomeWithName: \"Hello {{.name}}\"\n"), nil
		}),
	})
}

func contribWalkI18nApp() *fiber.App {
	translator := contribWalkI18nTranslator()
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	register := func(router fiber.Router) {
		router.Get("/", func(c fiber.Ctx) error {
			message, err := translator.Localize(c, "welcome")
			if err != nil {
				return err
			}
			return c.SendString(message)
		})
		router.Get("/hello/:name", func(c fiber.Ctx) error {
			return c.SendString(translator.MustLocalize(c, &goi18n.LocalizeConfig{
				MessageID: "welcomeWithName",
				TemplateData: map[string]string{
					"name": c.Params("name"),
				},
			}))
		})
	}
	register(app)
	register(app.Group("/prefix"))
	app.Get("/error", func(c fiber.Ctx) error { return fiber.ErrInternalServerError })
	return app
}

func contribWalkI18nDo(app *fiber.App, method, target string) (int, string, error) {
	resp, err := app.Test(httptest.NewRequest(method, target, nil))
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

func TestContribWalkI18nREADMEAndRequests(t *testing.T) {
	app := contribWalkI18nApp()
	for _, tc := range []struct {
		method, target, body string
		status               int
	}{
		{http.MethodGet, "/", "Hello", 200},
		{http.MethodGet, "/?lang=", "Hello", 200},
		{http.MethodGet, "/?lang=de", "Hallo", 200},
		{http.MethodGet, "/?lang=unknown", "Hello", 200},
		{http.MethodGet, "/?lang=" + strings.Repeat("x", 8192), "Hello", 200},
		{http.MethodGet, "/hello/Aariv?lang=de", "Hallo Aariv", 200},
		{http.MethodGet, "/prefix/?lang=de", "Hallo", 200},
		{http.MethodHead, "/", "", 200},
		{http.MethodGet, "/error", "Internal Server Error", 500},
	} {
		status, body, err := contribWalkI18nDo(app, tc.method, tc.target)
		if err != nil {
			t.Fatal(err)
		}
		if status != tc.status || body != tc.body {
			t.Errorf("%s %s: got %d %q, want %d %q", tc.method, tc.target, status, body, tc.status, tc.body)
		}
	}

	for _, target := range []string{"/?lang=de&lang=en", "/options"} {
		method := http.MethodGet
		if target == "/options" {
			method = http.MethodOptions
			target = "/"
		}
		status, _, err := contribWalkI18nDo(app, method, target)
		if err != nil {
			t.Fatal(err)
		}
		if status >= 500 {
			t.Errorf("%s %s: unexpected status %d", method, target, status)
		}
	}
}

func TestContribWalkI18nConcurrent(t *testing.T) {
	app := contribWalkI18nApp()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			target := "/"
			want := "Hello"
			if i%2 == 1 {
				target = "/?lang=de"
				want = "Hallo"
			}
			status, body, err := contribWalkI18nDo(app, http.MethodGet, target)
			if err == nil && (status != 200 || body != want) {
				err = fmt.Errorf("got %d %q, want 200 %q", status, body, want)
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

func TestContribWalkI18nDefaultLangCopiesRetainedValue(t *testing.T) {
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	var kept []string
	app.Get("/", func(c fiber.Ctx) error {
		kept = append(kept, defaultLangHandler(c, "en"))
		return c.SendStatus(fiber.StatusOK)
	})
	h := app.Handler()
	fctx := &fasthttp.RequestCtx{}
	for _, value := range []string{"first", "second"} {
		fctx.Request.Reset()
		fctx.Request.Header.SetMethod(fiber.MethodGet)
		fctx.Request.SetRequestURI("/?lang=" + value)
		h(fctx)
		if fctx.Response.StatusCode() != 200 {
			t.Fatalf("status %d", fctx.Response.StatusCode())
		}
	}
	if len(kept) != 2 || kept[0] != "first" || kept[1] != "second" {
		t.Fatalf("retained languages changed: %q", kept)
	}
}
