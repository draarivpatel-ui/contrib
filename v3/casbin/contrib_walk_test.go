package casbin

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	casbinlib "github.com/casbin/casbin/v3"
	"github.com/gofiber/fiber/v3"
	fiberrecover "github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/valyala/fasthttp"
)

type contribWalkCall struct {
	subject string
	object  string
	method  string
}

type contribWalkEnforcer struct {
	casbinlib.IEnforcer
	mu    sync.Mutex
	calls []contribWalkCall
}

func (e *contribWalkEnforcer) Enforce(rvals ...any) (bool, error) {
	call := contribWalkCall{subject: fmt.Sprint(rvals[0]), object: fmt.Sprint(rvals[1])}
	if len(rvals) > 2 {
		call.method = fmt.Sprint(rvals[2])
	}
	e.mu.Lock()
	e.calls = append(e.calls, call)
	e.mu.Unlock()
	return call.subject != "bad" && call.object != "/forbidden", nil
}

func (e *contribWalkEnforcer) GetRolesForUser(name string, _ ...string) ([]string, error) {
	e.mu.Lock()
	e.calls = append(e.calls, contribWalkCall{subject: name, object: "roles"})
	e.mu.Unlock()
	if name == "alice" {
		return []string{"admin"}, nil
	}
	return nil, nil
}

func contribWalkCasbinApp(enf *contribWalkEnforcer) *fiber.App {
	authz := New(Config{
		Enforcer: enf,
		Lookup:   func(c fiber.Ctx) string { return c.Get("X-User") },
	})
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	app.Use(fiberrecover.New())
	ok := func(c fiber.Ctx) error { return c.SendString("ok") }
	app.Get("/permission", authz.RequiresPermissions([]string{"read"}), ok)
	app.Get("/role", authz.RequiresRoles([]string{"admin"}), ok)
	app.Get("/error", authz.RoutePermission(), func(c fiber.Ctx) error { return fiber.ErrInternalServerError })
	app.Get("/panic", authz.RoutePermission(), func(c fiber.Ctx) error { panic("contrib walk") })
	app.All("/:resource", authz.RoutePermission(), ok)
	app.Group("/prefix").All("/:resource", authz.RoutePermission(), ok)
	return app
}

func contribWalkCasbinDo(app *fiber.App, method, target string, subjects ...string) (int, http.Header, error) {
	req := httptest.NewRequest(method, target, nil)
	for _, subject := range subjects {
		req.Header.Add("X-User", subject)
	}
	resp, err := app.Test(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header, err
}

func TestContribWalkCasbinREADMEAndRequests(t *testing.T) {
	enf := &contribWalkEnforcer{}
	app := contribWalkCasbinApp(enf)
	for _, tc := range []struct {
		method, target string
		subjects       []string
		status         int
	}{
		{http.MethodGet, "/resource", nil, 401},
		{http.MethodGet, "/resource", []string{""}, 401},
		{http.MethodGet, "/resource", []string{"bad"}, 403},
		{http.MethodGet, "/resource", []string{"alice"}, 200},
		{http.MethodGet, "/resource", []string{"alice", "bad"}, 200},
		{http.MethodGet, "/resource", []string{strings.Repeat("a", 4096)}, 200},
		{http.MethodGet, "/permission", []string{"alice"}, 200},
		{http.MethodGet, "/role", []string{"alice"}, 200},
		{http.MethodGet, "/role", []string{"bad"}, 403},
		{http.MethodGet, "/prefix/resource", []string{"alice"}, 200},
		{http.MethodHead, "/resource", []string{"alice"}, 200},
		{http.MethodOptions, "/resource", []string{"alice"}, 200},
		{http.MethodGet, "/error", []string{"alice"}, 500},
		{http.MethodGet, "/panic", []string{"alice"}, 500},
	} {
		status, headers, err := contribWalkCasbinDo(app, tc.method, tc.target, tc.subjects...)
		if err != nil || status != tc.status {
			t.Errorf("%s %s with %q: got %d, want %d, %v", tc.method, tc.target, tc.subjects, status, tc.status, err)
		}
		if tc.status == 401 && !strings.HasPrefix(headers.Get(fiber.HeaderWWWAuthenticate), "Bearer") {
			t.Errorf("missing challenge: %v", headers)
		}
	}
}

func TestContribWalkCasbinConcurrent(t *testing.T) {
	app := contribWalkCasbinApp(&contribWalkEnforcer{})
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			subject := "alice"
			want := 200
			if i%2 == 1 {
				subject = "bad"
				want = 403
			}
			status, _, err := contribWalkCasbinDo(app, http.MethodGet, "/resource", subject)
			if err == nil && status != want {
				err = fmt.Errorf("got %d, want %d", status, want)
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

func TestContribWalkCasbinRetainedValues(t *testing.T) {
	enf := &contribWalkEnforcer{}
	authz := New(Config{Enforcer: enf, Lookup: func(c fiber.Ctx) string { return c.Get("X-User") }})
	app := fiber.New()
	app.All("/:resource", authz.RoutePermission(), func(c fiber.Ctx) error { return c.SendStatus(200) })
	h := app.Handler()
	fctx := &fasthttp.RequestCtx{}
	for _, r := range []struct{ method, path, subject string }{{"GET", "/first", "first"}, {"POST", "/second", "second"}} {
		fctx.Request.Reset()
		fctx.Request.Header.SetMethod(r.method)
		fctx.Request.SetRequestURI(r.path)
		fctx.Request.Header.Set("X-User", r.subject)
		h(fctx)
		if fctx.Response.StatusCode() != 200 {
			t.Fatalf("status %d", fctx.Response.StatusCode())
		}
	}
	enf.mu.Lock()
	defer enf.mu.Unlock()
	if len(enf.calls) != 2 {
		t.Fatalf("got %d calls, want 2", len(enf.calls))
	}
	first := enf.calls[0]
	if first.subject != "first" || first.object != "/first" || first.method != "GET" {
		t.Errorf("first retained call changed: %+v", first)
	}
}
