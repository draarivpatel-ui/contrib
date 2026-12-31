package websocket

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	ws "github.com/fasthttp/websocket"
	"github.com/gofiber/fiber/v3"
)

func contribWalkWSConfig() Config {
	return Config{Origins: []string{"*"}, Subprotocols: []string{"probe"}}
}

func contribWalkWSApp() *fiber.App {
	app := fiber.New(fiber.Config{ReadBufferSize: 16384})
	upgrade := func(c fiber.Ctx) error {
		if IsWebSocketUpgrade(c) {
			c.Locals("allowed", true)
			return c.Next()
		}
		return fiber.ErrUpgradeRequired
	}
	app.Use("/ws", upgrade)
	app.Use("/prefix/ws", upgrade)
	handler := New(func(c *Conn) {
		defer c.Close()
		value := fmt.Sprintf("%s|%s|%s|%t", c.Params("id"), c.Query("v"), c.Cookies("session"), c.Locals("allowed") == true)
		if err := c.WriteMessage(ws.TextMessage, []byte(value)); err != nil {
			return
		}
		messageType, message, err := c.ReadMessage()
		if err == nil {
			_ = c.WriteMessage(messageType, message)
		}
	}, contribWalkWSConfig())
	app.Get("/ws/panic", New(func(c *Conn) { panic("contrib walk") }, contribWalkWSConfig()))
	app.Get("/ws/:id", handler)
	app.Get("/prefix/ws/:id", handler)
	return app
}

func contribWalkWSReject(app *fiber.App, method, target string, headers http.Header) (int, http.Header, error) {
	req := httptest.NewRequest(method, target, nil)
	for key, values := range headers {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}
	resp, err := app.Test(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header, err
}

func TestContribWalkWSREADMERejections(t *testing.T) {
	app := contribWalkWSApp()
	for _, tc := range []struct {
		method, target string
		headers        http.Header
		status         int
	}{
		{http.MethodGet, "/ws/123", nil, 426},
		{http.MethodGet, "/ws/123", http.Header{"Upgrade": []string{""}}, 426},
		{http.MethodPost, "/ws/123", nil, 426},
		{http.MethodGet, "/prefix/ws/123", nil, 426},
		{http.MethodHead, "/ws/123", nil, 426},
		{http.MethodOptions, "/ws/123", nil, 426},
		{http.MethodGet, "/ws/123", http.Header{"Connection": []string{"Upgrade"}, "Upgrade": []string{"websocket"}, "Sec-WebSocket-Version": []string{"13"}}, 400},
		{http.MethodGet, "/ws/123", http.Header{"Connection": []string{"Upgrade"}, "Upgrade": []string{"websocket"}, "Sec-WebSocket-Version": []string{"13"}, "Sec-WebSocket-Key": []string{""}}, 400},
		{http.MethodGet, "/ws/123", http.Header{"Connection": []string{"Upgrade"}, "Upgrade": []string{"websocket"}, "Sec-WebSocket-Version": []string{"13"}, "Sec-WebSocket-Key": []string{"bad", "bad"}}, 400},
		{http.MethodGet, "/ws/123", http.Header{"Connection": []string{"Upgrade"}, "Upgrade": []string{"websocket"}, "Sec-WebSocket-Version": []string{"13"}, "Sec-WebSocket-Key": []string{strings.Repeat("x", 8192)}}, 400},
		{http.MethodGet, "/ws/123", http.Header{"Connection": []string{"Upgrade"}, "Upgrade": []string{"websocket"}, "Sec-WebSocket-Version": []string{"8"}, "Sec-WebSocket-Key": []string{"bad"}}, 400},
	} {
		status, headers, err := contribWalkWSReject(app, tc.method, tc.target, tc.headers)
		if err != nil || status != tc.status {
			t.Errorf("%s %s: got %d, want %d, %v", tc.method, tc.target, status, tc.status, err)
		}
		if tc.headers.Get("Sec-WebSocket-Version") == "8" && headers.Get("Sec-WebSocket-Version") != "13" {
			t.Errorf("supported version missing: %v", headers)
		}
	}
}

func contribWalkWSClient(addr string, id int) error {
	identity := fmt.Sprint(id)
	headers := http.Header{}
	headers.Set("Cookie", "session=cookie"+identity)
	headers.Set("Sec-WebSocket-Protocol", "probe")
	url := fmt.Sprintf("ws://%s/ws/%s?v=value%s", addr, identity, identity)
	conn, resp, err := ws.DefaultDialer.Dial(url, headers)
	if err != nil {
		if resp != nil {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return fmt.Errorf("dial: %w, status %d, headers %v, body %s", err, resp.StatusCode, resp.Header, body)
		}
		return err
	}
	defer conn.Close()
	if resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Protocol") != "probe" {
		return fmt.Errorf("handshake response: %d, %v", resp.StatusCode, resp.Header)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, message, err := conn.ReadMessage()
	if err != nil {
		return err
	}
	want := fmt.Sprintf("%s|value%s|cookie%s|true", identity, identity, identity)
	if string(message) != want {
		return fmt.Errorf("captured values: got %q, want %q", message, want)
	}
	if err := conn.WriteMessage(ws.TextMessage, []byte("echo"+identity)); err != nil {
		return err
	}
	_, message, err = conn.ReadMessage()
	if err != nil {
		return err
	}
	if string(message) != "echo"+identity {
		return fmt.Errorf("echo: got %q", message)
	}
	return nil
}

func TestContribWalkWSConcurrentAndPanic(t *testing.T) {
	app := contribWalkWSApp()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- app.Listener(listener, fiber.ListenConfig{DisableStartupMessage: true})
	}()
	defer func() {
		_ = app.Shutdown()
		_ = listener.Close()
		select {
		case <-serveErr:
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	}()

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, id := range []int{1, 2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := contribWalkWSClient(listener.Addr().String(), id); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	headers := http.Header{}
	headers.Set("Sec-WebSocket-Protocol", "probe")
	conn, resp, err := ws.DefaultDialer.Dial(fmt.Sprintf("ws://%s/ws/panic", listener.Addr().String()), headers)
	if err != nil {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var payload map[string]string
	if err := conn.ReadJSON(&payload); err != nil {
		t.Fatal(err)
	}
	if payload["error"] != "internal error" {
		t.Errorf("panic response: %v", payload)
	}
}
