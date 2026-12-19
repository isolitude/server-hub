package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestValidateAndResolveTargetLoopback(t *testing.T) {
	if _, err := validateAndResolveTarget(context.Background(), "8.8.8.8:22", false); err == nil {
		t.Fatalf("expected non-loopback IPv4 target to be rejected")
	}
	if _, err := validateAndResolveTarget(context.Background(), "127.0.0.1:22", false); err != nil {
		t.Fatalf("expected 127.0.0.1:22 to be accepted: %v", err)
	}
	if _, err := validateAndResolveTarget(context.Background(), "[::1]:22", false); err != nil {
		t.Fatalf("expected [::1]:22 to be accepted: %v", err)
	}
	if _, err := validateAndResolveTarget(context.Background(), "8.8.8.8:22", true); err != nil {
		t.Fatalf("expected non-loopback allowed when flag is true: %v", err)
	}
}

func TestRelayRejectsUnauthorizedOrigin(t *testing.T) {
	srv := httptest.NewServer(newRelayHandler(relayConfig{
		target:           "127.0.0.1:22",
		allowedOrigins:   parseAllowedOrigins("http://localhost:5173"),
		allowEmptyOrigin: false,
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Unauthorized Origin must return HTTP 403.
	_, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{"https://evil.example.com"}},
	})
	if err == nil {
		t.Fatalf("expected unauthorized origin dial to fail")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403, got resp=%v err=%v", resp, err)
	}

	// Empty Origin must also be rejected when allowEmptyOrigin=false.
	_, resp2, err := websocket.Dial(ctx, wsURL, nil)
	if err == nil {
		t.Fatalf("expected empty origin dial to fail")
	}
	if resp2 == nil || resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for empty origin, got resp=%v err=%v", resp2, err)
	}
}

func TestRelayProxiesBinaryBytesToLocalEcho(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	srv := httptest.NewServer(newRelayHandler(relayConfig{
		target:           echoLn.Addr().String(),
		allowedOrigins:   parseAllowedOrigins("http://localhost:5173"),
		allowEmptyOrigin: false,
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	wsConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{"http://localhost:5173"}},
	})
	if err != nil {
		t.Fatalf("authorized websocket dial failed: %v", err)
	}
	defer wsConn.Close(websocket.StatusNormalClosure, "done")

	payload := []byte("SSH-2.0-test-\x00\xff-你好")
	if err := wsConn.Write(ctx, websocket.MessageBinary, payload); err != nil {
		t.Fatalf("write failed: %v", err)
	}

	msgType, got, err := wsConn.Read(ctx)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if msgType != websocket.MessageBinary {
		t.Fatalf("expected binary message, got %v", msgType)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q want %q", got, payload)
	}
}
