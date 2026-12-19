//go:build js && wasm

package wasmssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall/js"
	"time"
)

type wsAddr string

func (a wsAddr) Network() string { return "websocket" }
func (a wsAddr) String() string  { return string(a) }

type wsConn struct {
	ws         js.Value
	remoteAddr wsAddr

	mu            sync.Mutex
	readBuf       bytes.Buffer
	closed        bool
	closeErr      error
	readDeadline  time.Time
	writeDeadline time.Time

	readNotify chan struct{}
	textCh     chan string
	openDone   chan struct{}
	openOnce   sync.Once
	openErr    error

	closeCh   chan struct{}
	closeOnce sync.Once

	onOpenFn    js.Func
	onMessageFn js.Func
	onErrorFn   js.Func
	onCloseFn   js.Func
}

// DialWebSocket opens a browser or Node.js WebSocket and separates JSON text control frames
// (textCh) from raw binary SSHv2 frames (net.Conn Read/Write).
func DialWebSocket(ctx context.Context, wsURL string) (*wsConn, error) {
	if !strings.HasPrefix(wsURL, "ws://") && !strings.HasPrefix(wsURL, "wss://") {
		return nil, fmt.Errorf("invalid WebSocket URL scheme: %q", wsURL)
	}
	wsCtor := js.Global().Get("WebSocket")
	if wsCtor.IsUndefined() || wsCtor.IsNull() {
		return nil, errors.New("global WebSocket API is not available")
	}

	ws := wsCtor.New(wsURL)
	ws.Set("binaryType", "arraybuffer")

	c := &wsConn{
		ws:         ws,
		remoteAddr: wsAddr(wsURL),
		readNotify: make(chan struct{}, 1),
		textCh:     make(chan string, 16),
		openDone:   make(chan struct{}),
		closeCh:    make(chan struct{}),
	}

	c.onOpenFn = js.FuncOf(func(_ js.Value, _ []js.Value) any {
		c.openOnce.Do(func() {
			close(c.openDone)
		})
		return nil
	})

	c.onMessageFn = js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) == 0 {
			return nil
		}
		data := args[0].Get("data")
		if data.IsUndefined() || data.IsNull() {
			return nil
		}

		// Route text frames strictly to control channel so JSON handshake never corrupts binary SSHv2 bytes.
		if data.Type() == js.TypeString {
			msg := data.String()
			select {
			case c.textCh <- msg:
			default:
			}
			return nil
		}

		var chunk []byte
		abCtor := js.Global().Get("ArrayBuffer")
		u8Ctor := js.Global().Get("Uint8Array")
		if !abCtor.IsUndefined() && abCtor.Call("isView", data).Bool() {
			u8 := u8Ctor.New(data.Get("buffer"), data.Get("byteOffset"), data.Get("byteLength"))
			chunk = make([]byte, u8.Get("byteLength").Int())
			js.CopyBytesToGo(chunk, u8)
		} else if !abCtor.IsUndefined() && data.InstanceOf(abCtor) {
			u8 := u8Ctor.New(data)
			chunk = make([]byte, u8.Get("byteLength").Int())
			js.CopyBytesToGo(chunk, u8)
		} else {
			return nil
		}

		if len(chunk) == 0 {
			return nil
		}

		c.mu.Lock()
		if !c.closed {
			c.readBuf.Write(chunk)
		}
		c.mu.Unlock()
		c.signalRead()
		return nil
	})

	c.onErrorFn = js.FuncOf(func(_ js.Value, _ []js.Value) any {
		err := errors.New("WebSocket transport error")
		c.mu.Lock()
		if c.closeErr == nil {
			c.closeErr = err
		}
		c.mu.Unlock()
		c.openOnce.Do(func() {
			c.openErr = err
			close(c.openDone)
		})
		c.signalRead()
		return nil
	})

	c.onCloseFn = js.FuncOf(func(_ js.Value, args []js.Value) any {
		code := 0
		reason := ""
		if len(args) > 0 && !args[0].IsUndefined() && !args[0].IsNull() {
			if cv := args[0].Get("code"); cv.Type() == js.TypeNumber {
				code = cv.Int()
			}
			if rv := args[0].Get("reason"); rv.Type() == js.TypeString {
				reason = rv.String()
			}
		}

		var err error
		if code == 1000 || code == 0 {
			err = io.EOF
		} else if reason != "" {
			err = fmt.Errorf("WebSocket closed (code %d): %s", code, reason)
		} else {
			err = fmt.Errorf("WebSocket closed (code %d)", code)
		}

		c.mu.Lock()
		c.closed = true
		if c.closeErr == nil || errors.Is(c.closeErr, io.EOF) {
			c.closeErr = err
		}
		c.mu.Unlock()

		c.openOnce.Do(func() {
			if !errors.Is(err, io.EOF) {
				c.openErr = err
			} else {
				c.openErr = errors.New("WebSocket closed before opening")
			}
			close(c.openDone)
		})
		c.closeOnce.Do(func() {
			close(c.closeCh)
		})
		c.signalRead()
		return nil
	})

	ws.Set("onopen", c.onOpenFn)
	ws.Set("onmessage", c.onMessageFn)
	ws.Set("onerror", c.onErrorFn)
	ws.Set("onclose", c.onCloseFn)

	select {
	case <-c.openDone:
		if c.openErr != nil {
			_ = c.Close()
			return nil, c.openErr
		}
		return c, nil
	case <-ctx.Done():
		_ = c.Close()
		return nil, ctx.Err()
	}
}

func (c *wsConn) WriteText(msg string) error {
	c.mu.Lock()
	closed := c.closed
	err := c.closeErr
	c.mu.Unlock()
	if closed {
		if err == nil {
			err = net.ErrClosed
		}
		return err
	}
	c.ws.Call("send", msg)
	return nil
}

func (c *wsConn) ReadText(ctx context.Context) (string, error) {
	select {
	case msg := <-c.textCh:
		return msg, nil
	case <-c.closeCh:
		select {
		case msg := <-c.textCh:
			return msg, nil
		default:
		}
		c.mu.Lock()
		err := c.closeErr
		c.mu.Unlock()
		if err == nil {
			err = io.EOF
		}
		return "", err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// RelayHandshake performs the Hub blind relay ticket init and optional agent_tunnel device
// challenge signature handshake before standard SSHv2 begins over binary frames.
func RelayHandshake(ctx context.Context, c *wsConn, opts RelayHandshakeOptions) error {
	return RunRelayHandshake(ctx, c, opts)
}

func (c *wsConn) signalRead() {
	select {
	case c.readNotify <- struct{}{}:
	default:
	}
}

func (c *wsConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	for {
		c.mu.Lock()
		if c.readBuf.Len() > 0 {
			n, err := c.readBuf.Read(p)
			c.mu.Unlock()
			return n, err
		}
		if c.closed {
			err := c.closeErr
			if err == nil {
				err = io.EOF
			}
			c.mu.Unlock()
			return 0, err
		}
		deadline := c.readDeadline
		c.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !deadline.IsZero() {
			wait := time.Until(deadline)
			if wait <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case <-c.readNotify:
		case <-c.closeCh:
		case <-timerCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, os.ErrDeadlineExceeded
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (c *wsConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		err := c.closeErr
		if err == nil {
			err = net.ErrClosed
		}
		c.mu.Unlock()
		return 0, err
	}
	deadline := c.writeDeadline
	c.mu.Unlock()

	if !deadline.IsZero() && time.Now().After(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	if len(p) == 0 {
		return 0, nil
	}

	u8 := js.Global().Get("Uint8Array").New(len(p))
	js.CopyBytesToJS(u8, p)
	c.ws.Call("send", u8)
	return len(p), nil
}

func (c *wsConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		if c.closeErr == nil {
			c.closeErr = net.ErrClosed
		}
		c.mu.Unlock()

		// Detach event handlers before releasing Go callbacks so late browser events do not panic.
		c.ws.Set("onopen", js.Null())
		c.ws.Set("onmessage", js.Null())
		c.ws.Set("onerror", js.Null())
		c.ws.Set("onclose", js.Null())

		readyState := c.ws.Get("readyState").Int()
		if readyState == 0 || readyState == 1 {
			c.ws.Call("close")
		}

		close(c.closeCh)
		c.signalRead()

		c.onOpenFn.Release()
		c.onMessageFn.Release()
		c.onErrorFn.Release()
		c.onCloseFn.Release()
	})
	return nil
}

func (c *wsConn) LocalAddr() net.Addr  { return wsAddr("wasm-local") }
func (c *wsConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *wsConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.mu.Unlock()
	c.signalRead()
	return nil
}

func (c *wsConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	c.signalRead()
	return nil
}

func (c *wsConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}
