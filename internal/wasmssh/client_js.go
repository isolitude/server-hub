//go:build js && wasm

package wasmssh

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"syscall/js"
	"time"

	"server-hub/proto"
)

const bridgeVersion = "0.1.0-stage1"

var (
	sessionsMu sync.Mutex
	sessions   = make(map[string]*Session)
	nextSessID atomic.Uint64
)

// RegisterJS attaches the ServerHubSSH API object onto globalThis and notifies __onServerHubSSHReady if present.
func RegisterJS() {
	api := js.Global().Get("Object").New()
	api.Set("version", bridgeVersion)
	api.Set("connect", js.FuncOf(jsConnect))
	api.Set("openSibling", js.FuncOf(jsOpenSibling))
	api.Set("write", js.FuncOf(jsWrite))
	api.Set("resize", js.FuncOf(jsResize))
	api.Set("close", js.FuncOf(jsClose))
	api.Set("signChallenge", js.FuncOf(jsSignChallenge))
	api.Set("generateIdentityKey", js.FuncOf(jsGenerateIdentityKey))
	api.Set("derivePublicKey", js.FuncOf(jsDerivePublicKey))

	js.Global().Set("ServerHubSSH", api)

	readyCB := js.Global().Get("__onServerHubSSHReady")
	if readyCB.Type() == js.TypeFunction {
		readyCB.Invoke(api)
	}
}

func newPromise(fn func(resolve, reject js.Value)) js.Value {
	var executor js.Func
	executor = js.FuncOf(func(_ js.Value, args []js.Value) any {
		resolve := args[0]
		reject := args[1]
		go fn(resolve, reject)
		return nil
	})
	defer executor.Release()
	return js.Global().Get("Promise").New(executor)
}

func makeJSError(err error) js.Value {
	errObj := js.Global().Get("Error").New(err.Error())
	code := "CONNECT_FAILED"

	var mismatch *HostKeyMismatchError
	var relayErr *RelayError
	switch {
	case errors.As(err, &mismatch):
		code = "HOST_KEY_MISMATCH"
		details := js.Global().Get("Object").New()
		details.Set("nodeId", mismatch.NodeID)
		details.Set("expectedKeyType", mismatch.ExpectedKeyType)
		details.Set("expectedFingerprint", mismatch.ExpectedFingerprint)
		details.Set("actualKeyType", mismatch.ActualKeyType)
		details.Set("actualFingerprint", mismatch.ActualFingerprint)
		errObj.Set("details", details)
	case errors.Is(err, ErrHostKeyRejected):
		code = "HOST_KEY_REJECTED"
	case errors.Is(err, ErrPassphraseRequired):
		code = "PASSPHRASE_REQUIRED"
	case errors.Is(err, ErrDeviceKeyRequired):
		code = "DEVICE_KEY_REQUIRED"
	case errors.Is(err, ErrTunnelAuthDenied):
		code = "TUNNEL_AUTH_DENIED"
	case errors.As(err, &relayErr):
		code = "RELAY_ERROR"
	default:
		msg := err.Error()
		if strings.Contains(msg, "unable to authenticate") || strings.Contains(msg, "handshake failed: ssh: unable to authenticate") {
			code = "AUTH_FAILED"
		}
	}

	errObj.Set("code", code)
	return errObj
}

func readBytesOpt(v js.Value) ([]byte, error) {
	if v.IsUndefined() || v.IsNull() {
		return nil, nil
	}
	if v.Type() == js.TypeString {
		return []byte(v.String()), nil
	}
	u8Ctor := js.Global().Get("Uint8Array")
	if v.InstanceOf(u8Ctor) {
		out := make([]byte, v.Get("byteLength").Int())
		js.CopyBytesToGo(out, v)
		return out, nil
	}
	return nil, errors.New("expected string or Uint8Array")
}

func stringProp(obj js.Value, key string) string {
	v := obj.Get(key)
	if v.Type() != js.TypeString {
		return ""
	}
	return v.String()
}

func intProp(obj js.Value, key string, fallback int) int {
	v := obj.Get(key)
	if v.Type() != js.TypeNumber {
		return fallback
	}
	return v.Int()
}

func hostKeyInfoToJS(info HostKeyInfo) js.Value {
	obj := js.Global().Get("Object").New()
	obj.Set("nodeId", info.NodeID)
	obj.Set("keyType", info.KeyType)
	obj.Set("fingerprint", info.Fingerprint)
	obj.Set("publicKeyBase64", info.PublicKeyBase64)
	if info.RemoteAddr != "" {
		obj.Set("remoteAddr", info.RemoteAddr)
	}
	return obj
}

func awaitHostKeyPrompt(ctx context.Context, cb js.Value, info HostKeyInfo) (bool, error) {
	if cb.Type() != js.TypeFunction {
		return false, ErrHostKeyRejected
	}

	type promptResult struct {
		approved bool
		err      error
	}
	resCh := make(chan promptResult, 1)

	var (
		onFulfilled js.Func
		onRejected  js.Func
	)
	onFulfilled = js.FuncOf(func(_ js.Value, args []js.Value) any {
		approved := len(args) > 0 && args[0].Truthy()
		select {
		case resCh <- promptResult{approved: approved}:
		default:
		}
		return nil
	})
	onRejected = js.FuncOf(func(_ js.Value, args []js.Value) any {
		msg := "host key verification prompt failed"
		if len(args) > 0 && !args[0].IsUndefined() && !args[0].IsNull() {
			msg = args[0].String()
		}
		select {
		case resCh <- promptResult{err: errors.New(msg)}:
		default:
		}
		return nil
	})

	defer onFulfilled.Release()
	defer onRejected.Release()

	ret := cb.Invoke(hostKeyInfoToJS(info))
	promise := js.Global().Get("Promise").Call("resolve", ret)
	promise.Call("then", onFulfilled, onRejected)

	select {
	case res := <-resCh:
		return res.approved, res.err
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

func jsConnect(_ js.Value, args []js.Value) any {
	if len(args) < 1 || args[0].Type() != js.TypeObject {
		return newPromise(func(_, reject js.Value) {
			reject.Invoke(makeJSError(errors.New("connect requires an options object")))
		})
	}
	opts := args[0]

	return newPromise(func(resolve, reject js.Value) {
		wsURL := stringProp(opts, "wsUrl")
		nodeID := stringProp(opts, "nodeId")
		username := stringProp(opts, "username")
		cols := intProp(opts, "cols", defaultCols)
		rows := intProp(opts, "rows", defaultRows)
		term := stringProp(opts, "term")
		aliveIntervalSec := intProp(opts, "serverAliveIntervalSec", 0)
		aliveCountMax := intProp(opts, "serverAliveCountMax", 0)
		allowLoginKeyAsGate := false
		if v := opts.Get("allowLoginKeyAsGate"); v.Type() == js.TypeBoolean {
			allowLoginKeyAsGate = v.Bool()
		}

		keyPEM, err := readBytesOpt(opts.Get("privateKeyPem"))
		if err != nil {
			reject.Invoke(makeJSError(fmt.Errorf("invalid privateKeyPem: %w", err)))
			return
		}
		passphrase, err := readBytesOpt(opts.Get("passphrase"))
		if err != nil {
			clear(keyPEM)
			reject.Invoke(makeJSError(fmt.Errorf("invalid passphrase: %w", err)))
			return
		}

		relayTicket := stringProp(opts, "relayTicket")
		expectedMode := stringProp(opts, "expectedMode")
		deviceKeyPEM, err := readBytesOpt(opts.Get("devicePrivateKeyPem"))
		if err != nil {
			clear(keyPEM)
			clear(passphrase)
			reject.Invoke(makeJSError(fmt.Errorf("invalid devicePrivateKeyPem: %w", err)))
			return
		}
		devicePassphrase, err := readBytesOpt(opts.Get("devicePassphrase"))
		if err != nil {
			clear(keyPEM)
			clear(passphrase)
			clear(deviceKeyPEM)
			reject.Invoke(makeJSError(fmt.Errorf("invalid devicePassphrase: %w", err)))
			return
		}

		var pinned *PinnedHostKey
		pinnedVal := opts.Get("pinnedHostKey")
		if !pinnedVal.IsUndefined() && !pinnedVal.IsNull() && pinnedVal.Type() == js.TypeObject {
			pinned = &PinnedHostKey{
				NodeID:          stringProp(pinnedVal, "nodeId"),
				KeyType:         stringProp(pinnedVal, "keyType"),
				Fingerprint:     stringProp(pinnedVal, "fingerprint"),
				PublicKeyBase64: stringProp(pinnedVal, "publicKeyBase64"),
			}
			if pinned.NodeID == "" {
				pinned.NodeID = nodeID
			}
		}

		onVerify := opts.Get("onVerifyHostKey")
		onData := opts.Get("onData")
		onClose := opts.Get("onClose")

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		conn, err := DialWebSocket(ctx, wsURL)
		if err != nil {
			clear(keyPEM)
			clear(passphrase)
			clear(deviceKeyPEM)
			clear(devicePassphrase)
			reject.Invoke(makeJSError(err))
			return
		}

		if relayTicket != "" {
			hsDeviceKey := deviceKeyPEM
			hsDevicePass := devicePassphrase
			if len(hsDeviceKey) == 0 && allowLoginKeyAsGate && len(keyPEM) > 0 {
				clear(devicePassphrase)
				// Only copy main SSH key when explicitly allowed by caller (default false).
				hsDeviceKey = append([]byte(nil), keyPEM...)
				hsDevicePass = append([]byte(nil), passphrase...)
			}
			if err := RelayHandshake(ctx, conn, RelayHandshakeOptions{
				NodeID:           nodeID,
				RelayTicket:      relayTicket,
				ExpectedMode:     expectedMode,
				DeviceKeyPEM:     hsDeviceKey,
				DevicePassphrase: hsDevicePass,
			}); err != nil {
				clear(keyPEM)
				clear(passphrase)
				_ = conn.Close()
				reject.Invoke(makeJSError(err))
				return
			}
		} else {
			clear(deviceKeyPEM)
			clear(devicePassphrase)
		}

		sessionID := fmt.Sprintf("ssh-%d", nextSessID.Add(1))
		sess, err := DialConn(ctx, conn, ConnectConfig{
			NodeID:              nodeID,
			Username:            username,
			PrivateKeyPEM:       keyPEM,
			Passphrase:          passphrase,
			Cols:                cols,
			Rows:                rows,
			Term:                term,
			ServerAliveInterval: time.Duration(aliveIntervalSec) * time.Second,
			ServerAliveCountMax: aliveCountMax,
			PinnedHostKey:       pinned,
			PromptHostKey: func(pCtx context.Context, info HostKeyInfo) (bool, error) {
				return awaitHostKeyPrompt(pCtx, onVerify, info)
			},
			OnStdout: func(b []byte) {
				if onData.Type() != js.TypeFunction {
					return
				}
				u8 := js.Global().Get("Uint8Array").New(len(b))
				js.CopyBytesToJS(u8, b)
				onData.Invoke(u8)
			},
			OnClose: func(closeErr error) {
				sessionsMu.Lock()
				delete(sessions, sessionID)
				sessionsMu.Unlock()

				if onClose.Type() == js.TypeFunction {
					reason := "closed"
					if closeErr != nil {
						reason = closeErr.Error()
					}
					onClose.Invoke(reason)
				}
			},
		})
		if err != nil {
			reject.Invoke(makeJSError(err))
			return
		}

		sessionsMu.Lock()
		sessions[sessionID] = sess
		sessionsMu.Unlock()

		result := js.Global().Get("Object").New()
		result.Set("sessionId", sessionID)
		result.Set("hostKey", hostKeyInfoToJS(sess.VerifiedHostKey()))
		resolve.Invoke(result)
	})
}

func getSession(id string) (*Session, error) {
	sessionsMu.Lock()
	sess, ok := sessions[id]
	sessionsMu.Unlock()
	if !ok || sess == nil {
		return nil, fmt.Errorf("unknown SSH session %q", id)
	}
	return sess, nil
}

func jsOpenSibling(_ js.Value, args []js.Value) any {
	return newPromise(func(resolve, reject js.Value) {
		if len(args) < 1 {
			reject.Invoke(makeJSError(errors.New("openSibling requires (sessionId, opts?)")))
			return
		}
		parent, err := getSession(args[0].String())
		if err != nil {
			reject.Invoke(makeJSError(err))
			return
		}

		cols := defaultCols
		rows := defaultRows
		term := ""
		var onData js.Value
		var onClose js.Value

		if len(args) >= 2 && args[1].Type() == js.TypeObject && !args[1].IsNull() {
			opts := args[1]
			cols = intProp(opts, "cols", defaultCols)
			rows = intProp(opts, "rows", defaultRows)
			term = stringProp(opts, "term")
			onData = opts.Get("onData")
			onClose = opts.Get("onClose")
		}

		sessionID := fmt.Sprintf("ssh-%d", nextSessID.Add(1))
		sess, err := parent.OpenSibling(ShellConfig{
			Cols: cols,
			Rows: rows,
			Term: term,
			OnStdout: func(b []byte) {
				if onData.Type() != js.TypeFunction {
					return
				}
				u8 := js.Global().Get("Uint8Array").New(len(b))
				js.CopyBytesToJS(u8, b)
				onData.Invoke(u8)
			},
			OnClose: func(closeErr error) {
				sessionsMu.Lock()
				delete(sessions, sessionID)
				sessionsMu.Unlock()

				if onClose.Type() == js.TypeFunction {
					reason := "closed"
					if closeErr != nil {
						reason = closeErr.Error()
					}
					onClose.Invoke(reason)
				}
			},
		})
		if err != nil {
			reject.Invoke(makeJSError(err))
			return
		}

		sessionsMu.Lock()
		sessions[sessionID] = sess
		sessionsMu.Unlock()

		result := js.Global().Get("Object").New()
		result.Set("sessionId", sessionID)
		result.Set("hostKey", hostKeyInfoToJS(sess.VerifiedHostKey()))
		resolve.Invoke(result)
	})
}

func jsWrite(_ js.Value, args []js.Value) any {
	return newPromise(func(resolve, reject js.Value) {
		if len(args) < 2 {
			reject.Invoke(makeJSError(errors.New("write requires (sessionId, data)")))
			return
		}
		sess, err := getSession(args[0].String())
		if err != nil {
			reject.Invoke(makeJSError(err))
			return
		}
		data, err := readBytesOpt(args[1])
		if err != nil {
			reject.Invoke(makeJSError(err))
			return
		}
		if err := sess.Write(data); err != nil {
			reject.Invoke(makeJSError(err))
			return
		}
		resolve.Invoke(js.Undefined())
	})
}

func jsResize(_ js.Value, args []js.Value) any {
	return newPromise(func(resolve, reject js.Value) {
		if len(args) < 3 {
			reject.Invoke(makeJSError(errors.New("resize requires (sessionId, cols, rows)")))
			return
		}
		sess, err := getSession(args[0].String())
		if err != nil {
			reject.Invoke(makeJSError(err))
			return
		}
		if err := sess.Resize(args[1].Int(), args[2].Int()); err != nil {
			reject.Invoke(makeJSError(err))
			return
		}
		resolve.Invoke(js.Undefined())
	})
}

func jsClose(_ js.Value, args []js.Value) any {
	return newPromise(func(resolve, reject js.Value) {
		if len(args) < 1 {
			reject.Invoke(makeJSError(errors.New("close requires (sessionId)")))
			return
		}
		id := args[0].String()
		sessionsMu.Lock()
		sess, ok := sessions[id]
		if ok {
			delete(sessions, id)
		}
		sessionsMu.Unlock()

		if ok && sess != nil {
			_ = sess.Close()
		}
		resolve.Invoke(js.Undefined())
	})
}

func jsSignChallenge(_ js.Value, args []js.Value) any {
	return newPromise(func(resolve, reject js.Value) {
		if len(args) < 1 || args[0].Type() != js.TypeObject {
			reject.Invoke(makeJSError(errors.New("signChallenge requires an options object")))
			return
		}
		opts := args[0]
		keyPEM, err := readBytesOpt(opts.Get("devicePrivateKeyPem"))
		if err != nil {
			reject.Invoke(makeJSError(err))
			return
		}
		defer clear(keyPEM)

		passphrase, err := readBytesOpt(opts.Get("passphrase"))
		if err != nil {
			reject.Invoke(makeJSError(err))
			return
		}
		defer clear(passphrase)

		chVal := opts.Get("challenge")
		if chVal.Type() != js.TypeObject {
			reject.Invoke(makeJSError(errors.New("challenge object is required")))
			return
		}
		ch := proto.TunnelAuthChallenge{
			NodeID:    stringProp(chVal, "node_id"),
			Purpose:   stringProp(chVal, "purpose"),
			SessionID: stringProp(chVal, "session_id"),
			Challenge: stringProp(chVal, "challenge"),
			ExpiresAt: int64(intProp(chVal, "exp", 0)),
		}

		sig, err := SignTunnelChallenge(keyPEM, passphrase, ch)
		if err != nil {
			reject.Invoke(makeJSError(err))
			return
		}

		res := js.Global().Get("Object").New()
		res.Set("signature", sig)
		resolve.Invoke(res)
	})
}

func jsGenerateIdentityKey(_ js.Value, _ []js.Value) any {
	return newPromise(func(resolve, reject js.Value) {
		pemBytes, keyType, pubLine, fp, err := GenerateIdentityKey()
		if err != nil {
			reject.Invoke(makeJSError(err))
			return
		}
		defer clear(pemBytes)

		u8 := js.Global().Get("Uint8Array").New(len(pemBytes))
		js.CopyBytesToJS(u8, pemBytes)

		res := js.Global().Get("Object").New()
		res.Set("privateKeyPem", u8)
		res.Set("keyType", keyType)
		res.Set("publicKey", pubLine)
		res.Set("fingerprint", fp)
		resolve.Invoke(res)
	})
}

func jsDerivePublicKey(_ js.Value, args []js.Value) any {
	return newPromise(func(resolve, reject js.Value) {
		if len(args) < 1 {
			reject.Invoke(makeJSError(errors.New("derivePublicKey requires (privateKeyPem, passphrase?)")))
			return
		}
		pemBytes, err := readBytesOpt(args[0])
		if err != nil {
			reject.Invoke(makeJSError(err))
			return
		}
		defer clear(pemBytes)

		var passphrase []byte
		if len(args) >= 2 {
			passphrase, err = readBytesOpt(args[1])
			if err != nil {
				reject.Invoke(makeJSError(err))
				return
			}
			defer clear(passphrase)
		}

		keyType, pubLine, fp, err := DerivePublicKey(pemBytes, passphrase)
		if err != nil {
			reject.Invoke(makeJSError(err))
			return
		}

		res := js.Global().Get("Object").New()
		res.Set("keyType", keyType)
		res.Set("publicKey", pubLine)
		res.Set("fingerprint", fp)
		resolve.Invoke(res)
	})
}
