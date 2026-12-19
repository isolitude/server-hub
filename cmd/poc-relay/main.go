package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

type relayConfig struct {
	target           string
	tamperTarget     string
	allowNonLoopback bool
	allowedOrigins   map[string]struct{}
	allowEmptyOrigin bool
}

type readyInfo struct {
	ListenAddr        string `json:"listenAddr"`
	WSURL             string `json:"wsUrl"`
	TamperWSURL       string `json:"tamperWsUrl,omitempty"`
	Target            string `json:"target"`
	MockFingerprint   string `json:"mockFingerprint,omitempty"`
	TamperFingerprint string `json:"tamperFingerprint,omitempty"`
}

func parseAllowedOrigins(raw string) map[string]struct{} {
	out := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		o := strings.TrimSpace(part)
		if o == "" {
			continue
		}
		out[o] = struct{}{}
	}
	return out
}

func validateAndResolveTarget(ctx context.Context, addr string, allowNonLoopback bool) (string, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid target address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid target port %q", portStr)
	}

	if ip := net.ParseIP(host); ip != nil {
		if !allowNonLoopback && !ip.IsLoopback() {
			return "", fmt.Errorf("refusing non-loopback target IP %s (pass --allow-non-loopback to override)", ip.String())
		}
		return net.JoinHostPort(ip.String(), portStr), nil
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", fmt.Errorf("resolve target host %q: %w", host, err)
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("target host %q resolved to no addresses", host)
	}
	for _, ipAddr := range ips {
		if !allowNonLoopback && !ipAddr.IP.IsLoopback() {
			return "", fmt.Errorf("refusing target %q: resolved to non-loopback IP %s", addr, ipAddr.IP.String())
		}
	}
	return net.JoinHostPort(ips[0].IP.String(), portStr), nil
}

func isOriginAllowed(origin string, allowed map[string]struct{}, allowEmpty bool) bool {
	if origin == "" {
		return allowEmpty
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	canonical := u.Scheme + "://" + u.Host
	_, ok := allowed[canonical]
	return ok
}

func newRelayHandler(cfg relayConfig) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		serveProxy(w, r, cfg.target, cfg)
	})
	if cfg.tamperTarget != "" {
		mux.HandleFunc("/ws-tamper", func(w http.ResponseWriter, r *http.Request) {
			serveProxy(w, r, cfg.tamperTarget, cfg)
		})
	}
	return mux
}

func serveProxy(w http.ResponseWriter, r *http.Request, target string, cfg relayConfig) {
	origin := r.Header.Get("Origin")
	if !isOriginAllowed(origin, cfg.allowedOrigins, cfg.allowEmptyOrigin) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}

	resolvedAddr, err := validateAndResolveTarget(r.Context(), target, cfg.allowNonLoopback)
	if err != nil {
		log.Printf("target rejected: %v", err)
		http.Error(w, "target rejected", http.StatusForbidden)
		return
	}

	tcpDialer := net.Dialer{Timeout: 10 * time.Second}
	tcpConn, err := tcpDialer.DialContext(r.Context(), "tcp", resolvedAddr)
	if err != nil {
		log.Printf("dial target %s failed: %v", resolvedAddr, err)
		http.Error(w, "upstream dial failed", http.StatusBadGateway)
		return
	}
	defer tcpConn.Close()

	// Origin has already been strictly verified above.
	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		log.Printf("websocket accept failed: %v", err)
		return
	}
	defer wsConn.Close(websocket.StatusNormalClosure, "relay closed")

	wsNetConn := websocket.NetConn(r.Context(), wsConn, websocket.MessageBinary)
	defer wsNetConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(tcpConn, wsNetConn)
		if tc, ok := tcpConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(wsNetConn, tcpConn)
		_ = wsNetConn.Close()
		_ = tcpConn.Close()
	}()

	wg.Wait()
}

type mockSSHServer struct {
	addr        string
	fingerprint string
	listener    net.Listener
	wg          sync.WaitGroup
}

func startMockSSHServer(authorizedKeyPath string, label string) (*mockSSHServer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate host key: %w", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("host signer: %w", err)
	}

	var authorizedBytes [][]byte
	if authorizedKeyPath != "" {
		raw, err := os.ReadFile(authorizedKeyPath)
		if err != nil {
			return nil, fmt.Errorf("read authorized key %q: %w", authorizedKeyPath, err)
		}
		rest := bytes.TrimSpace(raw)
		for len(rest) > 0 {
			pub, _, _, next, err := ssh.ParseAuthorizedKey(rest)
			if err != nil {
				return nil, fmt.Errorf("parse authorized key %q: %w", authorizedKeyPath, err)
			}
			authorizedBytes = append(authorizedBytes, pub.Marshal())
			rest = bytes.TrimSpace(next)
		}
	}

	serverCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if len(authorizedBytes) == 0 {
				return nil, errors.New("no authorized keys configured for mock sshd")
			}
			marshaled := key.Marshal()
			for _, allowed := range authorizedBytes {
				if bytes.Equal(marshaled, allowed) {
					return &ssh.Permissions{}, nil
				}
			}
			return nil, errors.New("public key not authorized")
		},
	}
	serverCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen mock sshd: %w", err)
	}

	srv := &mockSSHServer{
		addr:        ln.Addr().String(),
		fingerprint: ssh.FingerprintSHA256(hostSigner.PublicKey()),
		listener:    ln,
	}

	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			srv.wg.Add(1)
			go func(c net.Conn) {
				defer srv.wg.Done()
				handleMockSSHConn(c, serverCfg, label)
			}(rawConn)
		}
	}()

	return srv, nil
}

func (s *mockSSHServer) Close() {
	_ = s.listener.Close()
	s.wg.Wait()
}

func handleMockSSHConn(rawConn net.Conn, serverCfg *ssh.ServerConfig, label string) {
	defer rawConn.Close()
	sConn, chans, reqs, err := ssh.NewServerConn(rawConn, serverCfg)
	if err != nil {
		return
	}
	defer sConn.Close()
	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported channel")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go handleMockSession(ch, requests, label, sConn.User())
	}
}

func parseMockPTYReq(payload []byte) (cols, rows uint32, ok bool) {
	if len(payload) < 4 {
		return 0, 0, false
	}
	termLen := binary.BigEndian.Uint32(payload[0:4])
	offset := 4 + int(termLen)
	if len(payload) < offset+8 {
		return 0, 0, false
	}
	cols = binary.BigEndian.Uint32(payload[offset : offset+4])
	rows = binary.BigEndian.Uint32(payload[offset+4 : offset+8])
	return cols, rows, true
}

func isWideRune(r rune) bool {
	return r >= 0x1100
}

func displayWidth(runes []rune) int {
	w := 0
	for _, r := range runes {
		if isWideRune(r) {
			w += 2
		} else {
			w++
		}
	}
	return w
}

func handleMockSession(ch ssh.Channel, requests <-chan *ssh.Request, label, username string) {
	defer ch.Close()

	if username == "" {
		username = "mock"
	}
	homeDir := "/home/" + username
	if username == "root" {
		homeDir = "/root"
	}

	var (
		mu           sync.Mutex
		shellStarted bool
		lastCols     uint32
		lastRows     uint32
		cwd          = homeDir
		line         []rune
		cursor       int
		history      []string
		histIdx      int
	)
	writeStrLocked := func(s string) {
		_, _ = io.WriteString(ch, s)
	}
	displayCwdLocked := func() string {
		if cwd == homeDir {
			return "~"
		}
		if strings.HasPrefix(cwd, homeDir+"/") {
			return "~" + strings.TrimPrefix(cwd, homeDir)
		}
		return cwd
	}
	emitTitleLocked := func() {
		writeStrLocked(fmt.Sprintf("\x1b]0;%s@mock-sshd: %s\x07", username, displayCwdLocked()))
	}

	redrawLineLocked := func() {
		writeStrLocked("\r\x1b[K$ " + string(line))
		if cursor < len(line) {
			if tail := displayWidth(line[cursor:]); tail > 0 {
				writeStrLocked(fmt.Sprintf("\x1b[%dD", tail))
			}
		}
	}

	moveLeftLocked := func() {
		if cursor > 0 {
			cursor--
			redrawLineLocked()
		}
	}
	moveRightLocked := func() {
		if cursor < len(line) {
			cursor++
			redrawLineLocked()
		}
	}
	moveHomeLocked := func() {
		if cursor != 0 {
			cursor = 0
			redrawLineLocked()
		}
	}
	moveEndLocked := func() {
		if cursor != len(line) {
			cursor = len(line)
			redrawLineLocked()
		}
	}
	historyUpLocked := func() {
		if len(history) == 0 || histIdx == 0 {
			return
		}
		histIdx--
		line = []rune(history[histIdx])
		cursor = len(line)
		redrawLineLocked()
	}
	historyDownLocked := func() {
		if histIdx >= len(history) {
			return
		}
		histIdx++
		if histIdx == len(history) {
			line = line[:0]
		} else {
			line = []rune(history[histIdx])
		}
		cursor = len(line)
		redrawLineLocked()
	}
	deleteAtCursorLocked := func() {
		if cursor < len(line) {
			line = slices.Delete(line, cursor, cursor+1)
			redrawLineLocked()
		}
	}
	insertRuneLocked := func(r rune) {
		if cursor == len(line) {
			line = append(line, r)
			cursor++
			writeStrLocked(string(r))
			return
		}
		line = slices.Insert(line, cursor, r)
		cursor++
		redrawLineLocked()
	}

	executeLineLocked := func() (shouldExit bool) {
		rawLine := string(line)
		line = line[:0]
		cursor = 0
		trimmed := strings.TrimSpace(rawLine)
		if trimmed != "" && (len(history) == 0 || history[len(history)-1] != trimmed) {
			history = append(history, trimmed)
		}
		histIdx = len(history)
		writeStrLocked("\r\n")
		switch {
		case trimmed == "exit":
			writeStrLocked("bye\r\n")
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			return true
		case trimmed == "pwd":
			writeStrLocked(cwd + "\r\n$ ")
		case trimmed == "size":
			writeStrLocked(fmt.Sprintf("%dx%d\r\n$ ", lastCols, lastRows))
		case trimmed == "cd" || strings.HasPrefix(trimmed, "cd "):
			target := strings.TrimSpace(strings.TrimPrefix(trimmed, "cd"))
			switch {
			case target == "" || target == "~":
				cwd = homeDir
			case strings.HasPrefix(target, "~/"):
				cwd = path.Clean(path.Join(homeDir, strings.TrimPrefix(target, "~/")))
			case strings.HasPrefix(target, "/"):
				cwd = path.Clean(target)
			default:
				cwd = path.Clean(path.Join(cwd, target))
			}
			emitTitleLocked()
			writeStrLocked("$ ")
		case trimmed == "clear":
			writeStrLocked("\x1b[2J\x1b[H$ ")
		case strings.HasPrefix(trimmed, "echo "):
			writeStrLocked(strings.TrimPrefix(trimmed, "echo ") + "\r\n$ ")
		case trimmed == "":
			writeStrLocked("$ ")
		default:
			writeStrLocked(rawLine + "\r\n$ ")
		}
		return false
	}

	for req := range requests {
		switch req.Type {
		case "pty-req":
			if cols, rows, ok := parseMockPTYReq(req.Payload); ok {
				mu.Lock()
				lastCols = cols
				lastRows = rows
				mu.Unlock()
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "window-change":
			if len(req.Payload) >= 8 {
				cols := binary.BigEndian.Uint32(req.Payload[0:4])
				rows := binary.BigEndian.Uint32(req.Payload[4:8])
				mu.Lock()
				lastCols = cols
				lastRows = rows
				mu.Unlock()
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "shell":
			mu.Lock()
			shellStarted = true
			_ = shellStarted
			emitTitleLocked()
			writeStrLocked(fmt.Sprintf("mock-sshd (%s) ready. Commands: echo <text>, cd <dir>, pwd, size, clear, exit\r\n$ ", label))
			mu.Unlock()
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			go func() {
				buf := make([]byte, 4096)
				var pending []byte
				lastWasCR := false
				for {
					n, err := ch.Read(buf)
					if n > 0 {
						pending = append(pending, buf[:n]...)
						mu.Lock()
						shouldClose := false
						for len(pending) > 0 {
							b := pending[0]
							if b == '\n' {
								pending = pending[1:]
								if lastWasCR {
									lastWasCR = false
									continue
								}
								if executeLineLocked() {
									shouldClose = true
									break
								}
								continue
							}
							lastWasCR = false

							switch {
							case b == '\r':
								pending = pending[1:]
								lastWasCR = true
								if executeLineLocked() {
									shouldClose = true
								}
							case b == 0x7f || b == 0x08: // Backspace
								pending = pending[1:]
								if cursor > 0 {
									line = slices.Delete(line, cursor-1, cursor)
									cursor--
									redrawLineLocked()
								}
							case b == 0x01: // Ctrl+A (Home)
								pending = pending[1:]
								moveHomeLocked()
							case b == 0x05: // Ctrl+E (End)
								pending = pending[1:]
								moveEndLocked()
							case b == 0x0b: // Ctrl+K (kill to end of line)
								pending = pending[1:]
								if cursor < len(line) {
									line = line[:cursor]
									redrawLineLocked()
								}
							case b == 0x15: // Ctrl+U (kill to start of line)
								pending = pending[1:]
								if cursor > 0 {
									line = slices.Delete(line, 0, cursor)
									cursor = 0
									redrawLineLocked()
								}
							case b == 0x03: // Ctrl+C
								pending = pending[1:]
								line = line[:0]
								cursor = 0
								histIdx = len(history)
								writeStrLocked("^C\r\n$ ")
							case b == 0x04: // Ctrl+D
								pending = pending[1:]
								if len(line) == 0 {
									writeStrLocked("logout\r\n")
									_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
									shouldClose = true
								} else {
									deleteAtCursorLocked()
								}
							case b == 0x0c: // Ctrl+L
								pending = pending[1:]
								writeStrLocked("\x1b[2J\x1b[H")
								redrawLineLocked()
							case b == 0x1b: // Escape / CSI / SS3 sequence
								if len(pending) == 1 {
									pending = pending[1:]
								} else if pending[1] == '[' {
									end := -1
									for i := 2; i < len(pending); i++ {
										if pending[i] >= 0x40 && pending[i] <= 0x7e {
											end = i
											break
										}
									}
									if end != -1 {
										seq := string(pending[2 : end+1])
										pending = pending[end+1:]
										switch seq {
										case "D":
											moveLeftLocked()
										case "C":
											moveRightLocked()
										case "A":
											historyUpLocked()
										case "B":
											historyDownLocked()
										case "H", "1~", "7~":
											moveHomeLocked()
										case "F", "4~", "8~":
											moveEndLocked()
										case "3~":
											deleteAtCursorLocked()
										}
									} else if len(pending) > 16 {
										pending = pending[1:]
									} else {
										goto needMoreBytes
									}
								} else if pending[1] == 'O' {
									if len(pending) < 3 {
										goto needMoreBytes
									}
									final := pending[2]
									pending = pending[3:]
									switch final {
									case 'D':
										moveLeftLocked()
									case 'C':
										moveRightLocked()
									case 'A':
										historyUpLocked()
									case 'B':
										historyDownLocked()
									case 'H':
										moveHomeLocked()
									case 'F':
										moveEndLocked()
									}
								} else {
									pending = pending[1:]
								}
							case b < 0x80:
								pending = pending[1:]
								if b >= 0x20 || b == '\t' {
									insertRuneLocked(rune(b))
								}
							default:
								if !utf8.FullRune(pending) && len(pending) < utf8.UTFMax {
									goto needMoreBytes
								}
								r, size := utf8.DecodeRune(pending)
								pending = pending[size:]
								if r != utf8.RuneError || size > 1 {
									insertRuneLocked(r)
								}
							}
							if shouldClose {
								break
							}
						}
					needMoreBytes:
						mu.Unlock()
						if shouldClose {
							_ = ch.Close()
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:18080", "HTTP/WebSocket listen address")
	targetAddr := flag.String("target", "127.0.0.1:22", "Upstream SSH target host:port")
	allowNonLoopback := flag.Bool("allow-non-loopback", false, "Allow proxying to non-loopback target IPs")
	allowedOriginsRaw := flag.String(
		"allowed-origins",
		"http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173",
		"Comma-separated list of allowed WebSocket Origin headers",
	)
	allowEmptyOrigin := flag.Bool("allow-empty-origin", false, "Allow requests without Origin header (CLI E2E testing only)")
	useMockSSHD := flag.Bool("mock-sshd", false, "Run an in-process mock SSHv2 server for /ws")
	mockAuthKey := flag.String("mock-authorized-key", "", "Path to OpenSSH public key authorized on mock sshd")
	enableTamper := flag.Bool("enable-tamper-test", false, "Expose /ws-tamper backed by a separate SSHv2 host key")
	printReadyJSON := flag.Bool("print-ready-json", false, "Print a single ready JSON line to stdout")
	flag.Parse()

	cfg := relayConfig{
		target:           *targetAddr,
		allowNonLoopback: *allowNonLoopback,
		allowedOrigins:   parseAllowedOrigins(*allowedOriginsRaw),
		allowEmptyOrigin: *allowEmptyOrigin,
	}

	var (
		mockSrv   *mockSSHServer
		tamperSrv *mockSSHServer
		info      readyInfo
	)

	if *useMockSSHD {
		var err error
		mockSrv, err = startMockSSHServer(*mockAuthKey, "primary")
		if err != nil {
			log.Fatalf("start mock sshd: %v", err)
		}
		defer mockSrv.Close()
		cfg.target = mockSrv.addr
		info.MockFingerprint = mockSrv.fingerprint
	} else {
		if _, err := validateAndResolveTarget(context.Background(), cfg.target, cfg.allowNonLoopback); err != nil {
			log.Fatalf("invalid target: %v", err)
		}
	}

	if *enableTamper {
		var err error
		tamperSrv, err = startMockSSHServer(*mockAuthKey, "tampered-host-key")
		if err != nil {
			log.Fatalf("start tamper sshd: %v", err)
		}
		defer tamperSrv.Close()
		cfg.tamperTarget = tamperSrv.addr
		info.TamperFingerprint = tamperSrv.fingerprint
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", *listenAddr, err)
	}

	info.ListenAddr = ln.Addr().String()
	info.WSURL = "ws://" + info.ListenAddr + "/ws"
	if cfg.tamperTarget != "" {
		info.TamperWSURL = "ws://" + info.ListenAddr + "/ws-tamper"
	}
	info.Target = cfg.target

	if *printReadyJSON {
		b, _ := json.Marshal(info)
		fmt.Println(string(b))
		_ = os.Stdout.Sync()
	} else {
		log.Printf("poc-relay listening on %s -> target %s", info.ListenAddr, info.Target)
		log.Printf("  /ws        : %s", info.WSURL)
		if info.MockFingerprint != "" {
			log.Printf("  mock fp    : %s", info.MockFingerprint)
		}
		if info.TamperWSURL != "" {
			log.Printf("  /ws-tamper : %s (fp: %s)", info.TamperWSURL, info.TamperFingerprint)
		}
	}

	httpSrv := &http.Server{
		Handler:           newRelayHandler(cfg),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		log.Fatalf("http server error: %v", err)
	case <-sigCh:
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}
}
