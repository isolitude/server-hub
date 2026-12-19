package wasmssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	defaultTerm                = "xterm-256color"
	defaultCols                = 80
	defaultRows                = 24
	defaultHandshakeTimeout    = 20 * time.Second
	defaultServerAliveInterval = 60 * time.Second
	defaultServerAliveCountMax = 3
)

// ConnectConfig defines parameters for establishing an SSHv2 shell session over an existing net.Conn.
// PrivateKeyPEM and Passphrase are wiped in place with clear() once parsed.
// ServerAliveInterval == 0 uses default (60s); < 0 disables keepalive.
// ServerAliveCountMax == 0 uses default (3); < 0 disables keepalive.
type ConnectConfig struct {
	NodeID              string
	Username            string
	PrivateKeyPEM       []byte
	Passphrase          []byte
	Cols                int
	Rows                int
	Term                string
	ServerAliveInterval time.Duration
	ServerAliveCountMax int
	PinnedHostKey       *PinnedHostKey
	PromptHostKey       func(context.Context, HostKeyInfo) (bool, error)
	OnStdout            func([]byte)
	OnClose             func(error)
}

// ShellConfig defines parameters for opening an interactive shell channel on an existing SSHv2 client.
type ShellConfig struct {
	Cols     int
	Rows     int
	Term     string
	OnStdout func([]byte)
	OnClose  func(error)
}

// ClientConn wraps an authenticated SSHv2 client shared across one or more interactive shell sessions.
type ClientConn struct {
	client          *ssh.Client
	verifiedHostKey HostKeyInfo

	stopKeepalive chan struct{}
	keepaliveOnce sync.Once

	mu             sync.Mutex
	activeSessions int
	closed         bool
}

func (c *ClientConn) stopKeepaliveLoop() {
	if c.stopKeepalive == nil {
		return
	}
	c.keepaliveOnce.Do(func() {
		close(c.stopKeepalive)
	})
}

func (c *ClientConn) startKeepalive(interval time.Duration, countMax int) {
	if interval <= 0 || countMax <= 0 {
		return
	}
	timeout := interval * time.Duration(countMax)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-c.stopKeepalive:
				return
			case <-ticker.C:
			}

			probeDone := make(chan error, 1)
			go func() {
				_, _, err := c.client.SendRequest("keepalive@openssh.com", true, nil)
				probeDone <- err
			}()

			timer := time.NewTimer(timeout)
			select {
			case <-c.stopKeepalive:
				timer.Stop()
				return
			case err := <-probeDone:
				timer.Stop()
				if err != nil {
					_ = c.client.Close()
					return
				}
			case <-timer.C:
				_ = c.client.Close()
				return
			}
		}
	}()
}

func (c *ClientConn) openShell(cfg ShellConfig) (*Session, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	c.activeSessions++
	c.mu.Unlock()

	term := cfg.Term
	if term == "" {
		term = defaultTerm
	}
	cols := cfg.Cols
	if cols <= 0 {
		cols = defaultCols
	}
	rows := cfg.Rows
	if rows <= 0 {
		rows = defaultRows
	}

	sshSession, err := c.client.NewSession()
	if err != nil {
		c.release()
		return nil, fmt.Errorf("create SSH session: %w", err)
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sshSession.RequestPty(term, rows, cols, modes); err != nil {
		_ = sshSession.Close()
		c.release()
		return nil, fmt.Errorf("request PTY: %w", err)
	}

	stdin, err := sshSession.StdinPipe()
	if err != nil {
		_ = sshSession.Close()
		c.release()
		return nil, fmt.Errorf("open stdin pipe: %w", err)
	}
	stdout, err := sshSession.StdoutPipe()
	if err != nil {
		_ = sshSession.Close()
		c.release()
		return nil, fmt.Errorf("open stdout pipe: %w", err)
	}
	stderr, err := sshSession.StderrPipe()
	if err != nil {
		_ = sshSession.Close()
		c.release()
		return nil, fmt.Errorf("open stderr pipe: %w", err)
	}

	if err := sshSession.Shell(); err != nil {
		_ = sshSession.Close()
		c.release()
		return nil, fmt.Errorf("start shell: %w", err)
	}

	s := &Session{
		clientConn:      c,
		session:         sshSession,
		stdin:           stdin,
		verifiedHostKey: c.verifiedHostKey,
		onClose:         cfg.OnClose,
	}

	var (
		outMu sync.Mutex
		ioWG  sync.WaitGroup
	)
	pump := func(r io.Reader) {
		defer ioWG.Done()
		buf := make([]byte, 32*1024)
		for {
			n, readErr := r.Read(buf)
			if n > 0 && cfg.OnStdout != nil {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				outMu.Lock()
				cfg.OnStdout(chunk)
				outMu.Unlock()
			}
			if readErr != nil {
				return
			}
		}
	}

	ioWG.Add(2)
	go pump(stdout)
	go pump(stderr)

	go func() {
		waitErr := sshSession.Wait()
		ioWG.Wait()
		s.closeWithError(waitErr)
	}()

	return s, nil
}

func (c *ClientConn) release() {
	c.mu.Lock()
	c.activeSessions--
	shouldClose := c.activeSessions <= 0 && !c.closed
	if shouldClose {
		c.closed = true
	}
	client := c.client
	c.mu.Unlock()

	if shouldClose && client != nil {
		c.stopKeepaliveLoop()
		_ = client.Close()
	}
}

// Session wraps an active SSHv2 interactive shell channel sharing a ref-counted ClientConn.
type Session struct {
	clientConn      *ClientConn
	session         *ssh.Session
	stdin           io.WriteCloser
	verifiedHostKey HostKeyInfo

	mu        sync.Mutex
	closed    bool
	closeOnce sync.Once
	onClose   func(error)
}

// DialConn performs the SSHv2 handshake, enforces Host Key verification before authentication,
// opens a PTY shell, and begins streaming stdout/stderr bytes to cfg.OnStdout.
func DialConn(ctx context.Context, conn net.Conn, cfg ConnectConfig) (*Session, error) {
	defer clear(cfg.PrivateKeyPEM)
	defer clear(cfg.Passphrase)

	if conn == nil {
		return nil, errors.New("connection is nil")
	}
	if cfg.NodeID == "" {
		_ = conn.Close()
		return nil, errors.New("node_id is required")
	}
	if cfg.Username == "" {
		_ = conn.Close()
		return nil, errors.New("username is required")
	}

	signer, err := ParseSSHSigner(cfg.PrivateKeyPEM, cfg.Passphrase)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	var (
		verifiedMu      sync.Mutex
		verifiedHostKey HostKeyInfo
	)
	baseCallback := NewHostKeyCallback(ctx, cfg.NodeID, cfg.PinnedHostKey, cfg.PromptHostKey)
	capturingCallback := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if err := baseCallback(hostname, remote, key); err != nil {
			return err
		}
		remoteAddr := ""
		if remote != nil {
			remoteAddr = remote.String()
		}
		verifiedMu.Lock()
		verifiedHostKey = FormatHostKeyInfo(cfg.NodeID, remoteAddr, key)
		verifiedMu.Unlock()
		return nil
	}

	clientCfg := &ssh.ClientConfig{
		User:              cfg.Username,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   capturingCallback,
		HostKeyAlgorithms: HostKeyAlgorithmsFor(cfg.PinnedHostKey),
		Timeout:           defaultHandshakeTimeout,
	}

	handshakeDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-handshakeDone:
		}
	}()

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, cfg.NodeID, clientCfg)
	close(handshakeDone)
	if err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			var mismatch *HostKeyMismatchError
			if !errors.As(err, &mismatch) && !errors.Is(err, ErrHostKeyRejected) {
				return nil, ctx.Err()
			}
		}
		return nil, err
	}

	verifiedMu.Lock()
	hk := verifiedHostKey
	verifiedMu.Unlock()

	clientConn := &ClientConn{
		client:          ssh.NewClient(sshConn, chans, reqs),
		verifiedHostKey: hk,
		stopKeepalive:   make(chan struct{}),
	}
	aliveInterval := cfg.ServerAliveInterval
	if aliveInterval == 0 {
		aliveInterval = defaultServerAliveInterval
	}
	aliveCountMax := cfg.ServerAliveCountMax
	if aliveCountMax == 0 {
		aliveCountMax = defaultServerAliveCountMax
	}
	if aliveInterval > 0 && aliveCountMax > 0 {
		clientConn.startKeepalive(aliveInterval, aliveCountMax)
	}
	return clientConn.openShell(ShellConfig{
		Cols:     cfg.Cols,
		Rows:     cfg.Rows,
		Term:     cfg.Term,
		OnStdout: cfg.OnStdout,
		OnClose:  cfg.OnClose,
	})
}

// OpenSibling opens a new independent interactive shell channel over the same authenticated SSHv2 connection.
func (s *Session) OpenSibling(cfg ShellConfig) (*Session, error) {
	if s.clientConn == nil {
		return nil, errors.New("session has no underlying SSH client")
	}
	return s.clientConn.openShell(cfg)
}

// VerifiedHostKey returns the host key verified during the handshake.
func (s *Session) VerifiedHostKey() HostKeyInfo {
	return s.verifiedHostKey
}

// Write sends raw UTF-8/terminal bytes to the remote shell stdin.
func (s *Session) Write(p []byte) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return io.ErrClosedPipe
	}
	stdin := s.stdin
	s.mu.Unlock()

	for len(p) > 0 {
		n, err := stdin.Write(p)
		if err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

// Resize updates the remote PTY window size. Note Go's WindowChange argument order is (rows, cols).
func (s *Session) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return fmt.Errorf("invalid terminal dimensions: cols=%d rows=%d", cols, rows)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return io.ErrClosedPipe
	}
	sess := s.session
	s.mu.Unlock()

	return sess.WindowChange(rows, cols)
}

// Close terminates this SSH shell channel idempotently; sibling sessions remain alive until the last closes.
func (s *Session) Close() error {
	s.closeWithError(nil)
	return nil
}

func (s *Session) closeWithError(err error) {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		stdin := s.stdin
		sess := s.session
		cc := s.clientConn
		onClose := s.onClose
		s.mu.Unlock()

		if stdin != nil {
			_ = stdin.Close()
		}
		if sess != nil {
			_ = sess.Close()
		}
		if cc != nil {
			cc.release()
		}
		if onClose != nil {
			onClose(err)
		}
	})
}
