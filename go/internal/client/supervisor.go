package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	listenAnnouncementPrefix = "VERIBOOT_LISTEN="
	defaultStartupTimeout    = 15 * time.Second
	defaultShutdownTimeout   = 5 * time.Second
	maxStderrTailBytes       = 16 * 1024
)

// stderrMonitor captures trailing stderr lines safely across goroutines and
// extracts the first VERIBOOT_LISTEN=<addr> announcement without pipe-close races.
type stderrMonitor struct {
	mu      sync.Mutex
	max     int
	buf     []byte
	partial []byte
	sent    bool
	addrCh  chan<- string
}

func newStderrMonitor(maxBytes int, addrCh chan<- string) *stderrMonitor {
	if maxBytes <= 0 {
		maxBytes = maxStderrTailBytes
	}
	return &stderrMonitor{
		max:    maxBytes,
		addrCh: addrCh,
	}
}

func (m *stderrMonitor) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(p) == 0 {
		return 0, nil
	}

	// Retain a bounded rolling tail for diagnostic errors.
	m.buf = append(m.buf, p...)
	if len(m.buf) > m.max {
		excess := len(m.buf) - m.max
		copy(m.buf, m.buf[excess:])
		m.buf = m.buf[:m.max]
	}

	// Scan complete lines for VERIBOOT_LISTEN=<addr>.
	m.partial = append(m.partial, p...)
	for {
		nl := bytes.IndexByte(m.partial, '\n')
		if nl < 0 {
			// Guard against unbounded single lines without newline.
			if len(m.partial) > 4096 && !m.sent {
				m.checkLineLocked(string(m.partial))
				m.partial = m.partial[len(m.partial)-256:]
			}
			break
		}
		line := string(m.partial[:nl])
		m.partial = m.partial[nl+1:]
		m.checkLineLocked(line)
	}
	return len(p), nil
}

func (m *stderrMonitor) FlushPartial() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.partial) > 0 {
		m.checkLineLocked(string(m.partial))
		m.partial = nil
	}
}

func (m *stderrMonitor) checkLineLocked(line string) {
	if m.sent || m.addrCh == nil {
		return
	}
	if addr, ok := parseListenAnnouncement(line); ok {
		m.sent = true
		select {
		case m.addrCh <- addr:
		default:
		}
	}
}

func (m *stderrMonitor) String() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.TrimSpace(string(m.buf))
}

// DiscoverEngineBinary locates the Rust veriboot-core binary using an explicit override,
// the VERIBOOT_CORE_BIN environment variable, standard repository release/debug paths,
// or the system PATH.
func DiscoverEngineBinary(overridePath string) (string, error) {
	if trimmed := strings.TrimSpace(overridePath); trimmed != "" {
		abs, err := resolveWithAncestorFallback(trimmed)
		if err != nil {
			return "", fmt.Errorf("explicit engine binary %q: %w", trimmed, err)
		}
		return abs, nil
	}

	if envPath := strings.TrimSpace(os.Getenv("VERIBOOT_CORE_BIN")); envPath != "" {
		abs, err := resolveWithAncestorFallback(envPath)
		if err != nil {
			return "", fmt.Errorf("VERIBOOT_CORE_BIN=%q: %w", envPath, err)
		}
		return abs, nil
	}

	for _, cand := range buildDiscoveryCandidates() {
		if abs, err := resolveExecutableFile(cand); err == nil {
			return abs, nil
		}
	}

	if pathBin, err := exec.LookPath("veriboot-core"); err == nil {
		if abs, absErr := resolveExecutableFile(pathBin); absErr == nil {
			return abs, nil
		}
		return pathBin, nil
	}

	return "", errors.New("veriboot-core binary not found; set VERIBOOT_CORE_BIN, pass --engine-bin, or build rust/target/release/veriboot-core")
}

func buildDiscoveryCandidates() []string {
	relPaths := []string{
		filepath.Join("rust", "target", "release", "veriboot-core"),
		filepath.Join("rust", "target", "debug", "veriboot-core"),
		filepath.Join("..", "rust", "target", "release", "veriboot-core"),
		filepath.Join("..", "rust", "target", "debug", "veriboot-core"),
		filepath.Join("veriboot-tpm", "rust", "target", "release", "veriboot-core"),
		filepath.Join("veriboot-tpm", "rust", "target", "debug", "veriboot-core"),
	}

	var roots []string
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		cur := cwd
		for depth := 0; depth < 6; depth++ {
			roots = append(roots, cur)
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	if exePath, err := os.Executable(); err == nil && exePath != "" {
		exeDir := filepath.Dir(exePath)
		roots = append(roots, exeDir, filepath.Dir(exeDir), filepath.Dir(filepath.Dir(exeDir)))
	}

	seen := make(map[string]struct{}, len(roots)*len(relPaths))
	out := make([]string, 0, len(roots)*len(relPaths))
	for _, root := range roots {
		for _, rel := range relPaths {
			full := filepath.Clean(filepath.Join(root, rel))
			if _, ok := seen[full]; ok {
				continue
			}
			seen[full] = struct{}{}
			out = append(out, full)
		}
	}
	return out
}

func resolveWithAncestorFallback(path string) (string, error) {
	abs, firstErr := resolveExecutableFile(path)
	if firstErr == nil || filepath.IsAbs(path) {
		return abs, firstErr
	}
	cwd, err := os.Getwd()
	if err != nil || cwd == "" {
		return "", firstErr
	}
	cur := cwd
	for depth := 0; depth < 6; depth++ {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
		candidate := filepath.Clean(filepath.Join(cur, path))
		if resolved, err := resolveExecutableFile(candidate); err == nil {
			return resolved, nil
		}
	}
	return "", firstErr
}

func resolveExecutableFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", errors.New("path is a directory")
	}
	if info.Mode()&0o111 == 0 {
		return "", errors.New("file is not executable")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path), nil
	}
	return abs, nil
}

// ManagedEngine supervises a child veriboot-core HTTP/SSE daemon process.
type ManagedEngine struct {
	binaryPath string
	listenAddr string
	baseURL    string
	client     *Client

	cmd     *exec.Cmd
	monitor *stderrMonitor
	doneCh  chan error

	stopOnce sync.Once
	stopErr  error
}

// StartManagedEngine spawns `veriboot-core serve --bind 127.0.0.1:0`, parses
// `VERIBOOT_LISTEN=<addr>` from stderr, and gates readiness on GET /api/v1/health.
func StartManagedEngine(ctx context.Context, binaryPath string) (*ManagedEngine, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	resolvedBin, err := DiscoverEngineBinary(binaryPath)
	if err != nil {
		return nil, err
	}

	startupCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		startupCtx, cancel = context.WithTimeout(ctx, defaultStartupTimeout)
		defer cancel()
	}

	addrCh := make(chan string, 1)
	monitor := newStderrMonitor(maxStderrTailBytes, addrCh)

	cmd := exec.Command(resolvedBin, "serve", "--bind", "127.0.0.1:0")
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = monitor

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start veriboot-core (%s): %w", resolvedBin, err)
	}

	m := &ManagedEngine{
		binaryPath: resolvedBin,
		cmd:        cmd,
		monitor:    monitor,
		doneCh:     make(chan error, 1),
	}

	go func() {
		waitErr := cmd.Wait()
		monitor.FlushPartial()
		m.doneCh <- waitErr
		close(m.doneCh)
	}()

	var listenAddr string
	select {
	case addr := <-addrCh:
		listenAddr = addr
	case exitErr := <-m.doneCh:
		return nil, fmt.Errorf("veriboot-core exited before announcing listen address (%v): %s", exitErr, m.monitor.String())
	case <-startupCtx.Done():
		_ = m.Stop(context.Background())
		return nil, fmt.Errorf("timed out waiting for %s from veriboot-core (%w): %s", listenAnnouncementPrefix, startupCtx.Err(), m.monitor.String())
	}

	baseURL := normalizeListenURL(listenAddr)
	cli, err := NewClient(baseURL)
	if err != nil {
		_ = m.Stop(context.Background())
		return nil, fmt.Errorf("create client for %q: %w", baseURL, err)
	}

	m.listenAddr = listenAddr
	m.baseURL = baseURL
	m.client = cli

	if err := m.waitForHealthy(startupCtx); err != nil {
		_ = m.Stop(context.Background())
		return nil, fmt.Errorf("veriboot-core failed health gate at %s (%w): %s", baseURL, err, m.monitor.String())
	}

	return m, nil
}

func parseListenAnnouncement(line string) (string, bool) {
	idx := strings.Index(line, listenAnnouncementPrefix)
	if idx < 0 {
		return "", false
	}
	raw := strings.TrimSpace(line[idx+len(listenAnnouncementPrefix):])
	if raw == "" {
		return "", false
	}
	if sp := strings.IndexAny(raw, " \t\r\n"); sp >= 0 {
		raw = raw[:sp]
	}
	if raw == "" {
		return "", false
	}
	return raw, true
}

func normalizeListenURL(listenAddr string) string {
	trimmed := strings.TrimSpace(listenAddr)
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		return strings.TrimRight(trimmed, "/")
	}
	return "http://" + strings.TrimRight(trimmed, "/")
}

func (m *ManagedEngine) waitForHealthy(ctx context.Context) error {
	backoff := 20 * time.Millisecond
	const maxBackoff = 150 * time.Millisecond
	var lastErr error

	for {
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		health, err := m.client.Health(probeCtx)
		cancel()
		if err == nil && health != nil && (health.Status == "" || strings.EqualFold(health.Status, "ok") || strings.EqualFold(health.Status, "healthy")) {
			return nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("unexpected health status: %+v", health)
		}

		timer := time.NewTimer(backoff)
		select {
		case exitErr, ok := <-m.doneCh:
			timer.Stop()
			if !ok {
				return errors.New("veriboot-core process already terminated")
			}
			return fmt.Errorf("veriboot-core terminated during health gate: %v", exitErr)
		case <-ctx.Done():
			timer.Stop()
			if lastErr != nil {
				return fmt.Errorf("%w (last health error: %v)", ctx.Err(), lastErr)
			}
			return ctx.Err()
		case <-timer.C:
		}
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

// BinaryPath returns the resolved path to the spawned veriboot-core binary.
func (m *ManagedEngine) BinaryPath() string {
	return m.binaryPath
}

// ListenAddr returns the host:port announced by veriboot-core.
func (m *ManagedEngine) ListenAddr() string {
	return m.listenAddr
}

// BaseURL returns the HTTP base URL for the managed veriboot-core engine.
func (m *ManagedEngine) BaseURL() string {
	return m.baseURL
}

// Client returns the typed HTTP/SSE client bound to the managed engine.
func (m *ManagedEngine) Client() *Client {
	return m.client
}

// StderrTail returns the trailing stderr output captured from veriboot-core.
func (m *ManagedEngine) StderrTail() string {
	if m.monitor == nil {
		return ""
	}
	return m.monitor.String()
}

// Stop gracefully shuts down the managed veriboot-core child process via SIGTERM,
// escalating to SIGKILL if it does not exit within the shutdown deadline.
// Stop is idempotent and guarantees the child process is reaped (zero zombies).
func (m *ManagedEngine) Stop(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.stopOnce.Do(func() {
		if m.cmd == nil || m.cmd.Process == nil {
			return
		}

		// Already exited?
		select {
		case err, ok := <-m.doneCh:
			if ok && !isExpectedShutdownError(err) {
				m.stopErr = err
			}
			return
		default:
		}

		shutdownCtx := ctx
		var cancel context.CancelFunc
		if shutdownCtx == nil {
			shutdownCtx = context.Background()
		}
		if _, hasDeadline := shutdownCtx.Deadline(); !hasDeadline {
			shutdownCtx, cancel = context.WithTimeout(shutdownCtx, defaultShutdownTimeout)
			defer cancel()
		}

		if sigErr := m.cmd.Process.Signal(syscall.SIGTERM); sigErr != nil && !errors.Is(sigErr, os.ErrProcessDone) {
			_ = m.cmd.Process.Kill()
		}

		select {
		case err, ok := <-m.doneCh:
			if ok && !isExpectedShutdownError(err) {
				m.stopErr = err
			}
			return
		case <-shutdownCtx.Done():
			_ = m.cmd.Process.Kill()
			err, ok := <-m.doneCh
			if ok && !isExpectedShutdownError(err) {
				m.stopErr = err
			}
		}
	})
	return m.stopErr
}

func isExpectedShutdownError(err error) bool {
	if err == nil {
		return true
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
			if status.Signaled() {
				sig := status.Signal()
				return sig == syscall.SIGTERM || sig == syscall.SIGKILL || sig == syscall.SIGINT
			}
		}
	}
	msg := err.Error()
	return strings.Contains(msg, "signal: terminated") || strings.Contains(msg, "signal: killed")
}
