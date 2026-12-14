package waitnet

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/go-waitfor/waitfor/v2"
)

const watchdog = 15 * time.Second

type listener interface {
	net.Listener
	SetDeadline(time.Time) error
}

func listen(t *testing.T, network, addr string) listener {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.(listener)
}

func tcpListener(t *testing.T) listener {
	t.Helper()
	return listen(t, "tcp4", "127.0.0.1:0")
}

func accept(t *testing.T, ln listener) net.Conn {
	t.Helper()
	if err := ln.SetDeadline(time.Now().Add(watchdog)); err != nil {
		t.Fatal(err)
	}
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.SetDeadline(time.Now().Add(watchdog)); err != nil {
		t.Fatal(err)
	}
	return c
}

func requireClosed(t *testing.T, c net.Conn) {
	t.Helper()
	var buf [1]byte
	if n, err := c.Read(buf[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF without application data, got %d bytes and %v", n, err)
	}
}

func testStream(t *testing.T, ln listener, location string) {
	t.Helper()
	if err := mustNew(t, location).Test(t.Context()); err != nil {
		t.Fatal(err)
	}
	requireClosed(t, accept(t, ln))
}

func TestTCP(t *testing.T) {
	ln := tcpListener(t)
	testStream(t, ln, "tcp://"+ln.Addr().String())
}

func TestIPv6(t *testing.T) {
	ln, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer ln.Close()
	testStream(t, ln, "tcp://"+ln.Addr().String())
}

func TestConcurrentReuse(t *testing.T) {
	ln := tcpListener(t)
	r := mustNew(t, "tcp://"+ln.Addr().String())
	const calls = 8
	var wg sync.WaitGroup
	defer wg.Wait()
	for range calls {
		wg.Go(func() {
			if err := r.Test(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	for range calls {
		requireClosed(t, accept(t, ln))
	}
}

func TestNoDialBeforeAttempt(t *testing.T) {
	ln := tcpListener(t)
	addr := ln.Addr().String()
	for _, scheme := range []string{"tcp", "tls"} {
		requireInvalid(t, &url.URL{Scheme: scheme, Host: addr, RawQuery: "timeout=bad"})
		r := mustNew(t, scheme+"://"+addr)
		ctx, cancel := context.WithCancelCause(t.Context())
		cause := errors.New("caller stopped")
		cancel(cause)
		if err := r.Test(ctx); !errors.Is(err, context.Canceled) || !errors.Is(err, cause) {
			t.Fatalf("pre-canceled %s probe: %v", scheme, err)
		}
	}
	// A known connection must be first in the accept queue. No negative
	// sleep or accept timeout is used as evidence that no dial took place.
	var d net.Dialer
	ctx, cancel := context.WithTimeout(t.Context(), watchdog)
	defer cancel()
	control, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	if got := accept(t, ln).RemoteAddr().String(); got != control.LocalAddr().String() {
		t.Fatalf("unexpected dial before control from %s", got)
	}
}

func TestTCPAttemptDeadline(t *testing.T) {
	ln := tcpListener(t)
	ctx, cancel := context.WithTimeout(t.Context(), watchdog)
	defer cancel()
	r := mustNew(t, "tcp://"+ln.Addr().String()+"?timeout=250ms").(resource)
	// A fast loopback dial can finish in one clock tick. Hold the real
	// socket before connect until its own attempt context expires.
	var entered bool
	dialer := &net.Dialer{
		ControlContext: func(attempt context.Context, _, _ string, _ syscall.RawConn) error {
			entered = true
			select {
			case <-attempt.Done():
				return attempt.Err()
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}
	err := r.test(ctx, dialer)
	var op *net.OpError
	if !entered || !errors.As(err, &op) || !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Fatalf("want attempt deadline during dial, got %v with parent %v", err, ctx.Err())
	}
	// A fresh call through the public API must still reach the listener.
	if err := r.Test(ctx); err != nil {
		t.Fatal(err)
	}
	requireClosed(t, accept(t, ln))
}

func unixPath(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skipf("Unix stream probes unsupported on %s", runtime.GOOS)
	}
	// macOS temporary paths can exceed the Unix socket address limit.
	dir, err := os.MkdirTemp("/tmp", "wn-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return filepath.Join(dir, "a b%20+#?.sock")
}

func unixLocation(path string) string {
	return (&url.URL{Scheme: "unix", Path: path}).String()
}

func TestUnixSocket(t *testing.T) {
	path := unixPath(t)
	ln := listen(t, "unix", path)
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	location := unixLocation(path)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := mustNew(t, location).Test(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Unix probe: %v", err)
	}
	testStream(t, ln, location)
	checkPath(t, path, before)
}

func checkPath(t *testing.T, path string, before os.FileInfo) {
	t.Helper()
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() ||
		before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("path changed: before %v, after %v, error %v", before, after, err)
	}
}

func TestUnixUnavailable(t *testing.T) {
	for _, kind := range []string{"missing", "ordinary", "stale"} {
		t.Run(kind, func(t *testing.T) {
			path := unixPath(t)
			switch kind {
			case "ordinary":
				if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
			case "stale":
				ln := listen(t, "unix", path).(*net.UnixListener)
				ln.SetUnlinkOnClose(false)
				if err := ln.Close(); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Lstat(path)
			if kind != "missing" && err != nil {
				t.Fatal(err)
			}
			if err := mustNew(t, unixLocation(path)).Test(t.Context()); err == nil {
				t.Fatalf("%s socket reported ready", kind)
			}
			if kind == "missing" {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("expected missing path: %v", err)
				}
				return
			}
			checkPath(t, path, before)
			if kind == "ordinary" {
				if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
					t.Fatalf("file changed: %q, %v", data, err)
				}
			}
		})
	}
}

func TestUnixPathLength(t *testing.T) {
	var maxBytes int
	switch runtime.GOOS {
	case "linux":
		maxBytes = 107
	case "darwin":
		maxBytes = 103
	default:
		t.Skip("requires a supported Unix socket platform")
	}
	path := "/" + strings.Repeat("a", maxBytes-3) + "é"
	mustNew(t, unixLocation(path))
	requireInvalid(t, &url.URL{Scheme: "unix", Path: path + "x"})
}

func TestUnixUnsupported(t *testing.T) {
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		t.Skip("requires a platform without waitnet Unix support")
	}
	const location = "unix:///tmp/service.sock"
	for _, suffix := range []string{"", "?timeout=1ns"} {
		if err := mustNew(t, location+suffix).Test(t.Context()); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("direct probe %q: %v", suffix, err)
		}
	}
	results, err := newRunner(t).Check(t.Context(), []string{location}, waitfor.WithAttempts(3), waitfor.WithInterval(time.Millisecond))
	if !errors.Is(err, errors.ErrUnsupported) || len(results) != 1 || results[0].Attempts != 1 {
		t.Fatalf("expected one permanent failure, got %+v, %v", results, err)
	}
}
