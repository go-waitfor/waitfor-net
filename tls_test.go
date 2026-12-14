package waitnet

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/go-waitfor/waitfor/v2"
)

// Run the client while the test drives the server synchronously. Cleanups
// also cancel and join the client if a server assertion fails.
func startClient(t *testing.T, run func(context.Context) error) func() error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), watchdog)
	done := make(chan struct{})
	var err error
	go func() {
		defer close(done)
		err = run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	return func() error {
		t.Helper()
		<-done
		if ctx.Err() != nil {
			t.Fatalf("client watchdog expired: %v", err)
		}
		return err
	}
}

func readClientHello(t *testing.T, c net.Conn) {
	t.Helper()
	var header [5]byte
	if _, err := io.ReadFull(c, header[:]); err != nil || header[0] != 22 {
		t.Fatalf("expected TLS handshake record: %x, %v", header, err)
	}
	if _, err := io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint16(header[3:]))); err != nil {
		t.Fatal(err)
	}
}

func drainClientHello(t *testing.T, c net.Conn) {
	t.Helper()
	readClientHello(t, c)
	requireClosed(t, c)
}

func TestHandshakeInterruption(t *testing.T) {
	for _, mode := range []string{"cancel", "caller deadline", "attempt deadline", "runner cancellation"} {
		t.Run(mode, func(t *testing.T) {
			ln := tcpListener(t)
			location := "tls://" + ln.Addr().String() + "?timeout=30s"
			if mode == "attempt deadline" {
				location = "tls://" + ln.Addr().String() + "?timeout=300ms"
			}
			r := mustNew(t, location)
			runner := newRunner(t)
			ready := make(chan context.CancelCauseFunc, 1)
			cause := errors.New("stop during handshake")
			result := startClient(t, func(guard context.Context) error {
				ctx, cancel := context.WithCancelCause(guard)
				defer cancel(nil)
				ready <- cancel
				if mode == "caller deadline" {
					var done context.CancelFunc
					ctx, done = context.WithTimeoutCause(ctx, 300*time.Millisecond, cause)
					defer done()
				}
				if mode == "runner cancellation" {
					return runner.Test(ctx, []string{location})
				}
				return r.Test(ctx)
			})
			c := accept(t, ln)
			readClientHello(t, c)
			want := context.DeadlineExceeded
			if mode == "cancel" || mode == "runner cancellation" {
				cancel := <-ready
				cancel(cause)
				want = context.Canceled
			}
			err := result()
			if !errors.Is(err, want) || (mode != "attempt deadline" && !errors.Is(err, cause)) ||
				(mode == "runner cancellation" && !errors.Is(err, waitfor.ErrWait)) {
				t.Fatalf("unexpected error: %v", err)
			}
			requireClosed(t, c)
		})
	}
}

func TestNonTLSPeerRetries(t *testing.T) {
	ln := tcpListener(t)
	location := "tls://" + ln.Addr().String()
	runner := newRunner(t)
	result := startClient(t, func(ctx context.Context) error {
		return runner.Test(ctx, []string{location}, waitfor.WithAttempts(2), waitfor.WithInterval(time.Millisecond))
	})
	for range 2 {
		c := accept(t, ln)
		readClientHello(t, c)
		if _, err := io.WriteString(c, "PLAIN"); err != nil {
			t.Fatal(err)
		}
		requireClosed(t, c)
	}
	var header tls.RecordHeaderError
	if err := result(); !errors.As(err, &header) {
		t.Fatalf("missing TLS record error: %v", err)
	}
}

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newAuthority(t *testing.T) authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-72 * time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root.Subject.CommonName = "waitnet test root"
	der, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return authority{cert, key}
}

func (ca authority) server(t *testing.T, expired bool) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"api_internal.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	if expired {
		leaf.NotAfter = now.Add(-time.Hour)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func handshake(t *testing.T, ln listener, cert tls.Certificate, max uint16) (string, error) {
	t.Helper()
	conn := accept(t, ln)
	server := tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true,
		MinVersion: tls.VersionTLS10, MaxVersion: max,
	})
	err := server.HandshakeContext(t.Context())
	if err == nil {
		requireClosed(t, conn)
	} else {
		// On certificate rejection the client may close with unread handshake
		// data. A peer reset is then just as definitive as EOF.
		var buf [1]byte
		n, readErr := conn.Read(buf[:])
		reset := errors.Is(readErr, syscall.ECONNRESET)
		if runtime.GOOS == "windows" {
			reset = errors.Is(readErr, syscall.Errno(10054)) // WSAECONNRESET
		}
		if n != 0 || !(errors.Is(readErr, io.EOF) || reset) {
			t.Fatalf("expected peer closure after handshake failure, got %d bytes and %v", n, readErr)
		}
	}
	return server.ConnectionState().ServerName, err
}

func TestUntrustedCertificate(t *testing.T) {
	ln := tcpListener(t)
	cert := newAuthority(t).server(t, false)
	r := mustNew(t, "tls://"+ln.Addr().String())
	result := startClient(t, r.Test)
	_, serverErr := handshake(t, ln, cert, 0)
	var verification *tls.CertificateVerificationError
	if err := result(); !errors.As(err, &verification) || serverErr == nil || !strings.Contains(err.Error(), "TLS handshake") {
		t.Fatalf("expected untrusted certificate rejection: client %v, server %v", err, serverErr)
	}
}

// go test uses the first coverage summary in verbose output for the package.
// Keep the child's summary out of successful logs so the parent's is first.
func withoutCoverageSummary(output string) string {
	var log strings.Builder
	for line := range strings.Lines(output) {
		if !strings.HasPrefix(line, "coverage: ") {
			log.WriteString(line)
		}
	}
	return log.String()
}

func TestWithoutCoverageSummary(t *testing.T) {
	for _, tt := range []struct {
		name, output, want string
	}{
		{"empty", "", ""},
		{"ordinary", "--- PASS: TestVerifiedTLS\nPASS\n", "--- PASS: TestVerifiedTLS\nPASS\n"},
		{"summary", "PASS\ncoverage: 69.3% of statements\n", "PASS\n"},
		{"CRLF", "PASS\r\ncoverage: 69.3% of statements\r\n", "PASS\r\n"},
		{"diagnostics", "before\ncoverage: 69.3% of statements\nafter", "before\nafter"},
		{"embedded", "test coverage: detail\n", "test coverage: detail\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := withoutCoverageSummary(tt.output); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// Only the child process uses a local trust anchor. All cases exercise New,
// Use and the same production TLS verifier without changing the host store.
func TestVerifiedTLS(t *testing.T) {
	const child = "WAITNET_TLS_CHILD"
	if os.Getenv(child) != "1" {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestVerifiedTLS$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1", "GODEBUG="+os.Getenv("GODEBUG")+",x509usefallbackroots=1")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("TLS subprocess: %v\n%s", err, output)
		}
		t.Logf("TLS subprocess:\n%s", withoutCoverageSummary(string(output)))
		return
	}
	ca := newAuthority(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	x509.SetFallbackRoots(roots)
	cert := ca.server(t, false)
	for _, tt := range []struct {
		name, query, sni string
		max              uint16
	}{
		{"IP identity", "", "", 0},
		{"DNS override", "?server_name=API_internal.test.", "API_internal.test", 0},
		{"IP override", "?server_name=::1", "", 0},
		{"TLS 1.2", "", "", tls.VersionTLS12},
		{"obsolete TLS", "", "", tls.VersionTLS11},
		{"mismatch", "?server_name=SENSITIVE.test", "SENSITIVE.test", 0},
		{"IP mismatch", "?server_name=192.0.2.5", "", 0},
		{"expired", "", "", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ln := tcpListener(t)
			leaf := cert
			if tt.name == "expired" {
				leaf = ca.server(t, true)
			}
			r := mustNew(t, "tls://"+ln.Addr().String()+tt.query)
			result := startClient(t, r.Test)
			sni, serverErr := handshake(t, ln, leaf, tt.max)
			err := result()
			if sni != tt.sni {
				t.Fatalf("SNI %q, want %q", sni, tt.sni)
			}
			switch tt.name {
			case "expired":
				var invalid x509.CertificateInvalidError
				if !errors.As(err, &invalid) || invalid.Reason != x509.Expired {
					t.Fatalf("expected expiration, got %v", err)
				}
			case "mismatch", "IP mismatch":
				var mismatch x509.HostnameError
				if !errors.As(err, &mismatch) || strings.Contains(err.Error(), "SENSITIVE") {
					t.Fatalf("expected safe identity error, got %v", err)
				}
			case "obsolete TLS":
				if err == nil || serverErr == nil {
					t.Fatalf("expected version failure, got client %v, server %v", err, serverErr)
				}
			default:
				if err != nil || serverErr != nil {
					t.Fatalf("client %v, server %v", err, serverErr)
				}
			}
		})
	}
	t.Run("fresh budget after timed out handshake", func(t *testing.T) {
		ln := tcpListener(t)
		runner := newRunner(t)
		location := "tls://" + ln.Addr().String() + "?timeout=500ms"
		var observed []waitfor.Attempt
		result := startClient(t, func(ctx context.Context) error {
			return runner.Test(ctx, []string{location}, waitfor.WithAttempts(2),
				waitfor.WithInterval(time.Millisecond),
				waitfor.WithAttemptObserver(func(a waitfor.Attempt) { observed = append(observed, a) }))
		})
		drainClientHello(t, accept(t, ln))
		if _, err := handshake(t, ln, cert, 0); err != nil {
			t.Fatal(err)
		}
		if err := result(); err != nil || len(observed) != 1 || !errors.Is(observed[0].Err, context.DeadlineExceeded) {
			t.Fatalf("expected one attempt timeout then success, got %+v, %v", observed, err)
		}
	})
	t.Run("heterogeneous runner", func(t *testing.T) {
		plain, secure := tcpListener(t), tcpListener(t)
		locations := []string{"tcp://" + plain.Addr().String(), "tls://" + secure.Addr().String()}
		var unix listener
		if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
			path := unixPath(t)
			unix = listen(t, "unix", path)
			locations = append(locations, unixLocation(path))
		}
		runner := newRunner(t)
		var results []waitfor.Result
		result := startClient(t, func(ctx context.Context) error {
			var err error
			results, err = runner.Check(ctx, locations, waitfor.WithAttempts(1))
			return err
		})
		requireClosed(t, accept(t, plain))
		if unix != nil {
			requireClosed(t, accept(t, unix))
		}
		if _, err := handshake(t, secure, cert, 0); err != nil {
			t.Fatal(err)
		}
		if err := result(); err != nil || len(results) != len(locations) {
			t.Fatalf("results %+v, error %v", results, err)
		}
		for i, r := range results {
			if r.Resource != locations[i] || r.Attempts != 1 || r.Err != nil {
				t.Errorf("result %d: %+v", i, r)
			}
		}
	})
}
