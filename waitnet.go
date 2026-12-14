// Package waitnet checks TCP, Unix stream socket and verified TLS connectivity
// with Waitfor v2. A successful probe establishes transport readiness only.
package waitnet

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"runtime"
	"time"

	"github.com/go-waitfor/waitfor/v2"
)

const (
	tcpScheme  = "tcp"
	unixScheme = "unix"
	tlsScheme  = "tls"
)

// Use registers tcp, unix and tls with a Waitfor runner.
func Use() waitfor.ResourceConfig {
	return waitfor.ResourceConfig{
		Scheme:  []string{tcpScheme, unixScheme, tlsScheme},
		Factory: New,
	}
}

type resource struct {
	scheme     string
	address    string
	serverName string
	timeout    time.Duration
}

func (r resource) Test(parent context.Context) error {
	return r.test(parent, &net.Dialer{})
}

func (r resource) test(parent context.Context, dialer *net.Dialer) error {
	if parent.Err() != nil {
		return attemptError(parent, nil)
	}
	if r.scheme == unixScheme && maxUnixPath == 0 {
		return waitfor.Permanent(fmt.Errorf("waitnet: Unix stream sockets on %s: %w", runtime.GOOS, errors.ErrUnsupported))
	}

	ctx, cancel := context.WithTimeout(parent, r.timeout)
	defer cancel()
	err := r.probe(ctx, dialer)
	return attemptError(ctx, err)
}

func (r resource) probe(ctx context.Context, dialer *net.Dialer) error {
	network := r.scheme
	if network == tlsScheme {
		network = tcpScheme
	}

	conn, err := dialer.DialContext(ctx, network, r.address)
	if err != nil {
		return probeError{r.scheme + " dial", err}
	}
	// Own the transport even if the handshake fails. Closing it directly
	// avoids a separate TLS close-notify write deadline after the probe.
	defer conn.Close()

	if r.scheme == tlsScheme {
		client := tls.Client(conn, &tls.Config{
			ServerName: r.serverName,
			MinVersion: tls.VersionTLS12,
		})
		if err := client.HandshakeContext(ctx); err != nil {
			return probeError{"TLS handshake", err}
		}
	}
	return nil
}

// Never format a peer-supplied value or a query-supplied certificate identity.
// Callers can still inspect the original network and certificate errors.
type probeError struct {
	operation string
	err       error
}

func (e probeError) Error() string { return "waitnet: " + e.operation + " failed" }
func (e probeError) Unwrap() error { return e.err }

func attemptError(ctx context.Context, err error) error {
	// A dial or handshake can finish just before delivery of the timer signal.
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		<-ctx.Done()
	}
	if ctx.Err() == nil {
		return err
	}
	if !errors.Is(err, ctx.Err()) {
		err = errors.Join(err, ctx.Err())
	}
	if cause := context.Cause(ctx); !errors.Is(err, cause) {
		err = errors.Join(err, cause)
	}
	return err
}
