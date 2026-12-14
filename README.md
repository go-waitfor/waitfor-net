# waitfor-net

[![Build](https://github.com/go-waitfor/waitfor-net/actions/workflows/build.yml/badge.svg)](https://github.com/go-waitfor/waitfor-net/actions/workflows/build.yml)

Check TCP, Unix stream socket and verified TLS connectivity with
[Waitfor v2](https://github.com/go-waitfor/waitfor). A successful probe tells
you that the transport worked at that moment. An application can accept
connections while it is still starting up or unable to serve requests.

## Installation

Use Go **1.26.1 or newer**.

```sh
go get github.com/go-waitfor/waitfor-net
```

## Wait for multiple services

This Linux/macOS example checks three transports concurrently. It also uses
[waitfor-http](https://github.com/go-waitfor/waitfor-http) for an application
health endpoint. Install that optional integration with
`go get github.com/go-waitfor/waitfor-http/v2`.

```go
package main

import (
	"context"
	"log"
	"time"

	waithttp "github.com/go-waitfor/waitfor-http/v2"
	waitnet "github.com/go-waitfor/waitfor-net"
	"github.com/go-waitfor/waitfor/v2"
)

func main() {
	runner, err := waitfor.New(waitnet.Use(), waithttp.Use())
	if err != nil {
		log.Fatal(err)
	}

	err = runner.Test(context.Background(), []string{
		"tcp://localhost:5432?timeout=2s",
		"unix:///tmp/application.sock",
		"tls://127.0.0.1:8443?server_name=api.internal",
		"http://localhost:8080/health",
	}, waitfor.WithAttempts(5),
		waitfor.WithInterval(500*time.Millisecond),
		waitfor.WithMaxElapsedTime(30*time.Second))
	if err != nil {
		log.Fatal(err)
	}
}
```

For a single attempt, pass a parsed `*url.URL` to `waitnet.New(u)`, check the
error and call `resource.Test(ctx)`. Construction copies the configuration
without resolving names, checking interfaces or dialing. A resource can be
tested concurrently. Each attempt dials afresh and closes any connection
before returning, including on failure or cancellation.

## URL reference

| Scheme | Example | Success | Platforms |
| --- | --- | --- | --- |
| `tcp` | `tcp://[::1]:6379` | TCP connection established | Linux, macOS, Windows |
| `unix` | `unix:///tmp/my%20app.sock` | Unix stream connection established | Linux, macOS |
| `tls` | `tls://api.internal:443` | TCP connection and verified TLS handshake completed | Linux, macOS, Windows |

DNS resolution or a socket file alone cannot establish readiness. No probe
sends application data, checks an application response or retains a session.

| Query key | Allowed on | Meaning |
| --- | --- | --- |
| `timeout` | All schemes | Positive Go duration per attempt, default `5s` |
| `server_name` | TLS | Certificate identity override, default derived from the host |

Use standard URL encoding and separate keys with `&`. Keys are case-sensitive.
Unknown, repeated, malformed or empty parameters are rejected, including
duplicates after decoding. Credentials, nonempty fragments and opaque URLs
are invalid.

### TCP and TLS addresses

Use `scheme://host:port` with a decimal port from 1 through 65535 and no
path, including no trailing slash.

- Single and multi-label ASCII names accept letters, digits, underscores
  and hyphens. A hyphen cannot start or end a label. Labels are 1–63 bytes,
  with at most 253 bytes total excluding one optional final dot. Case and the final
  dot are preserved when dialing so the resolver can apply its normal rules.
  Examples include `Db_01`, `api.internal.` and `xn--bcher-kva.example`.
- Use standard dotted-decimal IPv4 or bracketed IPv6, including
  `[::ffff:192.0.2.1]`. Names consisting only of digits and dots must be
  valid IPv4 literals. Shorthand, leading-zero IPv4 octets, malformed
  literals, misplaced brackets, unspecified addresses (including mapped
  forms), wildcards, whitespace, control characters and raw Unicode are invalid.
- A zone is optional on IPv6. Write the separator as `%25` in raw URLs, as
  in `tcp://[fe80::1%25En0]:8080` or `tcp://[fe80::1%253]:8080`. The decoded
  zone must contain one or more ASCII letters, digits, underscores, hyphens,
  dots or tildes. Spelling and case are preserved. In a constructed
  `url.URL`, set `Host` to the decoded value, such as `[fe80::1%En0]:8080`.
  The operating system determines whether the zone is usable at dial time.

### Unix paths

Use `unix:///absolute/path` with an empty authority. Escape path characters
once. For example, `/tmp/a%2520b.sock` in the URL names the literal filesystem
path `/tmp/a%20b.sock`. A constructed URL uses the decoded `Path`. Empty or
relative paths, NUL bytes and abstract sockets are unsupported. The decoded
path can occupy up to 107 bytes on Linux and 103 bytes on macOS. The probe
only dials the path. It never creates, removes or takes ownership of it.

### TLS verification

The client requires TLS 1.2 or newer. Go verifies the certificate chain
against system trust roots and checks the expected DNS or IP identity.
The default identity omits IPv6 brackets, any zone and the final DNS dot.
For example, `tls://[fe80::1%25En0]:443` dials `[fe80::1%En0]:443` and
verifies `fe80::1`.

An explicit `server_name` accepts a DNS name under the same rules or an
unbracketed IP, without a zone, port or wildcard. A final DNS dot is
removed. The override changes verification and DNS SNI while leaving the
dial address intact. IP identities require matching IP certificate entries
and send no SNI. There is no verification bypass, custom CA option, client
certificate, STARTTLS or application protocol check.

## Timeouts, retries and errors

The earlier of the caller deadline and the attempt timeout bounds dialing
and TLS negotiation together. Waitfor alone schedules retries.
`WithAttempts` includes the initial attempt. `WithMaxElapsedTime` imposes
one shared limit across the entire wait, including retry delays.

- Invalid configuration from `New` wraps `waitfor.ErrInvalidArgument` and
  costs zero attempts. Waitfor can also reject a raw URL before dispatching
  to the factory, preserving its own parse or registration error.
- A valid Unix URL on an unsupported platform returns a permanent
  `errors.ErrUnsupported` on the first attempt.
- Connection refusal, DNS errors, missing sockets, TLS failures and individual
  attempt timeouts remain retryable while the caller context allows it.
  Use `errors.Is` to check `context.Canceled` or `context.DeadlineExceeded`
  and `errors.As` to inspect network or certificate errors.

Use `runner.Check` for ordered per-resource results, attempt counts and
durations. An aggregate failure matches `waitfor.ErrWait`. Treat raw result
URLs, observer fields and unwrapped causes as potentially sensitive.

## Development

Run `go test ./...` and `go test -race ./...`. Tests use loopback listeners,
temporary socket paths and locally generated certificates. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the full checks and platform limits.

[MIT license](LICENSE)
