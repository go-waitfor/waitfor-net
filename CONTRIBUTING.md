# Contributing

Use Go 1.26.1 or newer. Work on a dedicated branch and open a pull request
against `main`. Include the behavior being changed, a regression test and any
affected documentation. Report the OS, Go version and skipped tests.

## Local checks

```sh
export GOWORK=off GOTOOLCHAIN=local
gofmt -l .
go mod tidy -diff
go mod verify
go vet ./...
go build ./...
go test -v ./...
go test -race ./...
go test -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
go install honnef.co/go/tools/cmd/staticcheck@v0.8.2
"$(go env GOPATH)/bin/staticcheck" ./...
```

Formatting should produce no output. To exercise malformed input beyond
the seed cases, run `go test -run='^$' -fuzz=FuzzNew -fuzztime=30s .`.

CI runs the minimum toolchain on Linux and stable Go on Linux, macOS and
Windows. All jobs run race detection. Stable Linux also checks formatting,
coverage and Staticcheck. Keep analysis tools out of the library module.

## Test boundaries

Use ephemeral loopback endpoints, explicit synchronization and bounded
watchdogs. Do not rely on public DNS, fixed ports, sleeps or an existing
service. The verified TLS suite starts a child test process with a generated
CA and Go's fallback verifier. This isolates trust from the host and parent
process. Native trust-store acceptance of a private root is outside this test.

Unix filesystem tests run on Linux and macOS. Windows must exercise the
permanent unsupported error. IPv6 loopback is conditional on host support.
Scoped addresses are validated without interface lookup. Report live
link-local connectivity separately if it was available for qualification.

Keep retry ownership in Waitfor and preserve transport-only semantics.
Potential follow-ups such as additional Unix platforms, client certificates
or custom trust roots each need a separate design and qualification plan.
