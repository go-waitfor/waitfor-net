package waitnet

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/go-waitfor/waitfor/v2"
)

func newRunner(t *testing.T) *waitfor.Runner {
	t.Helper()
	runner, err := waitfor.New(Use())
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

func TestRegistration(t *testing.T) {
	config := Use()
	config.Scheme[0] = "modified"
	runner := newRunner(t)
	if got := runner.Resources().List(); !reflect.DeepEqual(got, []string{"tcp", "tls", "unix"}) {
		t.Fatalf("registered schemes: %v", got)
	}
	ln := tcpListener(t)
	location := "tcp://" + ln.Addr().String()
	if err := runner.Test(t.Context(), []string{location}, waitfor.WithAttempts(1)); err != nil {
		t.Fatal(err)
	}
	requireClosed(t, accept(t, ln))
}

func refusedAddress(t *testing.T) string {
	t.Helper()
	ln := tcpListener(t)
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestRunnerRetries(t *testing.T) {
	for _, network := range []string{"tcp", "unix"} {
		t.Run(network, func(t *testing.T) {
			var addr, location string
			if network == "tcp" {
				addr = refusedAddress(t)
				location = "tcp://" + addr
			} else {
				addr = unixPath(t)
				location = unixLocation(addr)
			}
			var ln net.Listener
			var listenErr error
			var observed []waitfor.Attempt
			// The observer is synchronous. Bind after the first failure and
			// before the runner can schedule another attempt.
			results, err := newRunner(t).Check(t.Context(), []string{location},
				waitfor.WithAttempts(2), waitfor.WithInterval(time.Millisecond),
				waitfor.WithMaxElapsedTime(watchdog), waitfor.WithRandomizationFactor(0),
				waitfor.WithAttemptObserver(func(a waitfor.Attempt) {
					observed = append(observed, a)
					ln, listenErr = net.Listen(network, addr)
				}))
			if ln != nil {
				defer ln.Close()
			}
			if err != nil || listenErr != nil || len(results) != 1 || results[0].Attempts != 2 || results[0].Err != nil ||
				len(observed) != 1 || observed[0].Number != 1 || observed[0].Resource != location || observed[0].Err == nil {
				t.Fatalf("results %+v, observed %+v, listen %v, check %v", results, observed, listenErr, err)
			}
			requireClosed(t, accept(t, ln.(listener)))
		})
	}
}

func TestRunnerResults(t *testing.T) {
	ln := tcpListener(t)
	ready := "tcp://" + ln.Addr().String()
	refused := "tcp://" + refusedAddress(t)
	locations := []string{ready, refused, "tls://host:0", ready}
	results, err := newRunner(t).Check(t.Context(), locations, waitfor.WithAttempts(2),
		waitfor.WithInterval(time.Millisecond), waitfor.WithMaxElapsedTime(watchdog))
	var failures *waitfor.WaitError
	var op *net.OpError
	if !errors.Is(err, waitfor.ErrWait) || !errors.As(err, &failures) || len(failures.Errors) != 2 ||
		!errors.Is(err, waitfor.ErrInvalidArgument) || !errors.As(err, &op) || len(results) != len(locations) {
		t.Fatalf("results %+v, error %v", results, err)
	}
	for i, attempts := range []int{1, 2, 0, 1} {
		r := results[i]
		if r.Resource != locations[i] || r.Attempts != attempts || (r.Err == nil) != (r.Resource == ready) {
			t.Errorf("unexpected result at %d: %+v", i, r)
		}
	}
	if !errors.As(results[1].Err, &op) || !errors.Is(results[2].Err, waitfor.ErrInvalidArgument) {
		t.Fatalf("per-resource causes lost: %+v", results)
	}
	requireClosed(t, accept(t, ln))
	requireClosed(t, accept(t, ln))
}

func TestRunnerElapsedTime(t *testing.T) {
	ready, stalled := tcpListener(t), tcpListener(t)
	// Both stalled probes must start before the shared deadline. Their
	// configured individual deadlines are well outside the runner's limit.
	locations := []string{"tls://" + stalled.Addr().String() + "?timeout=30s", "tcp://" + ready.Addr().String(),
		"tls://" + stalled.Addr().String() + "?timeout=30s"}
	parent, cancel := context.WithTimeout(t.Context(), watchdog)
	defer cancel()
	results, err := newRunner(t).Check(parent, locations, waitfor.WithMaxElapsedTime(500*time.Millisecond))
	if len(results) != 3 || !errors.Is(err, context.DeadlineExceeded) || parent.Err() != nil || results[1].Err != nil {
		t.Fatalf("elapsed-time results %+v, error %v, parent %v", results, err, parent.Err())
	}
	for _, i := range []int{0, 2} {
		if results[i].Attempts != 1 || !errors.Is(results[i].Err, context.DeadlineExceeded) {
			t.Fatalf("unexpected stalled result: %+v", results[i])
		}
		drainClientHello(t, accept(t, stalled))
	}
	requireClosed(t, accept(t, ready))
}
