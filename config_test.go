package waitnet

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-waitfor/waitfor/v2"
)

func mustNew(t *testing.T, location string) waitfor.Resource {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(u)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestConfiguration(t *testing.T) {
	label := strings.Repeat("a", 63)
	limit := strings.Repeat(label+".", 3) + label[:61]
	tests := []struct {
		url, address, identity string
		timeout                time.Duration
	}{
		{"tcp://localhost:1", "localhost:1", "", 5 * time.Second},
		{"tcp://Db_02.Example.:65535?timeout=250ms", "Db_02.Example.:65535", "", 250 * time.Millisecond},
		{"tls://_redis_:443", "_redis_:443", "_redis_", 5 * time.Second},
		{"tls://Api-1.Test.:443", "Api-1.Test.:443", "Api-1.Test", 5 * time.Second},
		{"tls://xn--bcher-kva.example:443", "xn--bcher-kva.example:443", "xn--bcher-kva.example", 5 * time.Second},
		{"tcp://123.abc.123:80", "123.abc.123:80", "", 5 * time.Second},
		{"tls://" + limit + ".:443", limit + ".:443", limit, 5 * time.Second},
		{"tcp://127.0.0.1:00080", "127.0.0.1:00080", "", 5 * time.Second},
		{"tls://192.0.2.5:443", "192.0.2.5:443", "192.0.2.5", 5 * time.Second},
		{"tcp://[::1]:999", "[::1]:999", "", 5 * time.Second},
		{"tls://[::ffff:192.0.2.1]:443", "[::ffff:192.0.2.1]:443", "::ffff:192.0.2.1", 5 * time.Second},
		{"tls://[fe80::1]:443", "[fe80::1]:443", "fe80::1", 5 * time.Second},
		{"tls://[fe80::AB%25En_0-.~]:443", "[fe80::AB%En_0-.~]:443", "fe80::AB", 5 * time.Second},
		{"tcp://[fe80::1%2525En0]:80", "[fe80::1%25En0]:80", "", 5 * time.Second},
		{"tls://[fe80::1%253]:8443?server_name=API_internal.&timeout=1m2s", "[fe80::1%3]:8443", "API_internal", 62 * time.Second},
		{"tls://localhost:443?server_name=%3A%3A1", "localhost:443", "::1", 5 * time.Second},
		{"tls://localhost:443?server_name=127.0.0.1", "localhost:443", "127.0.0.1", 5 * time.Second},
		{"unix:///tmp/a%20b%2520%23%3F%2Bc?timeout=2s", "/tmp/a b%20#?+c", "", 2 * time.Second},
		{"unix:///tmp/a%2Fb.sock", "/tmp/a/b.sock", "", 5 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			r := mustNew(t, tt.url).(resource)
			if r.address != tt.address || r.serverName != tt.identity || r.timeout != tt.timeout {
				t.Fatalf("got %+v, want address %q, identity %q, timeout %v", r, tt.address, tt.identity, tt.timeout)
			}
		})
	}
}

func TestConstructedURL(t *testing.T) {
	u := &url.URL{Scheme: "tls", Host: "[fe80::1%En0]:443", RawQuery: "timeout=3s"}
	r, err := New(u)
	if err != nil {
		t.Fatal(err)
	}
	*u = url.URL{Scheme: "unix", Path: "/another.sock"}
	want := resource{scheme: "tls", address: "[fe80::1%En0]:443", serverName: "fe80::1", timeout: 3 * time.Second}
	if r != want {
		t.Fatalf("configuration changed: %+v", r)
	}
}

func requireInvalid(t *testing.T, u *url.URL) {
	t.Helper()
	r, err := New(u)
	if r != nil || !errors.Is(err, waitfor.ErrInvalidArgument) {
		t.Fatalf("New(%+v) = (%v, %v), want nil and ErrInvalidArgument", u, r, err)
	}
	if strings.Contains(err.Error(), "SENSITIVE") {
		t.Fatalf("error contains supplied secret: %v", err)
	}
}

func TestInvalidConfiguration(t *testing.T) {
	requireInvalid(t, nil)
	for _, raw := range []string{
		"", "udp://host:80", "tcp:host:80", "tcp:///host:80", "tcp://:80",
		"tcp://user:SENSITIVE@host:80", "tls://@host:443", "tls://host:443#SENSITIVE",
		"tcp://host:80/", "tls://host:443/path", "tcp://host:80?server_name=test",
		"unix:/tmp/s", "unix:relative", "unix://", "unix://host/tmp/s", "unix://@/s",
		"unix:///@s%00", "unix:///tmp/a%00b", "unix:///%00foo", "unix:///s?server_name=test",
		"tcp://host:80?timeout", "tcp://host:80?timeout=0", "tcp://host:80?timeout=-1ms",
		"tcp://host:80?timeout=1", "tcp://host:80?timeout=99SENSITIVE",
		"tcp://host:80?timeout=1s&%74imeout=2s", "tcp://host:80?timeout=1s&&",
		"tls://host:443?server_name=a&server_name=b", "tls://host:443?skip_verify=true",
		"tcp://host:80?timeout=2s;other=1", "tcp://host:80?SENSITIVE=value",
		"tcp://host:80?timeout=1s&bad=%zz", "tcp://host:80?=SENSITIVE",
	} {
		t.Run(raw, func(t *testing.T) {
			u, err := url.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			requireInvalid(t, u)
		})
	}
	for _, u := range []*url.URL{
		{Scheme: "tcp", Host: "host:80", RawPath: "/hidden"},
		{Scheme: "unix", Path: "relative"}, {Scheme: "unix", Path: "@abstract"},
		{Scheme: "unix", Path: "/tmp/s", RawPath: "/different"},
		{Scheme: "tls", Host: "host:443", RawFragment: "hidden"},
		{Scheme: "tcp", Host: "host:80", Opaque: "hidden"},
		{Scheme: "tcp", Host: "host:80", OmitHost: true},
	} {
		requireInvalid(t, u)
	}
}

func TestInvalidHosts(t *testing.T) {
	for _, host := range []string{
		"", "host", "host:", ":80", "host:0", "host:65536", "host:+80", "host:-80", "host:http",
		"host: 80", "host:0x80", "host:80:80", "host:9999999999999999999999999",
		".:80", ".host:80", "host..name:80", "host..:80", "-host:80", "name-.test:80",
		strings.Repeat("x", 64) + ":80", strings.Repeat(strings.Repeat("x", 63)+".", 3) + strings.Repeat("y", 62) + ".:80",
		"*:80", "*.domain:80", "abc def:80", "abc\n:80", "ab\x00:80", "a\x7f:80", "bücher:80",
		"SENSITIVE@host:80", "host/s:80", "127.0.0.1%zone:80", "host%bad:80",
		"0.0.0.0:80", "[::]:80", "[::%lo]:80", "[::ffff:0.0.0.0]:80", "[::ffff:0:0%3]:80",
		"123:80", "123.:80", "1.2.3:80", "127.0.0.1.:80", "01.2.3.4:80", "1.2.3.256:80",
		"::1:80", "[host]:80", "[127.0.0.1]:80", "[]:80", "[::1:80", "prefix[::1]:80",
		"[::1]x:80", "[[::1]]:80", "[:::1]:80", "[::ffff:1.2.3.999]:80",
		"[fe80::1%]:80", "[fe80::1%en 0]:80", "[fe80::1%a%b]:80", "[fe80::1%a/b]:80",
		"[fe80::1%a:b]:80", "[fe80::1%ü]:80", "[fe80::1%en+0]:80",
	} {
		t.Run(host, func(t *testing.T) {
			requireInvalid(t, &url.URL{Scheme: "tcp", Host: host})
		})
	}
	for _, name := range []string{"", ".", "bad..name", "*.foo", "123", "999.0.0.1", "a:443",
		"fe80::1%eth0", "[::1]", "SENSITIVE@host", "host/part", " bad", "café", "a\x00b", "0.0.0.0"} {
		requireInvalid(t, &url.URL{Scheme: "tls", Host: "host:443", RawQuery: "server_name=" + url.QueryEscape(name)})
	}
}

func TestRawURLRejection(t *testing.T) {
	runner, err := waitfor.New(Use())
	if err != nil {
		t.Fatal(err)
	}
	// Some forms are rejected by net/url before the factory is reached.
	for _, raw := range []string{
		"tcp://prefix[::1]:80", "tcp://[host]:80", "tcp://::1:80", "tcp://host:http",
		"tcp://[fe80::1%en0]:80", "tcp://[fe80::1%25]:80", "tcp://[fe80::1%25a%25b]:80",
		"tls://[fe80::1%25a%20b]:443", "unix:///a%zz", "tcp://user:SENSITIVE@host:xx",
	} {
		if r, err := runner.Resources().Resolve(raw); r != nil || err == nil || strings.Contains(err.Error(), "SENSITIVE") {
			t.Errorf("Resolve(%q) = %v, %v", raw, r, err)
		}
	}
}

func FuzzNew(f *testing.F) {
	for _, raw := range []string{"tcp://localhost:8080", "unix:///tmp/a%2520", "tls://[fe80::1%25En0]:443?server_name=db", "tcp://[::]"} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		check := func(u *url.URL) {
			r, err := New(u)
			if (r == nil) != (err != nil) || (err != nil && !errors.Is(err, waitfor.ErrInvalidArgument)) {
				t.Fatalf("unexpected factory result (%v, %v)", r, err)
			}
		}
		if u, err := url.Parse(raw); err == nil {
			check(u)
		}
		check(&url.URL{Scheme: "tcp", Host: raw})
		check(&url.URL{Scheme: "unix", Path: raw})
		check(&url.URL{Scheme: "tls", Host: "host:443", RawQuery: raw})
	})
}
