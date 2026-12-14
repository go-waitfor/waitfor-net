package waitnet

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-waitfor/waitfor/v2"
)

// New validates a parsed URL without dialing or resolving names. The returned
// resource is independent of u and safe for concurrent Test calls. Invalid
// configuration wraps waitfor.ErrInvalidArgument.
func New(u *url.URL) (waitfor.Resource, error) {
	if u == nil || u.Opaque != "" || u.OmitHost || u.User != nil || u.Fragment != "" || u.RawFragment != "" {
		return nil, invalid("expected a hierarchical URL without credentials or a fragment")
	}

	r := resource{scheme: u.Scheme, timeout: 5 * time.Second}
	switch r.scheme {
	case tcpScheme, tlsScheme:
		if u.Path != "" || u.RawPath != "" {
			return nil, invalid("unexpected endpoint path")
		}
		address, identity, err := endpoint(u.Host)
		if err != nil {
			return nil, err
		}
		r.address = address
		if r.scheme == tlsScheme {
			r.serverName = identity
		}
	case unixScheme:
		if u.Host != "" || !strings.HasPrefix(u.Path, "/") || strings.ContainsRune(u.Path, 0) ||
			(u.RawPath != "" && u.RawPath != u.EscapedPath()) {
			return nil, invalid("expected an absolute Unix socket path without an authority")
		}
		if maxUnixPath > 0 && len(u.Path) > maxUnixPath {
			return nil, invalid("Unix socket path exceeds platform limit")
		}
		r.address = u.Path
	default:
		return nil, invalid("unsupported scheme")
	}

	if err := r.parseQuery(u.RawQuery); err != nil {
		return nil, err
	}
	return r, nil
}

func invalid(reason string) error {
	return fmt.Errorf("waitnet: %s: %w", reason, waitfor.ErrInvalidArgument)
}

func (r *resource) parseQuery(raw string) error {
	values, err := url.ParseQuery(raw)
	if err != nil || strings.HasPrefix(raw, "&") || strings.HasSuffix(raw, "&") || strings.Contains(raw, "&&") {
		return invalid("malformed query")
	}
	for key, entries := range values {
		if len(entries) != 1 {
			return invalid("duplicate query parameter")
		}
		switch key {
		case "timeout":
			timeout, err := time.ParseDuration(entries[0])
			if err != nil || timeout <= 0 {
				return invalid("timeout must be a positive Go duration")
			}
			r.timeout = timeout
		case "server_name":
			if r.scheme != tlsScheme {
				return invalid("server_name requires TLS")
			}
			name, ok := hostIdentity(entries[0], false)
			if !ok {
				return invalid("invalid TLS server_name")
			}
			r.serverName = name
		default:
			return invalid("unknown query parameter")
		}
	}
	return nil
}

func endpoint(authority string) (address, identity string, err error) {
	// URL.Host is already decoded, including the %25 separating a zone.
	// Split the entire authority to check hand-built URLs as strictly as
	// parsed ones. JoinHostPort adds brackets only for IPv6.
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		return "", "", invalid("expected host and explicit port")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", "", invalid("expected a decimal port from 1 to 65535")
	}
	address = net.JoinHostPort(host, port)
	identity, ok := hostIdentity(host, true)
	if !ok || address != authority {
		return "", "", invalid("invalid destination host")
	}
	return address, identity, nil
}

// hostIdentity validates a decoded, unbracketed host. Its result is for
// certificate verification only. Preserve the original host for the resolver.
func hostIdentity(host string, allowZone bool) (string, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.WithZone("").Unmap().IsUnspecified() {
			return "", false
		}
		if zone := ip.Zone(); zone != "" {
			if !allowZone || !validZone(zone) {
				return "", false
			}
			host, _, _ = strings.Cut(host, "%")
		}
		return host, true
	}

	name := strings.TrimSuffix(host, ".")
	if len(name) > 253 {
		return "", false
	}
	// A string of digits and dots must have parsed as a complete IPv4
	// literal above. Never hand shorthand or malformed IPs to a resolver.
	numeric := true
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := range len(label) {
			c := label[i]
			if c >= '0' && c <= '9' {
				continue
			}
			if !letter(c) && c != '-' && c != '_' {
				return "", false
			}
			numeric = false
		}
	}
	return name, !numeric
}

func validZone(zone string) bool {
	for i := range len(zone) {
		c := zone[i]
		if !letter(c) && !(c >= '0' && c <= '9') && c != '_' && c != '-' && c != '.' && c != '~' {
			return false
		}
	}
	return zone != ""
}

func letter(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}
