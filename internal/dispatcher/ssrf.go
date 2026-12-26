// SSRF guard blocking webhook deliveries to loopback, private, reserved, and cloud metadata IPs.
package dispatcher

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// errBlockedDestination marks a destination refused by the SSRF guard. Retrying cannot help.
var errBlockedDestination = errors.New("SSRF protection blocked destination")

// blockedPrefixes lists non-public ranges that the netip.Addr predicates in isBlockedAddr do not cover.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"; Linux routes it to loopback
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT, also used for cloud metadata
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved and broadcast
	netip.MustParsePrefix("::/96"),           // IPv4-compatible
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64, embeds an IPv4 address
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
	netip.MustParsePrefix("2001::/32"),       // Teredo, embeds an IPv4 address
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4, embeds an IPv4 address
	netip.MustParsePrefix("fec0::/10"),       // deprecated site-local
}

// ValidateDestinationURL checks a destination when it is registered: its URL, and the addresses its
// host currently resolves to, unless allowPrivate is true. This gives early feedback only. DNS can
// change afterwards, so the client from newClient checks every address again as it connects.
func ValidateDestinationURL(rawURL string, allowPrivate bool) error {
	host, err := checkURL(rawURL, allowPrivate)
	if err != nil || allowPrivate {
		return err
	}
	// A name that does not resolve yet is accepted; there is no address to check.
	ips, _ := net.LookupIP(host)
	for _, ip := range ips {
		if addr, ok := netip.AddrFromSlice(ip); !ok || isBlockedAddr(addr) {
			// The address is left out so that callers cannot use errors to map internal DNS.
			return fmt.Errorf("%w: %q resolves to a private or reserved address", errBlockedDestination, host)
		}
	}
	return nil
}

// checkURL applies the checks that need no DNS lookup and returns the URL's host.
func checkURL(rawURL string, allowPrivate bool) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", fmt.Errorf("invalid destination URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("unsupported URL scheme %q (only http/https allowed)", parsed.Scheme)
	}
	host := parsed.Hostname()
	if host == "" {
		return "", errors.New("destination URL is missing hostname")
	}
	if allowPrivate {
		return host, nil
	}

	name := strings.TrimSuffix(strings.ToLower(host), ".")
	if name == "localhost" || strings.HasSuffix(name, ".localhost") ||
		strings.HasSuffix(name, ".local") || strings.HasSuffix(name, ".internal") {
		return "", fmt.Errorf("%w: local hostname %q", errBlockedDestination, host)
	}
	if addr, err := netip.ParseAddr(host); err == nil && isBlockedAddr(addr) {
		return "", fmt.Errorf("%w: private or reserved IP %q", errBlockedDestination, host)
	}
	return host, nil
}

// newClient returns the client used for deliveries. It never follows redirects, which would let a
// receiver choose a destination nobody registered. Unless allowPrivate is true, it also refuses to
// connect to non-public addresses.
func newClient(timeout time.Duration, allowPrivate bool) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if !allowPrivate {
		dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: blockPrivateAddr}
		transport.DialContext = dialer.DialContext
		// Behind a proxy only the proxy's address would be checked, not the destination's.
		transport.Proxy = nil
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// blockPrivateAddr is a net.Dialer Control hook. It runs after DNS resolution with the exact address
// about to be connected to, so a DNS answer that changed since registration cannot get past it.
func blockPrivateAddr(_, address string, _ syscall.RawConn) error {
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil || isBlockedAddr(addrPort.Addr()) {
		return fmt.Errorf("%w: private or reserved address", errBlockedDestination)
	}
	return nil
}

func isBlockedAddr(addr netip.Addr) bool {
	// Unmap turns ::ffff:127.0.0.1 into 127.0.0.1. Prefixes never match an address with a zone.
	addr = addr.Unmap().WithZone("")
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
