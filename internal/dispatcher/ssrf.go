// SSRF guard blocking webhook deliveries to loopback, RFC1918 private, and cloud metadata IPs.
package dispatcher

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ValidateDestinationURL checks scheme and blocks private/loopback/metadata destinations unless allowPrivate is true.
func ValidateDestinationURL(rawURL string, allowPrivate bool) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid destination URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q (only http/https allowed)", parsed.Scheme)
	}
	host := parsed.Hostname()
	if host == "" {
		return errors.New("destination URL is missing hostname")
	}
	if allowPrivate {
		return nil
	}

	lowerHost := strings.ToLower(host)
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".local") || strings.HasSuffix(lowerHost, ".internal") {
		return fmt.Errorf("SSRF protection blocked local hostname %q", host)
	}

	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip) {
			return fmt.Errorf("SSRF protection blocked private/reserved IP %q", host)
		}
		return nil
	}

	ips, err := net.LookupIP(host)
	if err == nil {
		for _, ip := range ips {
			if isBlockedIP(ip) {
				return fmt.Errorf("SSRF protection blocked resolved private IP %s for %q", ip.String(), host)
			}
		}
	}
	return nil
}

func isBlockedIP(ip net.IP) bool {
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() ||
		ip.IsMulticast()
}
