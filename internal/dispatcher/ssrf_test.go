package dispatcher

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/muhammaddani/hookrelay/internal/store"
)

func TestIsBlockedAddr(t *testing.T) {
	for _, a := range []string{
		"127.0.0.1", "127.9.9.9", "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254",
		"0.0.0.0", "0.1.2.3", "100.100.100.200", "198.18.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::", "::1", "fe80::1", "fe80::1%eth0", "fec0::1%eth0", "fd00:ec2::254", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.5", "::127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::",
	} {
		if !isBlockedAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s allowed", a)
		}
	}
	for _, a := range []string{"8.8.8.8", "93.184.215.14", "172.32.0.1", "100.128.0.1", "::ffff:8.8.8.8", "2606:4700::1111", "2001:4860:4860::8888"} {
		if isBlockedAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s blocked", a)
		}
	}
}

func TestCheckURLBlocksLocalNames(t *testing.T) {
	for _, u := range []string{"http://localhost./", "http://LOCALHOST/", "http://app.localhost/", "http://metadata.google.internal/", "http://[::ffff:127.0.0.1]/", "http://[fe80::1%25eth0]/"} {
		if _, err := checkURL(u, false); err == nil {
			t.Errorf("%s allowed", u)
		}
	}
}

func TestClientRefusesPrivateAddressWhenConnecting(t *testing.T) {
	var hits atomic.Int32
	srv := countingServer(t, &hits)

	resp, err := newClient(time.Second, false).Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("connected to a loopback address")
	}
	if !strings.Contains(err.Error(), errBlockedDestination.Error()) || hits.Load() != 0 {
		t.Fatalf("hits=%d err=%v", hits.Load(), err)
	}
}

func TestProxyIsIgnoredWhileGuarding(t *testing.T) {
	if newClient(time.Second, false).Transport.(*http.Transport).Proxy != nil {
		t.Error("guarded client uses a proxy, which would hide the destination address")
	}
}

// A tenant registers a name with a public address, then points it at a private one.
func TestDNSRebindingIsBlocked(t *testing.T) {
	var hits atomic.Int32
	srv := countingServer(t, &hits)
	dns := fakeDNS(t, "93.184.215.14")
	url := strings.Replace(srv.URL, "127.0.0.1", "rebind.example.com", 1)
	if err := ValidateDestinationURL(url, false); err != nil {
		t.Fatalf("registration with a public address: %v", err)
	}
	if dns.queries.Load() == 0 {
		t.Fatal("fake DNS server was not used")
	}

	dns.answer("127.0.0.1")
	got := deliver(t, url, false)
	if hits.Load() != 0 {
		t.Fatal("delivery reached the private address")
	}
	if got.Status != store.StatusDeadLetter || got.AttemptCount != 1 || !strings.Contains(got.LastError, errBlockedDestination.Error()) {
		t.Fatalf("status=%s attempts=%d error=%q", got.Status, got.AttemptCount, got.LastError)
	}
	if strings.Contains(got.LastError, "127.0.0.1") {
		t.Errorf("error reveals the internal address: %q", got.LastError)
	}

	err := ValidateDestinationURL(url, false)
	if err == nil || strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("registration with a private address: %v", err)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var hits atomic.Int32
		internal := countingServer(t, &hits)
		receiver := httptest.NewServer(http.RedirectHandler(internal.URL, code))
		got := deliver(t, receiver.URL, true)
		receiver.Close()
		if hits.Load() != 0 {
			t.Errorf("%d: redirect was followed", code)
		}
		if got.Status != store.StatusRetryScheduled || got.LastStatusCode != code || !strings.Contains(got.LastError, "redirects are not followed") {
			t.Errorf("%d: status=%s code=%d error=%q", code, got.Status, got.LastStatusCode, got.LastError)
		}
	}
}

func countingServer(t *testing.T, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(srv.Close)
	return srv
}

// deliver makes one attempt at url and returns the stored result.
func deliver(t *testing.T, url string, allowPrivate bool) store.Delivery {
	t.Helper()
	st, err := store.Open(":memory:", make([]byte, store.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateEndpoint(store.Endpoint{TenantID: "acme", URL: url, EventTypes: []string{"a.b"}, MaxAttempts: 3}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.IngestEvent(store.Event{TenantID: "acme", EventType: "a.b", Payload: "{}"}); err != nil {
		t.Fatal(err)
	}
	claimed, err := st.ClaimDueDeliveries(time.Now().Add(time.Second), 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim: %d, %v", len(claimed), err)
	}
	New(st, Config{AllowPrivate: allowPrivate, RequestTimeout: 3 * time.Second}, nil).DeliverOne(context.Background(), claimed[0])
	list, err := st.ListDeliveries("", "", 1)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %d, %v", len(list), err)
	}
	return list[0]
}

type dnsServer struct {
	ip      atomic.Value // netip.Addr
	queries atomic.Int32
}

func (d *dnsServer) answer(ip string) { d.ip.Store(netip.MustParseAddr(ip)) }

// fakeDNS makes Go's default resolver answer every A query with the current address.
func fakeDNS(t *testing.T, ip string) *dnsServer {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &dnsServer{}
	d.answer(ip)
	original := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", conn.LocalAddr().String())
		},
	}
	t.Cleanup(func() { net.DefaultResolver = original; _ = conn.Close() })

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			d.queries.Add(1)
			// The question starts at byte 12: a zero-terminated name, then a 2-byte type and class.
			end := 12
			for end < n && buf[end] != 0 {
				end += int(buf[end]) + 1
			}
			end += 5
			if end > n {
				continue
			}
			isA := binary.BigEndian.Uint16(buf[end-4:]) == 1
			reply := append([]byte{}, buf[:end]...)
			copy(reply[2:], []byte{0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}) // response, one question
			if isA {
				reply[7] = 1 // one answer: name pointer, type A, class IN, TTL 0, 4 bytes
				addr := d.ip.Load().(netip.Addr).As4()
				reply = append(append(reply, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4), addr[:]...)
			}
			_, _ = conn.WriteTo(reply, from)
		}
	}()
	return d
}
