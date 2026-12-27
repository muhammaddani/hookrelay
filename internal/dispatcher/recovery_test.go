package dispatcher_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/muhammaddani/hookrelay/internal/dispatcher"
	"github.com/muhammaddani/hookrelay/internal/store"
)

func openWithDeliveries(t *testing.T, url string, n int) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "relay.db"), make([]byte, store.KeySize))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.CreateEndpoint(store.Endpoint{TenantID: "acme", URL: url, EventTypes: []string{"a.b"}}); err != nil {
		t.Fatal(err)
	}
	for range n {
		if _, _, _, err := st.IngestEvent(store.Event{TenantID: "acme", EventType: "a.b", Payload: "{}"}); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func count(t *testing.T, st *store.Store, status store.DeliveryStatus) int {
	t.Helper()
	list, err := st.ListDeliveries("", string(status), 100)
	if err != nil {
		t.Fatal(err)
	}
	return len(list)
}

func start(t *testing.T, st *store.Store, cfg dispatcher.Config) (stop func()) {
	t.Helper()
	cfg.AllowPrivate, cfg.PollInterval = true, 10*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		dispatcher.New(st, cfg, nil).Run(ctx)
	}()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return stop
}

func TestDeliveryAbandonedByCrashedProcessIsDelivered(t *testing.T) {
	var hits atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer receiver.Close()
	st := openWithDeliveries(t, receiver.URL, 1)

	// A process claims the delivery and dies before attempting it.
	const lease = 500 * time.Millisecond
	if claimed, err := st.ClaimDueDeliveries(time.Now(), 1, lease); err != nil || len(claimed) != 1 {
		t.Fatalf("claim: %d, %v", len(claimed), err)
	}
	start(t, st, dispatcher.Config{Workers: 2})

	time.Sleep(lease / 4)
	if hits.Load() != 0 {
		t.Fatal("delivery attempted while another claim still held it")
	}
	waitFor(t, "recovered delivery", func() bool { return count(t, st, store.StatusDelivered) == 1 })
	if hits.Load() != 1 {
		t.Fatalf("receiver hit %d times, want 1", hits.Load())
	}
}

func TestDeliverOneSkipsLostClaim(t *testing.T) {
	var hits atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer receiver.Close()
	st := openWithDeliveries(t, receiver.URL, 1)

	stale, err := st.ClaimDueDeliveries(time.Now(), 1, time.Minute)
	if err != nil || len(stale) != 1 {
		t.Fatalf("claim: %d, %v", len(stale), err)
	}
	if _, err := st.ClaimDueDeliveries(time.Now().Add(2*time.Minute), 1, time.Minute); err != nil {
		t.Fatal(err)
	}
	dispatcher.New(st, dispatcher.Config{AllowPrivate: true}, nil).DeliverOne(context.Background(), stale[0])
	if hits.Load() != 0 {
		t.Fatal("attempted a delivery whose claim was taken over")
	}
}

func TestShutdownFinishesInFlightAndReleasesTheRest(t *testing.T) {
	arrived, release := make(chan struct{}, 10), make(chan struct{})
	receiver := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		arrived <- struct{}{}
		<-release
	}))
	defer receiver.Close()
	st := openWithDeliveries(t, receiver.URL, 5)
	stop := start(t, st, dispatcher.Config{Workers: 2})

	<-arrived
	<-arrived
	// The next batch is claimed and waiting for a free worker.
	waitFor(t, "second batch", func() bool { return count(t, st, store.StatusInFlight) == 4 })

	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	waitFor(t, "release of unattempted deliveries", func() bool { return count(t, st, store.StatusPending) == 3 })
	select {
	case <-stopped:
		t.Fatal("Run returned before in-flight attempts finished")
	default:
	}
	close(release)
	<-stopped

	if got := count(t, st, store.StatusDelivered); got != 2 {
		t.Errorf("delivered %d, want 2", got)
	}
	if got := count(t, st, store.StatusInFlight); got != 0 {
		t.Errorf("%d deliveries left IN_FLIGHT", got)
	}
}

// A webhook without a valid signature would teach receivers to accept forgeries.
func TestUnreadableSecretIsNeverSentUnsigned(t *testing.T) {
	var hits atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer receiver.Close()
	st := openWithDeliveries(t, receiver.URL, 2)
	claimed, err := st.ClaimDueDeliveries(time.Now().Add(time.Second), 10, time.Minute)
	if err != nil || len(claimed) != 2 {
		t.Fatalf("claimed %d, %v", len(claimed), err)
	}
	claimed[0].SecretErr = errors.New("damaged")
	claimed[1].EndpointSecret = ""
	disp := dispatcher.New(st, dispatcher.Config{AllowPrivate: true}, nil)
	for _, d := range claimed {
		disp.DeliverOne(context.Background(), d)
	}
	if hits.Load() != 0 || count(t, st, store.StatusDeadLetter) != 2 || disp.Counters.DeadLettered.Load() != 2 {
		t.Errorf("sent %d, dead-lettered %d", hits.Load(), count(t, st, store.StatusDeadLetter))
	}
}
