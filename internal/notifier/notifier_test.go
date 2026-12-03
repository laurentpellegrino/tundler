package notifier

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// received collects the event bodies a test sink gets.
type received struct {
	mu     sync.Mutex
	events []map[string]any
}

func (r *received) handler(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	var event map[string]any
	_ = json.Unmarshal(body, &event)
	r.mu.Lock()
	r.events = append(r.events, event)
	r.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func TestEmitSendsTheSecondSourceAsAnEventOfItsOwn(t *testing.T) {
	var got received
	srv := httptest.NewServer(http.HandlerFunc(got.handler))
	defer srv.Close()

	main := map[string]any{"provider_id": "test", "exit_ip": "203.0.113.7", "pod": "pod-0"}
	second := map[string]any{"provider_id": "test", "exit_ip": "2001:db8::5", "pod": "pod-0"}
	mainOK, secondOK := true, true
	n := &Notifier{
		sinks:    []Sink{{URL: srv.URL, Fields: []string{"type", "exit_ip", "timestamp"}}},
		hc:       srv.Client(),
		snapshot: func() (map[string]any, bool) { return main, mainOK },
	}
	n.Also(func() (map[string]any, bool) { return second, secondOK })

	n.emit(context.Background(), "heartbeat")
	if len(got.events) != 2 {
		t.Fatalf("%d events; want the main one and the second", len(got.events))
	}
	for i, want := range []string{"203.0.113.7", "2001:db8::5"} {
		e := got.events[i]
		if e["exit_ip"] != want || e["type"] != "heartbeat" || e["timestamp"] == nil {
			t.Errorf("event %d = %v; want exit_ip %s, type heartbeat and a timestamp", i, e, want)
		}
		if _, has := e["pod"]; has {
			t.Errorf("event %d carries a field the sink did not ask for: %v", i, e)
		}
	}

	// Nothing more to say: the main event alone.
	got.events = nil
	secondOK = false
	n.emit(context.Background(), "heartbeat")
	if len(got.events) != 1 || got.events[0]["exit_ip"] != "203.0.113.7" {
		t.Errorf("events = %v; want the main one alone", got.events)
	}

	// The main source has nothing to send: the second is not asked.
	got.events = nil
	mainOK, secondOK = false, true
	n.emit(context.Background(), "heartbeat")
	if len(got.events) != 0 {
		t.Errorf("events = %v; want none", got.events)
	}
}

func TestReportSendsAnEventThatIsNotThePodsOwn(t *testing.T) {
	var got received
	srv := httptest.NewServer(http.HandlerFunc(got.handler))
	defer srv.Close()

	n := &Notifier{
		sinks:    []Sink{{URL: srv.URL, Fields: []string{"type", "exit_ip", "location", "timestamp"}}},
		hc:       srv.Client(),
		snapshot: func() (map[string]any, bool) { return nil, false },
	}
	n.Report(context.Background(), "tunnel_up", map[string]any{"exit_ip": "203.0.113.50", "location": "bb-away", "pod": "pod-0"})

	if len(got.events) != 1 {
		t.Fatalf("%d events; want the reported one", len(got.events))
	}
	e := got.events[0]
	if e["exit_ip"] != "203.0.113.50" || e["location"] != "bb-away" || e["type"] != "tunnel_up" || e["timestamp"] == nil {
		t.Errorf("event = %v", e)
	}
	if _, has := e["pod"]; has {
		t.Errorf("the event carries a field the sink did not ask for: %v", e)
	}
}
