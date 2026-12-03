package main

import "testing"

// What runs once per tunnel must not run again when the same tunnel's
// exit address is found late: the tunnel-up listener hears both.
func TestOncePerTunnel(t *testing.T) {
	st := NewStateTracker("expressvpn")
	runs := 0
	once := oncePerTunnel(st.TunnelUpCount, func() { runs++ })
	heard := 0
	st.SetTunnelUpListener(func(string) { heard++; once() })

	st.RecordTunnelUp("Switzerland", "")
	if runs != 1 {
		t.Fatalf("ran %d times after the first tunnel, want 1", runs)
	}
	if _, ok := st.BackfillExitIP(st.TunnelUpCount(), "1.1.1.1", true); !ok {
		t.Fatal("the late exit address was not recorded")
	}
	if heard != 2 {
		t.Fatalf("listener heard %d calls, want 2 (tunnel up, then its exit)", heard)
	}
	if runs != 1 {
		t.Fatalf("ran %d times after the same tunnel's exit was found, want 1", runs)
	}
	st.RecordTunnelUp("Norway", "2.2.2.2")
	if runs != 2 {
		t.Fatalf("ran %d times after the second tunnel, want 2", runs)
	}
	once()
	if runs != 2 {
		t.Fatalf("ran %d times on a repeated call, want 2", runs)
	}
}
