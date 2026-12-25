package mpquic

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// The selector changes path roles, not the QUIC connection or the stream.
// Check the sender's view and wire bytes, not just the requested choice.
func TestManualSelectionKeepsStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	sid, sp := localIdentity(t, x509.ExtKeyUsageServerAuth)
	cid, cp := localIdentity(t, x509.ExtKeyUsageClientAuth)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{sid}, NextProtos: []string{ALPN},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cp,
	}, (ServerOptions{Handover: true}).config())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Direct, A, B and a manual-only tunnel.
	var links [4]*localRelay
	for i := range links {
		links[i] = loopbackRelay(t, ln.Addr())
	}
	var chain atomic.Int32
	chain.Store(1)
	var slow atomic.Bool
	selection := NewPathSelection(2)
	selection.AutoPreferRelay = func() bool { return slow.Load() }
	ctx = WithGroupPolicy(WithFallback(ctx), func() (int, bool) { return int(chain.Load()), false })
	client, err := DialCandidates(WithPathSelection(ctx, selection), &tls.Config{
		Certificates: []tls.Certificate{cid}, NextProtos: []string{ALPN},
		RootCAs: sp, ServerName: "mp.test",
	}, links[0].addr, []string{links[1].addr, links[2].addr, links[3].addr}, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer server.CloseWithError(0, "")
	w, err := server.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	w.SetDeadline(deadline)
	if _, err = w.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	r, err := client.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r.SetDeadline(deadline)
	var marker [1]byte
	if _, err = io.ReadFull(r, marker[:]); err != nil || marker[0] != 42 || r.StreamID() != w.StreamID() {
		t.Fatalf("invalid initial stream: %v", err)
	}

	wait := func(what string, ready func() bool) {
		t.Helper()
		for !ready() {
			select {
			case <-ctx.Done():
				t.Fatalf("%s: client=%+v server=%+v", what, client.Paths(), server.Paths())
			case <-client.Context().Done():
				t.Fatalf("%s: connection closed: %v", what, context.Cause(client.Context()))
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	role := func(index int, backup bool) bool {
		for _, p := range server.Paths() {
			if p.State != quic.PathStateActive || p.RemoteAddr.String() != links[index].addr ||
				(p.PeerStatus == quic.PathStatusBackup) != backup {
				continue
			}
			for _, q := range client.Paths() {
				if q.ID == p.ID && q.State == quic.PathStateActive && (q.Status == quic.PathStatusBackup) == backup {
					return true
				}
			}
		}
		return false
	}
	chunk := func(phase string, active, spare int) {
		t.Helper()
		wait(phase, func() bool {
			got, ok := ActiveCandidate(client)
			return ok && got == active && role(active, false) && role(spare, true)
		})
		var before [4]uint64
		for i, l := range links {
			before[i] = l.down.Load()
		}
		body := bytes.Repeat([]byte(phase), (96<<10)/len(phase))
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
		out := make([]byte, len(body))
		if _, err := io.ReadFull(r, out); err != nil || !bytes.Equal(body, out) {
			t.Fatalf("%s: stream corrupted: %v", phase, err)
		}
		for i, l := range links {
			n := l.down.Load() - before[i]
			if (i == active && n < uint64(len(body))) || (i != active && n > 4096) {
				t.Fatalf("%s: want path %d, path %d carried %d bytes", phase, active, i, n)
			}
		}
	}

	chunk("auto", 0, 1)
	// A group request may use another validated member until the new
	// URL-test winner is usable. An explicit node selection must not.
	links[2].blocked.Store(true)
	selection.Set(2)
	wait("pinned B", func() bool { return links[2].upDrop.Load() != 0 })
	chunk("keep direct until pinned B is ready", 0, 1)
	links[2].upDrop.Store(0)
	chain.Store(2)
	selection.Set(-2)
	wait("unreachable URL-test winner", func() bool { return links[2].upDrop.Load() != 0 })
	time.Sleep(120 * time.Millisecond)
	if got, ok := ActiveCandidate(client); !ok || got != 1 {
		t.Fatalf("validated spare A was not promoted: active=%d ok=%t", got, ok)
	}
	chunk("validated A until B ready", 1, 0)
	links[2].blocked.Store(false)
	chunk("winner B validated", 2, 0)
	chain.Store(1)
	selection.Set(-1)
	chunk("restore after group", 0, 1)
	links[2].upDrop.Store(0)
	slow.Store(true)
	chunk("slow direct, Auto uses A", 1, 0)
	selection.Set(0)
	chunk("manual direct despite delay", 0, 1)
	selection.Set(-1)
	chunk("Auto resumes A", 1, 0)
	slow.Store(false)
	chunk("Auto restores direct", 0, 1)
	selection.Set(1)
	chunk("manual A", 1, 0)
	// Simulate a cold relay whose first path validation expires. It must
	// be retried before the normal 15s failed-candidate backoff.
	links[2].blocked.Store(true)
	selection.Set(2)
	wait("cold start", func() bool { return links[2].upDrop.Load() != 0 })
	time.Sleep(720 * time.Millisecond)
	links[2].blocked.Store(false)
	start := time.Now()
	chunk("manual B", 2, 0)
	if elapsed := time.Since(start); elapsed > 6*time.Second {
		t.Fatalf("cold manual probe stalled: %v", elapsed)
	}
	if links[3].up.Load() != 0 {
		t.Fatal("manual-only tunnel probed before selection")
	}
	links[3].blocked.Store(true)
	selection.Set(3)
	wait("blackholed candidate", func() bool { return links[3].upDrop.Load() != 0 })
	chunk("retain B", 2, 0)
	selection.Set(-2)
	chunk("chain A", 1, 0)
	chain.Store(2)
	chunk("chain B", 2, 0)
	selection.Set(0)
	chunk("direct", 0, 2)
	selection.Set(-1)
	chunk("restore Auto", 0, 2)

	links[3].blocked.Store(false)
	selection.Set(3)
	chunk("manual only", 3, 0)
	slow.Store(true)
	selection.Set(1)
	selection.Set(2)
	selection.Set(-1)
	chunk("last choice wins, Auto uses B", 2, 0)
	slow.Store(false)
	chunk("direct recovers", 0, 2)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := r.Read(marker[:]); n != 0 || err != io.EOF {
		t.Fatalf("wrong stream ending: %d, %v", n, err)
	}
}

func TestManualOnlyRelayScope(t *testing.T) {
	const direct = "127.0.0.1:1000"
	group := make([]string, 16)
	for i := range group {
		group[i] = "127.0.0.1:" + strconv.Itoa(1001+i)
	}
	if ValidateRelays(direct, group) == nil || ValidateSelectionRelays(direct, group, 14) == nil {
		t.Fatal("extra relay must be a single explicit opt-in")
	}
	m, err := newSelectedRotation(direct, group, 0, 0, NewPathSelection(15))
	if err != nil {
		t.Fatal(err)
	}
	m.fallback = true
	m.policy = func() (int, bool) { return 16, true } // outside the automatic pool
	m.selection.Set(16)
	now := time.Now()
	if m.dialOrder()[0] != 16 || m.nextRelay(now, m.preference(), false, false) != 16 {
		t.Fatal("explicit relay not honored")
	}
	m.selection.Set(-1)
	if order := m.dialOrder(); order[0] != 0 || len(order) != 16 || slices.Contains(order, 16) {
		t.Fatalf("manual relay leaked into automatic dial order: %v", order)
	}
	m.policy = func() (int, bool) { return 2, false }
	m.selection.AutoPreferRelay = func() bool { return true }
	if order := m.dialOrder(); order[0] != 2 || order[1] != 0 || slices.Contains(order, 16) {
		t.Fatalf("slow direct should prefer the automatic winner only: %v", order)
	}
	m.selection.Set(0)
	if order := m.dialOrder(); order[0] != 0 {
		t.Fatalf("delay overrode explicit direct: %v", order)
	}
	m.selection.Set(-1)
	m.selection.AutoPreferRelay = nil
	m.current, m.choice = 16, 1
	m.retries[1].until = now.Add(time.Minute)
	if i := m.nextRelay(now, m.preference(), false, false); i < 2 || i > 15 {
		t.Fatalf("manual-only spare retained after Auto: %d", i)
	}
	m.selection.Set(-2)
	if got := m.nextRelay(now, m.preference(), false, false); got < 2 || got > 15 {
		t.Fatalf("manual-only spare retained after group request: %d", got)
	}
	m.selection.Set(-1)
	for range 32 {
		if got := m.nextRelay(now, m.preference(), true, false); got < 1 || got > 15 {
			t.Fatalf("invalid automatic rescue relay: %d", got)
		}
	}
}
