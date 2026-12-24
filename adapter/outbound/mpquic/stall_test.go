//go:build with_mpbbr

package mpquic

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

type queuedLink struct {
	addr string
	data atomic.Uint64 // wire bytes in the tested direction, excluding small ACKs
}

const relayRecovery = 7 * time.Second

// Queue data in order. Never discard packets or block the
// reverse direction: ACKs for the previous burst can still reach the sender.
func queuedRelay(t *testing.T, server net.Addr, upload bool, start *atomic.Pointer[time.Time]) *queuedLink {
	t.Helper()
	dst := server.(*net.UDPAddr).AddrPort()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	r := &queuedLink{addr: pc.LocalAddr().String()}
	type packet struct {
		due  time.Time
		addr netip.AddrPort
		data []byte
	}
	queue := make(chan packet, 1024)
	stop, done := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		close(stop)
		pc.Close()
		<-done
	})
	go func() {
		defer close(queue)
		var client netip.AddrPort
		var buf [65535]byte
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			to := client
			if from != dst {
				if !client.IsValid() {
					client = from
				}
				if from != client {
					continue
				}
				to = dst
			}
			if !to.IsValid() {
				continue
			}
			if (to == dst) != upload {
				pc.WriteToUDPAddrPort(buf[:n], to)
				continue
			}
			now := time.Now()
			var lag time.Duration
			if epoch := start.Load(); epoch != nil {
				switch age := now.Sub(*epoch); {
				case age < time.Second:
					lag = 140 * time.Millisecond
				case age < 2200*time.Millisecond:
					lag = 340 * time.Millisecond
				case age < 4200*time.Millisecond:
					lag = 680 * time.Millisecond
				case age < relayRecovery:
					// Restore service at a fixed instant: flush the backlog
					// in FIFO order before forwarding fresh traffic.
					lag = min(2300*time.Millisecond, relayRecovery-age)
				}
			}
			select {
			case queue <- packet{now.Add(lag), to, bytes.Clone(buf[:n])}:
			case <-stop:
				return
			}
		}
	}()
	go func() {
		defer close(done)
		for p := range queue {
			if d := time.Until(p.due); d > 0 {
				select {
				case <-time.After(d):
				case <-stop:
					return
				}
			}
			if n, err := pc.WriteToUDPAddrPort(p.data, p.addr); err == nil && n >= 320 {
				r.data.Add(uint64(n))
			}
		}
	}()
	return r
}

func TestAutoSlowRelayDelivery(t *testing.T) {
	testAutoSlowRelay(t, false)
}

func TestAutoSlowRelayUpload(t *testing.T) {
	testAutoSlowRelay(t, true)
}

// A successful Auto switch and an intact stream do not imply smooth delivery.
// Keep the direct link usable and the HTTP preference fixed on the relay.
func testAutoSlowRelay(t *testing.T, upload bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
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
	var start atomic.Pointer[time.Time]
	direct := queuedRelay(t, ln.Addr(), upload, new(atomic.Pointer[time.Time]))
	relay := queuedRelay(t, ln.Addr(), upload, &start)
	var slowDirect atomic.Bool
	selection := NewPathSelection(1)
	selection.AutoPreferRelay = slowDirect.Load
	ctx = WithGroupPolicy(WithFallback(ctx), func() (int, bool) { return 1, false })
	client, err := DialCandidates(WithPathSelection(ctx, selection), &tls.Config{
		Certificates: []tls.Certificate{cid}, NextProtos: []string{ALPN},
		RootCAs: sp, ServerName: "mp.test",
	}, direct.addr, []string{relay.addr}, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer server.CloseWithError(0, "")
	sender, receiver := server, client
	if upload {
		sender, receiver = client, server
	}
	w, err := sender.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	w.SetWriteDeadline(deadline)

	// Do not pace the sender with reads: a blocked reader must not hide a
	// growing queue. Each record has a unique expected payload.
	const count, size = 360, 320
	record := func(i int) []byte { return bytes.Repeat([]byte{byte(i), byte(i >> 8)}, size/2) }
	sent := make(chan error, 1)
	go func() {
		tick := time.NewTicker(35 * time.Millisecond)
		defer tick.Stop()
		for i := 0; i < count; i++ {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			if _, err := w.Write(record(i)); err != nil {
				sent <- err
				return
			}
		}
		sent <- w.Close()
	}()
	r, err := receiver.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r.SetReadDeadline(deadline)
	if r.StreamID() != w.StreamID() {
		t.Fatal("stream changed")
	}
	ready := func(primary int) bool {
		active, ok := ActiveCandidate(client)
		if !ok || active != primary || !bothActive(client) || !bothActive(server) {
			return false
		}
		var roles int
		for _, p := range server.Paths() {
			if p.State != quic.PathStateActive {
				continue
			}
			for i, link := range []*queuedLink{direct, relay} {
				if p.RemoteAddr.String() == link.addr && (p.PeerStatus == quic.PathStatusBackup) == (i != primary) {
					roles |= 1 << i
				}
			}
		}
		return roles == 3
	}
	var last time.Time
	var worst time.Duration
	var at int
	var base, relayBase, directBytes, tailBase uint64
	var buf [size]byte
	for i := 0; i < count; i++ {
		if _, err := io.ReadFull(r, buf[:]); err != nil || !bytes.Equal(buf[:], record(i)) {
			t.Fatalf("record %d corrupted or interrupted: %v", i, err)
		}
		now := time.Now()
		if !last.IsZero() && now.Sub(last) > worst {
			worst, at = now.Sub(last), i
		}
		last = now
		if epoch := start.Load(); epoch != nil {
			if now.Sub(*epoch) < relayRecovery {
				directBytes = direct.data.Load() - base
			}
			// Only count the final 30 records: old packets released from
			// the queue at recovery must not masquerade as fresh traffic.
			if i == count-31 {
				tailBase = relay.data.Load()
			}
			continue
		}
		if !slowDirect.Load() {
			if i >= 4 && ready(0) {
				relayBase = relay.data.Load()
				slowDirect.Store(true)
			}
		} else if ready(1) && relay.data.Load()-relayBase >= 3*size {
			base = direct.data.Load()
			start.Store(&now)
			t.Logf("Auto promoted validated relay at record %d", i)
		}
		if i >= 70 && start.Load() == nil {
			t.Fatalf("Auto did not promote relay: client=%+v server=%+v", client.Paths(), server.Paths())
		}
	}
	if _, err := io.ReadFull(r, buf[:1]); err != io.EOF {
		t.Fatalf("expected clean EOF: %v", err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	tail := relay.data.Load() - tailBase
	t.Logf("one stream: records=%d worst gap=%v at record %d; direct during shaping=%d B, recovered relay tail=%d B",
		count, worst, at, directBytes, tail)
	if worst >= 1200*time.Millisecond {
		t.Errorf("stream stalled for %v despite healthy direct backup", worst)
	}
	if directBytes < 16*size || tail < 20*size {
		t.Errorf("insufficient failover or recovery traffic: direct=%d B, relay tail=%d B", directBytes, tail)
	}
}
