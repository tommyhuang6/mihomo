package mpquic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// One stable tunnel listener, but a separate outward UDP socket per local
// source. Never let a packet on an obsolete mapping revive it. Keeping old
// sockets open prevents ICMP shortcuts and accidental server-side port reuse.
type handoverNAT struct {
	addr              string
	latest            atomic.Pointer[handoverBinding]
	rejectNew         atomic.Bool
	rejected, dropped atomic.Uint64
}

type handoverBinding struct {
	epoch uint32
	out   *net.UDPConn
}

func newHandoverNAT(t *testing.T, dst net.Addr, epoch *atomic.Uint32) *handoverNAT {
	t.Helper()
	in, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	nat := &handoverNAT{addr: in.LocalAddr().String()}
	var workers sync.WaitGroup
	workers.Go(func() {
		bindings := make(map[netip.AddrPort]*handoverBinding)
		defer func() {
			for _, b := range bindings {
				b.out.Close()
			}
		}()
		var buf [65535]byte
		for {
			n, src, err := in.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			b := bindings[src]
			if b == nil {
				if nat.rejectNew.Load() {
					nat.rejected.Add(1)
					continue
				}
				out, err := net.DialUDP("udp4", nil, dst.(*net.UDPAddr))
				if err != nil {
					t.Errorf("open NAT mapping: %v", err)
					return
				}
				b = &handoverBinding{epoch.Load(), out}
				bindings[src] = b
				nat.latest.Store(b)
				workers.Go(func() {
					var reply [65535]byte
					for {
						size, err := out.Read(reply[:])
						if err != nil {
							return
						}
						if b.epoch != epoch.Load() {
							if size > 500 {
								nat.dropped.Add(uint64(size))
							}
							continue
						}
						if _, err = in.WriteToUDPAddrPort(reply[:size], src); err != nil {
							return
						}
					}
				})
			}
			if b.epoch == epoch.Load() {
				b.out.Write(buf[:n])
			}
		}
	})
	t.Cleanup(func() { in.Close(); workers.Wait() })
	return nat
}

func TestMultipathNetworkHandover(t *testing.T) {
	t.Run("direct", func(t *testing.T) { runHandover(t, false, false, false) })
	t.Run("fallback", func(t *testing.T) { runHandover(t, true, false, false) })
	t.Run("offline", func(t *testing.T) { runHandover(t, true, false, true) })
	t.Run("slow-primary", func(t *testing.T) { runHandover(t, true, true, false) })
}

func TestMultipathHandoverProbeFailure(t *testing.T) {
	runHandover(t, false, true, false)
}

func runHandover(t *testing.T, backup, failedProbe, outage bool) {
	slowPrimary := backup && failedProbe
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	sid, roots := localIdentity(t, x509.ExtKeyUsageServerAuth)
	cid, clients := localIdentity(t, x509.ExtKeyUsageClientAuth)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{sid}, NextProtos: []string{ALPN},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients,
	}, (ServerOptions{Handover: true}).config())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var epoch atomic.Uint32
	direct := newHandoverNAT(t, ln.Addr(), &epoch)
	links := []*handoverNAT{direct}
	var second string
	if backup {
		relay := newHandoverNAT(t, ln.Addr(), &epoch)
		links = append(links, relay)
		second = relay.addr
	}
	if outage || slowPrimary {
		ctx = WithGroupPolicy(ctx, func() (int, bool) { return 1, false })
		defer NotifyUnderlay(true)
	}
	client, err := DialPaths(WithFallback(ctx), &tls.Config{
		Certificates: []tls.Certificate{cid}, NextProtos: []string{ALPN},
		RootCAs: roots, ServerName: "mp.test",
	}, direct.addr, second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer server.CloseWithError(0, "")

	wait := func(what string, ready func() bool) {
		t.Helper()
		for !ready() {
			select {
			case <-ctx.Done():
				t.Fatalf("%s: epoch=%d client=%+v server=%+v", what, epoch.Load(), client.Paths(), server.Paths())
			case <-client.Context().Done():
				t.Fatalf("%s: client closed: %v", what, context.Cause(client.Context()))
			case <-server.Context().Done():
				t.Fatalf("%s: server closed: %v", what, context.Cause(server.Context()))
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	// Require each peer to report the same fresh active paths, not merely a
	// changed route preference. A spare must still be a backup at the server.
	settled := func() bool {
		active := map[quic.PathID]bool{}
		for _, p := range client.Paths() {
			if p.State == quic.PathStateActive {
				active[p.ID] = true
			}
		}
		if len(active) != len(links) {
			return false
		}
		paths := server.Paths()
		for i, r := range links {
			b := r.latest.Load()
			if b == nil || b.epoch != epoch.Load() {
				return false
			}
			found := false
			for _, p := range paths {
				if active[p.ID] && p.State == quic.PathStateActive &&
					p.RemoteAddr.String() == b.out.LocalAddr().String() &&
					(p.PeerStatus == quic.PathStatusBackup) == (i > 0) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	}
	wait("establish", settled)

	// Only one stream is ever opened, in the same direction as a real proxy request.
	r, err := client.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r.SetDeadline(deadline)
	if _, err = r.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	w, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	w.SetDeadline(deadline)
	var marker [1]byte
	if _, err = io.ReadFull(w, marker[:]); err != nil || marker[0] != 42 || r.StreamID() != w.StreamID() {
		t.Fatalf("request: %v", err)
	}

	for step := 0; step <= 3; step++ {
		if failedProbe && step > 1 {
			break
		}
		body := make([]byte, 64<<10)
		rand.Read(body)
		start := time.Now()
		oldDrops := direct.dropped.Load()
		if step > 0 {
			if failedProbe && !slowPrimary {
				direct.rejectNew.Store(true)
				NotifyNetworkChange()
				wait("failed probe not attempted", func() bool { return direct.rejected.Load() > 0 })
				// Wait until the first validation actually fails, not just its first packet.
				wait("failed probe not abandoned", func() bool {
					for _, p := range client.Paths() {
						if p.ID == 1 && p.State != quic.PathStateAbandoned {
							return false
						}
					}
					return true
				})
				if !settled() {
					t.Fatal("a failed validation displaced the working path")
				}
			} else {
				if slowPrimary {
					// Neither old mapping survives. Only the new relay can
					// validate, while the preferred route silently drops probes.
					direct.rejectNew.Store(true)
				}
				if outage && step == 1 {
					NotifyUnderlay(false)
				}
				epoch.Add(1) // simultaneously blackhole direct and backup, in both directions
			}
		}
		sent := make(chan error, 1)
		go func() { _, err := w.Write(body); sent <- err }()
		if step > 0 && (!failedProbe || slowPrimary) {
			wait("no actual loss before notification", func() bool { return direct.dropped.Load() > oldDrops })
			if outage && step == 1 {
				// Both local interfaces disappear for longer than the QUIC failure floor.
				time.Sleep(750 * time.Millisecond)
				for _, link := range links {
					if b := link.latest.Load(); b == nil || b.epoch == epoch.Load() {
						t.Fatal("rebound while offline")
					}
				}
			}
			notified := time.Now()
			NotifyNetworkChange()
			if slowPrimary {
				wait("backup probe not sent", func() bool {
					b := links[1].latest.Load()
					return b != nil && b.epoch == epoch.Load()
				})
				delay := time.Since(notified)
				if direct.rejected.Load() == 0 || delay > 480*time.Millisecond {
					t.Fatalf("backup waited behind unresponsive primary: delay=%v rejected=%d", delay, direct.rejected.Load())
				}
				t.Logf("first backup probe after notification: %v", delay)
			}
		}
		got := make([]byte, len(body))
		if _, err = io.ReadFull(r, got); err != nil || !bytes.Equal(got, body) {
			t.Fatalf("download step %d: %v", step, err)
		}
		if err = <-sent; err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		if slowPrimary && step > 0 {
			if elapsed > 2*time.Second {
				t.Fatalf("same-stream recovery too slow: %v", elapsed)
			}
			// The entire download succeeded with direct still blocked.
			// Restore it and interrupt any pending retry on the old network.
			direct.rejectNew.Store(false)
			NotifyNetworkChange()
		}
		wait("path replacement", settled)
		if _, err = r.Write([]byte{byte(step)}); err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadFull(w, marker[:]); err != nil || marker[0] != byte(step) {
			t.Fatalf("upload step %d: %v", step, err)
		}
		t.Logf("stream=%d epoch=%d bytes=%d blocked=%d download=%v", r.StreamID(), epoch.Load(), len(got), direct.dropped.Load()-oldDrops, elapsed)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := r.Read(marker[:]); n != 0 || err != io.EOF {
		t.Fatalf("invalid stream ending: %d, %v", n, err)
	}
	r.Close()
}
