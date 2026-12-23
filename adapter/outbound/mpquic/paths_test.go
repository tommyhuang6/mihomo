package mpquic

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

func TestLocalRelayOnly(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "0.0.0.0:1212", "203.0.113.5:3211", "127.0.0.1"} {
		if _, err := relayAddress(addr); err == nil {
			t.Fatalf("unexpectedly accepted %s", addr)
		}
	}
}

// Relay B can send and receive as logical peer A, but packets from another
// local socket must never be delivered as if they came from the relay.
func TestRelayPeerRemap(t *testing.T) {
	open := func() *net.UDPConn {
		s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		s.SetDeadline(time.Now().Add(2 * time.Second))
		return s
	}
	a, b := open(), open()
	r := &relayConn{PacketConn: open(), target: b.LocalAddr().(*net.UDPAddr), peer: a.LocalAddr().(*net.UDPAddr)}
	if _, err := r.WriteTo([]byte("hello"), a.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	n, src, err := b.ReadFrom(buf[:])
	if err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("unexpected relay payload: %q err=%v", buf[:n], err)
	}
	if _, err := a.WriteTo([]byte("wrong peer"), src); err != nil {
		t.Fatal(err)
	}
	if _, err := b.WriteTo([]byte("ok"), src); err != nil {
		t.Fatal(err)
	}
	n, from, err := r.ReadFrom(buf[:])
	if err != nil || string(buf[:n]) != "ok" || from.String() != a.LocalAddr().String() {
		t.Fatalf("unexpected reply: %q from %v err=%v", buf[:n], from, err)
	}
	if r.tx.Load() != 5 || r.rx.Load() != 2 {
		t.Fatal("unexpected wire byte count")
	}
}

func TestPathConfig(t *testing.T) {
	conf := Config()
	if !conf.EnableDatagrams || conf.MaxPaths < 2 || conf.MultipathControllerFactory == nil {
		t.Fatal("multipath not enabled")
	}
}

func TestRelayRotationKeepsStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	sid, roots := localIdentity(t, x509.ExtKeyUsageServerAuth)
	cid, clients := localIdentity(t, x509.ExtKeyUsageClientAuth)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{sid}, NextProtos: []string{ALPN},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients,
	}, Config())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	direct := loopbackRelay(t, ln.Addr())
	a, b := loopbackRelay(t, ln.Addr()), loopbackRelay(t, ln.Addr())
	group := []string{a.addr, b.addr}
	client, err := DialCandidates(ctx, &tls.Config{
		Certificates: []tls.Certificate{cid}, NextProtos: []string{ALPN},
		RootCAs: roots, ServerName: "mp.test",
	}, direct.addr, group, 25*time.Millisecond, 3*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer server.CloseWithError(0, "")
	if !slices.Equal(RelayCandidates(client), group) {
		t.Fatalf("wrong candidate list: %v", RelayCandidates(client))
	}
	if PreferRelay(client, direct.addr) == nil {
		t.Fatal("primary relay must not be selectable as a secondary")
	}

	// Match the path observed at the peer, not just the requested preference.
	wait := func(want, preference string, rotating bool) {
		t.Helper()
		for {
			primary, secondary, preferred := RelayStatus(client)
			paths := client.Paths()
			active := 0
			for _, p := range paths {
				if p.State == quic.PathStateActive {
					active++
				}
			}
			if rotating && active < 2 {
				t.Fatalf("lost a path before validation: %+v", paths)
			}
			if primary == direct.addr && secondary == want && preferred == preference &&
				active == 2 && bothActive(server) {
				for _, p := range server.Paths() {
					if p.State == quic.PathStateActive && p.RemoteAddr.String() == want {
						return
					}
				}
			}
			select {
			case <-ctx.Done():
				t.Fatalf("want %q, got (%q, %q, %q), client=%+v, server=%+v",
					want, primary, secondary, preferred, paths, server.Paths())
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	wait(a.addr, "", false)
	w, err := server.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	deadline, _ := ctx.Deadline()
	w.SetWriteDeadline(deadline)
	if _, err := w.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	r, err := client.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r.SetReadDeadline(deadline)
	// Reuse the original QUIC stream across both handoffs.
	var got [1]byte
	for i, relay := range []string{a.addr, b.addr, a.addr} {
		if i != 0 {
			if err := PreferRelay(client, relay); err != nil {
				t.Fatal(err)
			}
			wait(relay, relay, true)
			if _, err := w.Write([]byte{byte(i)}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := io.ReadFull(r, got[:]); err != nil || got[0] != byte(i) {
			t.Fatalf("stream lost at step %d: %v, %v", i, got, err)
		}
	}
	if err := PreferRelay(client, ""); err != nil {
		t.Fatal(err)
	}
	wait(a.addr, "", true)
}
