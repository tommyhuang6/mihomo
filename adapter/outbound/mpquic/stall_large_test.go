//go:build with_mpbbr

package mpquic

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// Silently drop only large downloads on the preferred relay. Small
// ack-eliciting datagrams and all return traffic continue to pass.
type largeDropConn struct {
	net.PacketConn
	relay                    string
	armed                    atomic.Bool
	dropped, passed, rescued atomic.Uint64
}

func (c *largeDropConn) WriteTo(p []byte, to net.Addr) (int, error) {
	if c.armed.Load() {
		if to.String() == c.relay {
			if len(p) > 800 {
				c.dropped.Add(1)
				return len(p), nil
			}
			c.passed.Add(1)
		} else if len(p) > 800 {
			c.rescued.Add(1)
		}
	}
	return c.PacketConn.WriteTo(p, to)
}

func TestAutoRelayLargePacketLoss(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	direct, relay := loopbackRelay(t, pc.LocalAddr()), loopbackRelay(t, pc.LocalAddr())
	link := &largeDropConn{PacketConn: pc, relay: relay.addr}
	sid, sp := localIdentity(t, x509.ExtKeyUsageServerAuth)
	cid, cp := localIdentity(t, x509.ExtKeyUsageClientAuth)
	ln, err := quic.Listen(link, &tls.Config{
		Certificates: []tls.Certificate{sid}, NextProtos: []string{ALPN},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cp,
	}, (ServerOptions{Handover: true}).config())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sel := NewPathSelection(1)
	sel.AutoPreferRelay = func() bool { return true }
	ctx = WithGroupPolicy(WithFallback(ctx), func() (int, bool) { return 1, false })
	client, err := DialPaths(WithPathSelection(ctx, sel), &tls.Config{
		Certificates: []tls.Certificate{cid}, NextProtos: []string{ALPN},
		RootCAs: sp, ServerName: "mp.test",
	}, direct.addr, relay.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer server.CloseWithError(0, "")
	for !bothActive(client) || !bothActive(server) {
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		time.Sleep(5 * time.Millisecond)
	}
	w, err := server.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	r, err := client.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r.SetReadDeadline(time.Now().Add(3 * time.Second))
	var marker [1]byte
	if _, err = io.ReadFull(r, marker[:]); err != nil || marker[0] != 42 || r.StreamID() != w.StreamID() {
		t.Fatalf("initial stream: %v", err)
	}

	body := bytes.Repeat([]byte("abcdefgh"), 128)
	start := time.Now()
	link.armed.Store(true)
	if _, err = w.Write(body); err != nil {
		t.Fatal(err)
	}
	go func() {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-server.Context().Done():
				return
			case <-tick.C:
				if server.SendDatagram([]byte{1}) != nil {
					return
				}
			}
		}
	}()
	got := make([]byte, len(body))
	_, err = io.ReadFull(r, got)
	elapsed := time.Since(start)
	t.Logf("delivery=%v dropped=%d small=%d rescued=%d", elapsed, link.dropped.Load(), link.passed.Load(), link.rescued.Load())
	if err != nil || !bytes.Equal(got, body) || elapsed > 2*time.Second {
		t.Fatalf("same-stream repair: %v", err)
	}
	if link.dropped.Load() < 2 || link.passed.Load() < 5 || link.rescued.Load() == 0 {
		t.Fatal("missing repeated loss, small packet progress, or direct repair")
	}
}
