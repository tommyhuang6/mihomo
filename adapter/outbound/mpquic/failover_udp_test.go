package mpquic

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// Pin only setup replies and the intentionally lost server datagram, so the
// route we cut really carried the flow. Recovery uses the untouched scheduler.
type udpWarmupController struct {
	*scheduler
	warm atomic.Bool
	path quic.PathID
}

func (w *udpWarmupController) SelectPath(ctx quic.PathSelectionContext) (quic.PathInfo, bool) {
	if w.warm.Load() {
		for _, p := range ctx.Paths {
			if p.ID == w.path {
				return p, true
			}
		}
	}
	return w.scheduler.SelectPath(ctx)
}

// No public UDP endpoint is contacted. Echo inside the authenticated peer to
// exercise the real DATAGRAM protocol and the client's existing PacketConn
// without relaxing the server's loopback destination restrictions.
func TestMultipathUDPFailover(t *testing.T) {
	for cut, name := range []string{"primary", "secondary"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			sid, sp := localIdentity(t, x509.ExtKeyUsageServerAuth)
			cid, cp := localIdentity(t, x509.ExtKeyUsageClientAuth)
			cfg := Config()
			cfg.MultipathControllerFactory = func() quic.MultipathController {
				return &udpWarmupController{scheduler: NewScheduler().(*scheduler)}
			}
			ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{sid}, NextProtos: []string{ALPN},
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cp,
			}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			a, b := loopbackRelay(t, ln.Addr()), loopbackRelay(t, ln.Addr())
			client, err := DialPaths(ctx, &tls.Config{
				Certificates: []tls.Certificate{cid}, NextProtos: []string{ALPN},
				RootCAs: sp, ServerName: "mp.test",
			}, a.addr, b.addr)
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
				select {
				case <-ctx.Done():
					t.Fatal("two validated paths required")
				case <-time.After(10 * time.Millisecond):
				}
			}
			cutRoute, survivor := a, b
			if cut == 1 {
				cutRoute, survivor = b, a
			}
			warm := server.MultipathController().(*udpWarmupController)
			for _, p := range server.Paths() {
				if p.RemoteAddr.String() == cutRoute.addr {
					warm.path = p.ID
					warm.warm.Store(true)
					break
				}
			}
			if !warm.warm.Load() {
				t.Fatal("did not locate the target relay")
			}
			pc, err := NewDatagramMux(client).Open()
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			flow := pc.(*packetFlow).id
			target := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 9900}
			var assembler Assembler
			var seq uint64
			exchange := func() bool {
				t.Helper()
				seq++
				body := make([]byte, 900)
				binary.BigEndian.PutUint64(body, seq)
				deadline := time.Now().Add(150 * time.Millisecond)
				if err := pc.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				if _, err := pc.WriteTo(body, target); err != nil {
					if errors.Is(err, os.ErrDeadlineExceeded) {
						return false
					}
					t.Fatal(err)
				}
				wait, done := context.WithDeadline(ctx, deadline)
				defer done()
				for {
					frame, err := server.ReceiveDatagram(wait)
					if errors.Is(err, context.DeadlineExceeded) {
						return false
					}
					if err != nil {
						t.Fatal(err)
					}
					id, dst, data, err := assembler.Push(frame)
					if err != nil || id != flow || dst != target.String() {
						t.Fatalf("UDP flow changed: id=%d dst=%s err=%v", id, dst, err)
					}
					if bytes.Equal(data, body) {
						break
					}
				}
				body[8] = 1 // Reply marker, distinct from request.
				if err := SendPacket(server, flow, target.String(), body); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 1024)
				for {
					n, from, err := pc.ReadFrom(buf)
					if errors.Is(err, os.ErrDeadlineExceeded) {
						return false
					}
					if err != nil || from.String() != target.String() {
						t.Fatalf("UDP reply source changed: %v, %v", from, err)
					}
					if bytes.Equal(buf[:n], body) {
						return true
					}
				}
			}
			before := cutRoute.down.Load()
			for {
				if exchange() && cutRoute.down.Load()-before >= 900 {
					break
				}
				if ctx.Err() != nil {
					t.Fatal("UDP flow not established before cut")
				}
			}
			cutRoute.blocked.Store(true)
			// Make sure there is a genuine DATAGRAM loss, not just a change
			// in scheduler preference. No stream, socket or flow is reopened.
			for cutRoute.dropped.Load() == 0 {
				if ctx.Err() != nil {
					t.Fatal("failed to inject a lost reply")
				}
				if err := SendPacket(server, flow, target.String(), make([]byte, 900)); err != nil {
					t.Fatal(err)
				}
				time.Sleep(10 * time.Millisecond)
			}
			warm.warm.Store(false)
			start := time.Now()
			up, down := survivor.up.Load(), survivor.down.Load()
			attempts := seq
			replies := 0
			for replies < 3 && time.Since(start) < 6*time.Second && ctx.Err() == nil {
				if exchange() {
					replies++
				}
			}
			t.Logf("flow=%d injectedLoss=%d attempts=%d freshReplies=%d elapsed=%v", flow,
				cutRoute.dropped.Load(), seq-attempts, replies, time.Since(start))
			if replies != 3 || survivor.up.Load() <= up || survivor.down.Load()-down < 3*900 {
				t.Fatal("no bidirectional recovery on the surviving route")
			}
		})
	}
}
