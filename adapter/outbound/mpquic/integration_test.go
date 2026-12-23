package mpquic

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// Use independent, ephemeral trust anchors, and require proof of both identities.
func localIdentity(t *testing.T, usage x509.ExtKeyUsage) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(int64(usage) + 1),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"mp.test"},
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool
}

type localRelay struct {
	addr    string
	blocked atomic.Bool
	dropped atomic.Uint64
	down    atomic.Uint64
	up      atomic.Uint64
	upDrop  atomic.Uint64
}

// Forward only to the in-process server or back to our first client. In
// blackhole mode leave the socket open, suppressing ICMP error shortcuts.
func loopbackRelay(t *testing.T, server net.Addr) *localRelay {
	t.Helper()
	dst := server.(*net.UDPAddr).AddrPort()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	r := &localRelay{addr: pc.LocalAddr().String()}
	done := make(chan struct{})
	t.Cleanup(func() {
		pc.Close()
		<-done
	})
	go func() {
		defer close(done)
		var client netip.AddrPort
		var b [65535]byte
		for {
			n, from, err := pc.ReadFromUDPAddrPort(b[:])
			if err != nil {
				return
			}
			if r.blocked.Load() {
				if from != dst {
					r.upDrop.Add(1)
				}
				if from == dst && n > 500 {
					r.dropped.Add(uint64(n))
				}
				continue
			}
			if from == dst && client.IsValid() {
				if _, err := pc.WriteToUDPAddrPort(b[:n], client); err == nil {
					r.down.Add(uint64(n))
				}
			} else if from != dst {
				if !client.IsValid() {
					client = from
				}
				if client == from {
					// Avoid zero-RTT loopback races that can drain the whole payload
					// before the second path is ever scheduled.
					time.Sleep(250 * time.Microsecond)
					pc.WriteToUDPAddrPort(b[:n], dst)
					r.up.Add(1)
				}
			}
		}
	}()
	return r
}

func bothActive(c *quic.Conn) bool {
	active := 0
	for _, p := range c.Paths() {
		if p.State == quic.PathStateActive {
			active++
		}
	}
	return active == 2
}

func TestMultipathStreamFailover(t *testing.T) {
	for cut, name := range []string{"primary", "secondary", "primary_with_access_hint"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			sid, sp := localIdentity(t, x509.ExtKeyUsageServerAuth)
			cid, cp := localIdentity(t, x509.ExtKeyUsageClientAuth)
			var options ServerOptions
			if cut == 2 {
				options.AccessMbps = 15
			}
			ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{sid}, NextProtos: []string{ALPN},
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cp,
			}, options.config())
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
			for _, conn := range []*quic.Conn{client, server} {
				state := conn.ConnectionState()
				if !state.SupportsMultipath || len(state.TLS.VerifiedChains) == 0 || state.TLS.NegotiatedProtocol != ALPN {
					t.Fatal("missing authenticated multipath connection")
				}
			}
			for !bothActive(client) || !bothActive(server) {
				select {
				case <-ctx.Done():
					t.Fatalf("two active paths required: client=%+v server=%+v", client.Paths(), server.Paths())
				case <-time.After(10 * time.Millisecond):
				}
			}
			doomed, survivor := a, b
			if cut == 1 {
				doomed, survivor = b, a
			}
			// Leave both paths available, exactly as in production.
			// The relay simulates a blackhole without notifying QUIC.
			t.Logf("both peers have two active paths, cutting relay %s", doomed.addr)
			w, err := server.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			deadline, _ := ctx.Deadline()
			w.SetWriteDeadline(deadline)
			const split = 192 << 10
			payload := make([]byte, 768<<10)
			rand.Read(payload)
			beforeA, beforeB := a.down.Load(), b.down.Load()
			if _, err := w.Write(payload[:split]); err != nil {
				t.Fatal(err)
			}
			r, err := client.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			r.SetReadDeadline(deadline)
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(r, got[:split]); err != nil {
				t.Fatal(err)
			}
			beforeA, beforeB = a.down.Load()-beforeA, b.down.Load()-beforeB
			t.Logf("downlink on each path before cut: %d and %d bytes", beforeA, beforeB)
			// With the access hint the other path may be entirely on standby.
			if beforeA < 1200 || (cut != 2 && beforeB < 1200) {
				t.Fatal("expected pre-cut stream traffic missing")
			}
			doomed.blocked.Store(true)
			saved := survivor.down.Load()
			start := time.Now()
			beforeUp := survivor.up.Load()
			defer func() {
				t.Logf("surviving U/L packets=%d dropped U/L packets=%d", survivor.up.Load()-beforeUp, doomed.upDrop.Load())
				if t.Failed() {
					t.Logf("drop=%d survivor=%d paths=%+v", doomed.dropped.Load(), survivor.down.Load()-saved, server.Paths())
				}
			}()
			sent := make(chan error, 1)
			go func() {
				_, err := w.Write(payload[split:])
				if err == nil {
					err = w.Close()
				}
				sent <- err
			}()
			if _, err := io.ReadFull(r, got[split:split+1]); err != nil {
				t.Fatal(err)
			}
			gap := time.Since(start)
			if _, err := io.ReadFull(r, got[split+1:]); err != nil {
				t.Fatal(err)
			}
			if n, err := r.Read(make([]byte, 1)); n != 0 || err != io.EOF {
				t.Fatalf("invalid stream ending: n=%d err=%v", n, err)
			}
			if err := <-sent; err != nil {
				t.Fatal(err)
			}
			recovered := survivor.down.Load() - saved
			t.Logf("stream=%d verifiedBytes=%d blockedWireBytes=%d survivingWireBytes=%d firstByteAfterCut=%v completionAfterCut=%v",
				r.StreamID(), len(got), doomed.dropped.Load(), recovered, gap, time.Since(start))
			if !bytes.Equal(got, payload) || r.StreamID() != w.StreamID() {
				t.Fatal("payload or stream mismatch")
			}
			if doomed.dropped.Load() == 0 || survivor.up.Load() == beforeUp || recovered < uint64(len(payload)-split) {
				t.Fatal("no proof of loss and payload delivery on the other path")
			}
		})
	}
}
