package mpquic

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// MaxPaths is a concurrent limit, not a lifetime count. Exercise another
// complete relay cycle without changing QUIC connection, stream or TCP socket.
func TestRelayRotationStress(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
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
	group := make([]string, 15)
	for i := range group {
		group[i] = loopbackRelay(t, ln.Addr()).addr
	}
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

	// Test the production TCP pipe directly; do not weaken its public-only
	// destination policy to allow connecting to our loopback test socket.
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	tcp.SetDeadline(deadline)
	dst, err := (&net.Dialer{}).DialContext(ctx, "tcp4", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	peer, err := tcp.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetDeadline(deadline)
	stream, err := client.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	stream.SetDeadline(deadline)
	if _, err := stream.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go pipeTCP(ctx, accepted, dst)
	var first [1]byte
	if _, err := io.ReadFull(peer, first[:]); err != nil || first[0] != 42 {
		t.Fatalf("initial transfer %v: %v", first, err)
	}

	var last quic.PathID
	start := time.Now()
	for step := 0; step <= 2*len(group); step++ {
		want := group[step%len(group)]
		if err := PreferRelay(client, want); err != nil {
			t.Fatal(err)
		}
		for {
			primary, selected, preferred := RelayStatus(client)
			var active int
			for _, p := range client.Paths() {
				if p.State == quic.PathStateActive {
					active++
				}
			}
			if step > 0 && active < 2 || active > 3 {
				t.Fatalf("handoff %d: bad active count %d", step, active)
			}
			var id quic.PathID
			for _, p := range server.Paths() {
				if p.State == quic.PathStateActive && p.RemoteAddr.String() == want {
					id = p.ID
				}
			}
			if primary == direct.addr && selected == want && preferred == want &&
				active == 2 && bothActive(server) && id > last {
				last = id
				break
			}
			select {
			case <-time.After(4 * time.Millisecond):
			case <-ctx.Done():
				t.Fatalf("handoff %d stalled after ID %d: client=%+v server=%+v", step, last, client.Paths(), server.Paths())
			case <-client.Context().Done():
				t.Fatalf("connection lost at handoff %d: %v", step, context.Cause(client.Context()))
			}
		}
		// Only one stream, one TCP dial and one TCP accept exist for this
		// entire test. Exercise both directions after each observed handoff.
		expected := bytes.Repeat([]byte{byte(step)}, 2048)
		got := make([]byte, len(expected))
		if _, err := stream.Write(expected); err != nil {
			t.Fatalf("stream write %d: %v", step, err)
		}
		if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(expected, got) {
			t.Fatalf("TCP read %d: %v", step, err)
		}
		if _, err := peer.Write(got); err != nil {
			t.Fatalf("TCP write %d: %v", step, err)
		}
		if _, err := io.ReadFull(stream, got); err != nil || !bytes.Equal(expected, got) {
			t.Fatalf("stream read %d: %v", step, err)
		}
	}
	t.Logf("handoffs=%d lastID=%d stream=%d elapsed=%v", 2*len(group), last, stream.StreamID(), time.Since(start))
}
