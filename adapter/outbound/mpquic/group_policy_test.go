package mpquic

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// Change only the policy: all links stay healthy, so a failure or a new dial
// cannot explain a change of route. Path 0 may be either direct or relay B.
func TestGroupPolicyKeepsStream(t *testing.T) {
	for _, first := range []string{"direct", "relay"} {
		t.Run(first, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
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
			direct := loopbackRelay(t, ln.Addr())
			a, b := loopbackRelay(t, ln.Addr()), loopbackRelay(t, ln.Addr())
			type choice struct {
				index int
				relay bool
			}
			var policy atomic.Pointer[choice]
			initial := direct
			policy.Store(&choice{1, false})
			if first == "relay" {
				initial = b
				policy.Store(&choice{2, true})
			}
			ctx = WithGroupPolicy(WithFallback(ctx), func() (int, bool) {
				p := policy.Load()
				return p.index, p.relay
			})
			client, err := DialCandidates(ctx, &tls.Config{
				Certificates: []tls.Certificate{cid}, NextProtos: []string{ALPN},
				RootCAs: sp, ServerName: "mp.test",
			}, direct.addr, []string{a.addr, b.addr}, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseWithError(0, "")
			server, err := ln.Accept(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer server.CloseWithError(0, "")
			if paths := server.Paths(); len(paths) == 0 || paths[0].ID != 0 || paths[0].RemoteAddr.String() != initial.addr {
				t.Fatalf("handshake did not use %s: %+v", initial.addr, paths)
			}
			w, err := server.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			w.SetDeadline(deadline)
			if _, err := w.Write([]byte{0}); err != nil {
				t.Fatal(err)
			}
			r, err := client.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			r.SetDeadline(deadline)
			var marker [1]byte
			if _, err := io.ReadFull(r, marker[:]); err != nil || marker[0] != 0 || r.StreamID() != w.StreamID() {
				t.Fatalf("initial stream: %v", err)
			}
			// Match path IDs: the client sees the same logical peer on all links.
			role := func(link *localRelay, backup bool) bool {
				for _, p := range server.Paths() {
					if p.State != quic.PathStateActive || p.RemoteAddr.String() != link.addr ||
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
			chunk := func(step byte, active, spare *localRelay) {
				t.Helper()
				for !bothActive(client) || !bothActive(server) || !role(active, false) || !role(spare, true) {
					select {
					case <-ctx.Done():
						t.Fatalf("step %d: client=%+v server=%+v", step, client.Paths(), server.Paths())
					case <-time.After(10 * time.Millisecond):
					}
				}
				before, other := active.down.Load(), spare.down.Load()
				body := bytes.Repeat([]byte{step}, 96<<10)
				got := make([]byte, len(body))
				if _, err := w.Write(body); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, body) {
					t.Fatalf("step %d: stream corrupted: %v", step, err)
				}
				// Permit control traffic on the standby, but not a split download.
				used, idle := active.down.Load()-before, spare.down.Load()-other
				if used < uint64(len(body)) || idle > 4096 {
					t.Fatalf("step %d: active=%d standby=%d", step, used, idle)
				}
				want := map[*localRelay]int{direct: 0, a: 1, b: 2}[active]
				if got, ok := ActiveCandidate(client); !ok || got != want {
					t.Fatalf("step %d: display reported (%d, %t), carrying path %d", step, got, ok, want)
				}
			}
			if first == "direct" {
				chunk(1, direct, a)
				policy.Store(&choice{1, true})
				chunk(2, a, direct)
				policy.Store(&choice{2, true})
			} else {
				chunk(1, b, direct)
				if err := PreferRelay(client, a.addr); err != nil {
					t.Fatal(err)
				}
				chunk(2, a, direct)
				if err := PreferRelay(client, ""); err != nil {
					t.Fatal(err)
				}
			}
			chunk(3, b, direct)
			policy.Store(&choice{2, false})
			chunk(4, direct, b)
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if n, err := r.Read(marker[:]); n != 0 || err != io.EOF {
				t.Fatalf("invalid EOF: %d, %v", n, err)
			}
		})
	}
}
