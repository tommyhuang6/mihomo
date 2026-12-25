package mpquic

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// Exercise both possible identities of path 0. No scheduler is pinned,
// and the server has no out-of-band knowledge of the client's policy.
func TestNativeFallback(t *testing.T) {
	for _, first := range []string{"direct", "relay"} {
		t.Run(first, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			sid, sp := localIdentity(t, x509.ExtKeyUsageServerAuth)
			cid, cp := localIdentity(t, x509.ExtKeyUsageClientAuth)
			ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{sid}, NextProtos: []string{ALPN},
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cp,
			}, Config())
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			direct := loopbackRelay(t, ln.Addr())
			a, b := loopbackRelay(t, ln.Addr()), loopbackRelay(t, ln.Addr())
			direct.blocked.Store(first == "relay")
			client, err := DialCandidates(WithFallback(ctx), &tls.Config{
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
			// The backup designation must reach the remote sender before
			// transferring data. A direct ACK on the server can race a
			// late BACKUP from the client. Await recovery on both ends.
			wait := func(relay *localRelay, needDirect bool) {
				t.Helper()
				for {
					var backup, primary bool
					for _, p := range server.Paths() {
						if p.State != quic.PathStateActive {
							continue
						}
						switch p.RemoteAddr.String() {
						case relay.addr:
							backup = p.PeerStatus == quic.PathStatusBackup
						case direct.addr:
							if p.PeerStatus == quic.PathStatusBackup || server.MultipathController().(*scheduler).pathFailed(p.ID) {
								continue
							}
							for _, q := range client.Paths() {
								if q.ID == p.ID && q.State == quic.PathStateActive {
									primary = q.PeerStatus != quic.PathStatusBackup &&
										!client.MultipathController().(*scheduler).pathFailed(q.ID)
								}
							}
						}
					}
					_, selected, _ := RelayStatus(client)
					if backup && selected == relay.addr && (!needDirect || (primary && bothActive(server) && bothActive(client))) {
						return
					}
					select {
					case <-time.After(10 * time.Millisecond):
					case <-ctx.Done():
						t.Fatalf("fallback did not settle: client=%+v server=%+v", client.Paths(), server.Paths())
					}
				}
			}
			wait(a, first == "direct")
			w, err := server.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			w.SetWriteDeadline(deadline)
			if _, err := w.Write([]byte{0}); err != nil {
				t.Fatal(err)
			}
			r, err := client.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			r.SetReadDeadline(deadline)
			var marker [1]byte
			if _, err := io.ReadFull(r, marker[:]); err != nil || marker[0] != 0 || r.StreamID() != w.StreamID() {
				t.Fatalf("invalid initial stream: %v", err)
			}
			// Keep this exact stream. Control traffic is allowed on the
			// spare; an appreciable share of the download is not.
			chunk := func(value byte, active, spare *localRelay) {
				t.Helper()
				body := bytes.Repeat([]byte{value}, 128<<10)
				got := make([]byte, len(body))
				before, other := active.down.Load(), spare.down.Load()
				if _, err := w.Write(body); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, body) {
					t.Fatalf("phase %d: stream corrupted: %v", value, err)
				}
				used, idle := active.down.Load()-before, spare.down.Load()-other
				if used < uint64(len(body)) || idle > 4096 {
					t.Fatalf("phase %d: active=%d spare=%d", value, used, idle)
				}
			}
			if first == "relay" {
				chunk(1, a, direct)
				direct.blocked.Store(false)
				wait(a, true)
			}
			chunk(2, direct, a)
			if err := PreferRelay(client, b.addr); err != nil {
				t.Fatal(err)
			}
			wait(b, true)
			chunk(3, direct, b)
			before := direct.dropped.Load()
			direct.blocked.Store(true)
			chunk(4, b, direct)
			if direct.dropped.Load() == before {
				t.Fatal("primary did not actually lose data")
			}
			direct.blocked.Store(false)
			wait(b, true)
			chunk(5, direct, b)
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if n, err := r.Read(marker[:]); n != 0 || err != io.EOF {
				t.Fatalf("wrong stream ending: %d, %v", n, err)
			}
		})
	}
}
