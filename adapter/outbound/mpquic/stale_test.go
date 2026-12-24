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

// An idle backup may never be declared failed by QUIC. After a network
// change do not promote that old mapping, even on an explicit selection.
// Restore it on a fresh socket without another network or selection event.
func TestFallbackStaleMapping(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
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
	var slow atomic.Bool
	links := [2]*handoverNAT{newHandoverNAT(t, ln.Addr(), &epoch), newHandoverNAT(t, ln.Addr(), &epoch)}
	selection := NewPathSelection(1)
	selection.AutoPreferRelay = slow.Load
	ctx = WithGroupPolicy(WithFallback(ctx), func() (int, bool) { return 1, false })
	client, err := DialPaths(WithPathSelection(ctx, selection), &tls.Config{
		Certificates: []tls.Certificate{cid}, NextProtos: []string{ALPN},
		RootCAs: roots, ServerName: "mp.test",
	}, links[0].addr, links[1].addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer server.CloseWithError(0, "")
	role := func(i int, backup bool) bool {
		b := links[i].latest.Load()
		if b == nil || b.epoch != epoch.Load() {
			return false
		}
		for _, p := range server.Paths() {
			if p.State == quic.PathStateActive && p.RemoteAddr.String() == b.out.LocalAddr().String() &&
				(p.PeerStatus == quic.PathStatusBackup) == backup {
				return true
			}
		}
		return false
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for !ok() {
			if ctx.Err() != nil || client.Context().Err() != nil {
				t.Fatalf("%s: epoch=%d client=%+v server=%+v", what, epoch.Load(), client.Paths(), server.Paths())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait("initial", func() bool { return role(0, false) && role(1, true) })
	w, err := server.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	w.SetWriteDeadline(deadline)
	if _, err := w.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	r, err := client.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r.SetReadDeadline(deadline)
	var marker [1]byte
	if _, err := io.ReadFull(r, marker[:]); err != nil || marker[0] != 42 {
		t.Fatalf("initial record: %v", err)
	}
	for from, link := range links {
		to := 1 - from
		other := links[to]
		other.rejectNew.Store(true)
		epoch.Add(1)
		NotifyNetworkChange()
		wait("partial handover", func() bool { return role(from, false) && other.rejected.Load() != 0 })

		// Let both immediate replacement attempts expire. Neither the
		// cached Auto preference nor a manual request proves reachability.
		time.Sleep(3500 * time.Millisecond)
		if from == 0 {
			slow.Store(true)
		} else {
			selection.Set(0)
		}
		for until := time.Now().Add(1500 * time.Millisecond); time.Now().Before(until); {
			if active, ok := ActiveCandidate(client); !ok || active != from || !role(from, false) {
				t.Fatalf("promoted stale path: from=%d active=%d ok=%t paths=%+v", from, active, ok, client.Paths())
			}
			time.Sleep(20 * time.Millisecond)
		}
		body := bytes.Repeat([]byte{byte(from)}, 16<<10)
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(body))
		if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, body) {
			t.Fatalf("stream interrupted: %v", err)
		}
		other.rejectNew.Store(false)
		wait("automatic repair", func() bool {
			return role(to, false) && role(from, true) && link.latest.Load().epoch == epoch.Load()
		})
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := r.Read(marker[:]); n != 0 || err != io.EOF {
		t.Fatalf("bad stream ending: %d %v", n, err)
	}
}
