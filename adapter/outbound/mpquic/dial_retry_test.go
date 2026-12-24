package mpquic

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// A caller's short deadline fits the two pinned choices and one extra
// relay. The following request must reach the healthy end of the pool,
// without dialing multiple sessions or including the manual-only tunnel.
func TestGroupDialRetry(t *testing.T) {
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
	var links [5]*localRelay
	for i := range links {
		links[i] = loopbackRelay(t, ln.Addr())
		links[i].blocked.Store(i < 3)
	}
	group := []string{links[1].addr, links[2].addr, links[3].addr, links[4].addr}
	history := &DialHistory{}
	selection := NewPathSelection(3)
	ctx := WithGroupPolicy(WithFallback(t.Context()), func() (int, bool) { return 1, false })
	ctx = WithPathSelection(WithDialHistory(ctx, history), selection)
	dial := func() (*quic.Conn, error) {
		try, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		defer cancel()
		return DialCandidates(try, &tls.Config{
			Certificates: []tls.Certificate{cid}, NextProtos: []string{ALPN},
			RootCAs: roots, ServerName: "mp.test",
		}, links[0].addr, group, 0, 0)
	}
	if c, err := dial(); err == nil {
		c.CloseWithError(0, "")
		t.Fatal("unexpected handshake through a blocked path")
	}
	if history.next != 2 || links[2].upDrop.Load() == 0 {
		t.Fatalf("caller deadline starved the automatic pool: next=%d", history.next)
	}
	c, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "")
	if history.next != 2 || links[3].up.Load() == 0 || links[4].up.Load() != 0 {
		t.Fatal("handshake did not remember the successful automatic path")
	}

	nextSelection := NewPathSelection(3)
	m, err := newSelectedRotation(links[0].addr, group, 0, 0, nextSelection)
	if err != nil {
		t.Fatal(err)
	}
	m.policy = func() (int, bool) { return 1, false }
	if order, _ := m.dialOrderFrom(history.next); !slices.Equal(order, []int{0, 1, 3, 2}) {
		t.Fatalf("Auto order: %v", order)
	}
	nextSelection.Set(4)
	if order, _ := m.dialOrderFrom(history.next); !slices.Equal(order, []int{4, 0, 3, 1, 2}) {
		t.Fatalf("manual order: %v", order)
	}
}
