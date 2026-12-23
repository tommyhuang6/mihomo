package mpquic

import (
	"net"
	"testing"
	"time"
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
