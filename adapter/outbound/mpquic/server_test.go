package mpquic

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/netip"
	"testing"
	"time"
)

func TestPublic(t *testing.T) {
	for _, s := range []string{"0.0.0.1", "127.0.0.1", "::1", "::ffff:127.0.0.1", "100.100.100.200", "168.63.129.16", "169.254.169.254", "fe80::1", "fc00::1", "64:ff9b::7f00:1", "10.10.10.10", "172.31.3.1", "192.168.1.1", "224.0.0.1", "240.0.0.1", "2001:db8::1", "198.18.0.1"} {
		if public(netip.MustParseAddr(s)) {
			t.Errorf("allowed %v", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "::ffff:8.8.8.8", "2606:4700:4700::1111"} {
		if !public(netip.MustParseAddr(s)) {
			t.Errorf("denied %v", s)
		}
	}
}

func TestRequireClientCA(t *testing.T) {
	if Serve(context.Background(), "127.0.0.1:0", &tls.Config{}) == nil {
		t.Fatal("accepted missing CA")
	}
}

func TestFragments(t *testing.T) {
	for _, size := range []int{0, 1, 1200, 4096, maxPayload} {
		buf := bytes.Repeat([]byte{0xca}, size)
		const target = "example.com:443"
		p, err := EncodePacket(12, target, buf)
		if err != nil {
			t.Fatal(err)
		}
		var frames [][]byte
		err = sendFragments(func(b []byte) error { frames = append(frames, b); return nil }, 42, p)
		if err != nil {
			t.Fatal(err)
		}
		var a Assembler
		for i := len(frames) - 1; i >= 0; i-- {
			id, tgt, b, err := a.Push(frames[i])
			if err != nil {
				t.Fatal(err)
			}
			if i > 0 {
				if b != nil {
					t.Fatal("early completion")
				}
				if _, _, b, err = a.Push(frames[i]); b != nil || err != nil {
					t.Fatal("duplicate was not ignored")
				}
			} else if id != 12 || tgt != target || b == nil || !bytes.Equal(buf, b) {
				t.Fatal("bad packet")
			}
		}
	}
}

func TestLimits(t *testing.T) {
	var a Assembler
	for _, p := range [][]byte{nil, {}, {0, 0, 0, 0, 0, 0, 0}, {0, 0, 0, 0, 0, 2, 0}, {0, 0, 0, 0, 1, 1, 0}, make([]byte, 1121)} {
		if _, _, _, err := a.Push(p); err == nil {
			t.Fatal("accepted malformed fragment")
		}
	}
	p := []byte{0, 0, 0, 0, 1, 2, 42}
	for i := 0; i <= maxPending; i++ {
		p[3] = byte(i)
		_, _, _, err := a.Push(p)
		if (err != nil) != (i == maxPending) {
			t.Fatal("unexpected buffering limit")
		}
	}
	for _, item := range a.pending {
		item.until = time.Now().Add(-time.Second)
	}
	if _, _, _, err := a.Push(p); err != nil || len(a.pending) != 1 {
		t.Fatal("expired fragments not swept")
	}
}
