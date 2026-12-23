package mpquic

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestHY2TCPFraming(t *testing.T) {
	for _, target := range []string{"example.org:443", "[2001:db8::1]:53", strings.Repeat("a", 62) + ".test:12345"} {
		var b bytes.Buffer
		if err := writeHY2Request(&b, target); err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(b.Bytes(), []byte{0x44, 0x01}) {
			t.Fatal("invalid HY2 frame ID")
		}
		b.WriteString("payload")
		addr, err := readHY2Request(&b)
		if err != nil || addr != target || b.String() != "payload" {
			t.Fatalf("request consumed payload or failed: addr=%q err=%v", addr, err)
		}
	}
	for _, ok := range []bool{true, false} {
		var b bytes.Buffer
		if err := writeHY2Response(&b, ok); err != nil {
			t.Fatal(err)
		}
		b.WriteString("payload")
		if err := readHY2Response(&b); (err == nil) != ok || b.String() != "payload" {
			t.Fatalf("response consumed payload or failed: ok=%t err=%v", ok, err)
		}
	}
}

func TestHY2TCPWireExamples(t *testing.T) {
	r := strings.NewReader("\x44\x01\x05a:443\x00data")
	addr, err := readHY2Request(r)
	if err != nil || addr != "a:443" || r.Len() != 4 {
		t.Fatalf("request: %q %v", addr, err)
	}
	if err := readHY2Response(strings.NewReader("\x00\x00\x00")); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"", "host", ":1", "host:0", "host:65536", "a\n:80", strings.Repeat("x", 2049) + ":443"} {
		if err := writeHY2Request(&bytes.Buffer{}, target); !errors.Is(err, errFrame) {
			t.Fatalf("accepted invalid target %q", target)
		}
	}
	for _, wire := range []string{
		"", "\x44", "\x42\x01\x05a:443\x00", "\x44\x01\x00\x00", "\x44\x01\x48\x01",
		"\x44\x01\x05a:443\x50\x01", "\x44\x01\x05a:443\x02!",
	} {
		if _, err := readHY2Request(strings.NewReader(wire)); err == nil {
			t.Fatalf("accepted malformed request %x", wire)
		}
	}
	for _, wire := range []string{"", "\x00", "\x00\x00", "\x00\x48\x01", "\x00\x00\x50\x01", "\x02\x00\x00"} {
		if err := readHY2Response(strings.NewReader(wire)); err == nil {
			t.Fatalf("accepted malformed response %x", wire)
		}
	}
}
