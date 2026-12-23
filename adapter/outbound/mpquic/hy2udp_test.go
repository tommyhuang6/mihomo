package mpquic

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func hy2Frames(t *testing.T, id uint32, target string, body []byte) [][]byte {
	t.Helper()
	var frames [][]byte
	err := sendHY2(func(b []byte) error {
		if len(b) > 1120 {
			t.Fatal("over budget")
		}
		frames = append(frames, b)
		return nil
	}, 0x1122, id, target, body)
	if err != nil {
		t.Fatal(err)
	}
	return frames
}

func TestHY2DatagramWire(t *testing.T) {
	f := hy2Frames(t, 0x01020304, "h:1", []byte{42})
	want := []byte{1, 2, 3, 4, 0x11, 0x22, 0, 1, 3, 'h', ':', '1', 42}
	if len(f) != 1 || !bytes.Equal(f[0], want) {
		t.Fatalf("bad encoding: %x", f)
	}
	var a hy2Assembler
	want[6] = 13
	id, target, body, err := a.Push(want)
	if err != nil || id != 0x01020304 || target != "h:1" || !bytes.Equal(body, []byte{42}) {
		t.Fatal("standalone fragment IDs should be ignored")
	}
	empty := hy2Frames(t, 1, "h:1", nil)
	if _, _, body, err = a.Push(empty[0]); err != nil || body == nil || len(body) != 0 {
		t.Fatal("empty packet mistaken for incomplete packet")
	}
}

func TestHY2DatagramReorder(t *testing.T) {
	var a hy2Assembler
	target := strings.Repeat("x", 65) + ":100"
	body := bytes.Repeat([]byte{12}, maxPayload)
	f := hy2Frames(t, 1, target, body)
	g := hy2Frames(t, 2, target, bytes.Repeat([]byte{23}, 1500))
	for _, frame := range [][]byte{f[1], f[1], g[1]} {
		if _, _, b, err := a.Push(frame); err != nil || b != nil {
			t.Fatal("should wait")
		}
	}
	if id, _, b, err := a.Push(g[0]); err != nil || id != 2 || len(b) != 1500 || b[0] != 23 {
		t.Fatal("cross-session mix")
	}
	for i := len(f) - 1; i >= 0; i-- {
		id, dst, b, err := a.Push(f[i])
		if err != nil || i != 0 && b != nil {
			t.Fatal("reordered/duplicate fragment")
		}
		if i == 0 && (id != 1 || dst != target || !bytes.Equal(b, body)) {
			t.Fatal("incomplete reassembly")
		}
	}
}

func TestHY2DatagramLimits(t *testing.T) {
	var a hy2Assembler
	f := hy2Frames(t, 1, "h:1", make([]byte, 1500))
	for _, b := range [][]byte{nil, f[0][:8], append(bytes.Clone(f[0][:8]), 0xc0), make([]byte, 1201)} {
		if _, _, _, err := a.Push(b); err == nil {
			t.Fatal("accepted malformed fragment")
		}
	}
	for i := 0; i < maxPending; i++ {
		f[0][3] = byte(i + 1)
		if _, _, _, err := a.Push(f[0]); err != nil {
			t.Fatal(err)
		}
	}
	f[0][3] = 0
	if _, _, _, err := a.Push(f[0]); err == nil {
		t.Fatal("pending limit")
	}
	for _, p := range a.pending {
		p.until = time.Time{}
	}
	if _, _, b, err := a.Push(f[1]); err != nil || b != nil || len(a.pending) != 1 {
		t.Fatal("expired fragment reused")
	}
	f[1][9] = 'j'
	if _, _, _, err := a.Push(f[1]); err == nil {
		t.Fatal("accepted mismatched address")
	}
}
