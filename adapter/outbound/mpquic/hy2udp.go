package mpquic

import (
	"bytes"
	"encoding/binary"
	"time"

	"github.com/qoke/mp-quic-go/quicvarint"
)

// Keep room for QUIC packet protection and transport headers at 1200 MTU.
// HY2 repeats the entire address on each fragment; only the body is split.
const hy2DatagramBudget = 1120

func sendHY2(send func([]byte) error, seq uint32, id uint32, target string, body []byte) error {
	if len(target) == 0 || len(target) > maxTarget || len(body) > maxPayload {
		return errFrame
	}
	header := 8 + quicvarint.Len(uint64(len(target))) + len(target)
	chunk := hy2DatagramBudget - header
	count := max(1, (len(body)+chunk-1)/chunk)
	for i := 0; i < count; i++ {
		n := min(len(body), chunk)
		frame := make([]byte, 8, header+n)
		binary.BigEndian.PutUint32(frame, id)
		binary.BigEndian.PutUint16(frame[4:], uint16(seq))
		frame[6], frame[7] = byte(i), byte(count)
		frame = quicvarint.Append(frame, uint64(len(target)))
		frame = append(frame, target...)
		if err := send(append(frame, body[:n]...)); err != nil {
			return err
		}
		body = body[n:]
	}
	return nil
}

type hy2Partial struct {
	target string
	parts  [][]byte
	size   int
	got    int
	until  time.Time
}

// A single reader owns each per-connection reassembler. The packet number
// space is scoped to a session; two flows can use the same 16-bit number.
type hy2Assembler struct {
	pending map[uint64]*hy2Partial
}

func (a *hy2Assembler) Push(b []byte) (uint32, string, []byte, error) {
	if len(b) < 9 || len(b) > 1200 {
		return 0, "", nil, errFrame
	}
	id := binary.BigEndian.Uint32(b)
	i, count := int(b[6]), int(b[7])
	n, k, err := quicvarint.Parse(b[8:])
	if err != nil || n == 0 || n > maxTarget || int(n) > len(b)-8-k || count == 0 {
		return 0, "", nil, errFrame
	}
	target := string(b[8+k : 8+k+int(n)])
	body := b[8+k+int(n):]

	// HY2 ignores both packet and fragment IDs for a single fragment.
	if count == 1 {
		return id, target, body, nil
	}
	if i >= count || len(body) == 0 {
		return 0, "", nil, errFrame
	}
	now := time.Now()
	for key, p := range a.pending {
		if !now.Before(p.until) {
			delete(a.pending, key)
		}
	}
	key := uint64(id)<<16 | uint64(binary.BigEndian.Uint16(b[4:]))
	p := a.pending[key]
	if p == nil {
		if len(a.pending) >= maxPending {
			return 0, "", nil, errFrame
		}
		if a.pending == nil {
			a.pending = make(map[uint64]*hy2Partial)
		}
		p = &hy2Partial{target: target, parts: make([][]byte, count), until: now.Add(fragmentTTL)}
		a.pending[key] = p
	}
	if len(p.parts) != count || p.target != target || (p.parts[i] != nil && !bytes.Equal(p.parts[i], body)) {
		delete(a.pending, key)
		return 0, "", nil, errFrame
	}
	if p.parts[i] != nil {
		return 0, "", nil, nil
	}
	if p.size+len(body) > maxPayload {
		delete(a.pending, key)
		return 0, "", nil, errFrame
	}
	p.parts[i] = bytes.Clone(body)
	p.size += len(body)
	p.got++
	if p.got < count {
		return 0, "", nil, nil
	}
	delete(a.pending, key)
	return id, target, bytes.Join(p.parts, nil), nil
}
