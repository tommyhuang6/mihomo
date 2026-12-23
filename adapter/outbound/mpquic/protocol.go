package mpquic

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

const (
	ALPN         = "mihomo-mp/1"
	maxTarget    = 262
	maxPayload   = 65507
	fragmentSize = 1114 // plus a six-byte prefix, below QUIC's minimum packet size
	maxFragments = (maxPayload + maxTarget + 6 + fragmentSize - 1) / fragmentSize
	maxPending   = 32
	fragmentTTL  = 5 * time.Second
)

var errFrame = errors.New("mpquic: malformed frame")

type streamConn struct {
	*quic.Stream
	c *quic.Conn
}

func (s *streamConn) LocalAddr() net.Addr  { return s.c.LocalAddr() }
func (s *streamConn) RemoteAddr() net.Addr { return s.c.RemoteAddr() }
func (s *streamConn) CloseWrite() error    { return s.Stream.Close() }
func (s *streamConn) Close() error {
	s.CancelRead(0)
	return s.CloseWrite()
}

// DialStream sends a length-prefixed host:port, then waits for the remote dial
// to succeed. The stream transports unframed TCP bytes after the one-byte reply.
func DialStream(ctx context.Context, c *quic.Conn, target string) (net.Conn, error) {
	if len(target) == 0 || len(target) > maxTarget {
		return nil, errFrame
	}
	if !c.ConnectionState().SupportsMultipath {
		return nil, errors.New("mpquic: multipath was not negotiated")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	abort := func() { s.CancelRead(1); s.CancelWrite(1) }
	stop := context.AfterFunc(ctx, abort)
	req := binary.BigEndian.AppendUint16(nil, uint16(len(target)))
	_, err = s.Write(append(req, target...))
	var status [1]byte
	if err == nil {
		_, err = io.ReadFull(s, status[:])
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if err != nil || status[0] != 0 {
		abort()
		if err == nil {
			err = errors.New("mpquic: relay rejected destination or dial failed")
		}
		return nil, err
	}
	return &streamConn{Stream: s, c: c}, nil
}

// EncodePacket encodes one logical UDP packet, not an individual fragment.
func EncodePacket(id uint32, target string, b []byte) ([]byte, error) {
	if len(target) == 0 || len(target) > maxTarget || len(b) > maxPayload {
		return nil, errFrame
	}
	p := make([]byte, 6, 6+len(target)+len(b))
	binary.BigEndian.PutUint32(p, id)
	binary.BigEndian.PutUint16(p[4:], uint16(len(target)))
	return append(append(p, target...), b...), nil
}

func DecodePacket(b []byte) (uint32, string, []byte, error) {
	if len(b) < 6 {
		return 0, "", nil, errFrame
	}
	n := int(binary.BigEndian.Uint16(b[4:]))
	if n == 0 || n > maxTarget || len(b) < 6+n || len(b)-6-n > maxPayload {
		return 0, "", nil, errFrame
	}
	return binary.BigEndian.Uint32(b), string(b[6 : 6+n]), b[6+n:], nil
}

var nextMessage atomic.Uint32

func SendPacket(c *quic.Conn, id uint32, target string, b []byte) error {
	p, err := EncodePacket(id, target, b)
	if err != nil {
		return err
	}
	return sendFragments(c.SendDatagram, nextMessage.Add(1), p)
}

func sendFragments(send func([]byte) error, seq uint32, p []byte) error {
	count := (len(p) + fragmentSize - 1) / fragmentSize
	for i := 0; i < count; i++ {
		n := len(p)
		if n > fragmentSize {
			n = fragmentSize
		}
		frame := make([]byte, 6+n)
		binary.BigEndian.PutUint32(frame, seq)
		frame[4], frame[5] = byte(i), byte(count)
		copy(frame[6:], p[:n])
		if err := send(frame); err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

type partial struct {
	parts    [][]byte
	received int
	until    time.Time
}

// Assembler belongs to one connection and is used by its single receive loop.
// At most maxPending packets (about 2 MiB) can be buffered per connection.
type Assembler struct {
	pending map[uint32]*partial
}

func (a *Assembler) Push(b []byte) (uint32, string, []byte, error) {
	if len(b) <= 6 || len(b) > 6+fragmentSize {
		return 0, "", nil, errFrame
	}
	id := binary.BigEndian.Uint32(b)
	i, n := int(b[4]), int(b[5])
	if i >= n || n > maxFragments || (i < n-1 && len(b) != 6+fragmentSize) {
		return 0, "", nil, errFrame
	}
	now := time.Now()
	var oldest uint32
	var expiry time.Time
	for key, item := range a.pending {
		if !now.Before(item.until) {
			delete(a.pending, key)
		} else if expiry.IsZero() || item.until.Before(expiry) {
			oldest, expiry = key, item.until
		}
	}
	if n == 1 {
		return DecodePacket(b[6:])
	}
	if a.pending == nil {
		a.pending = make(map[uint32]*partial)
	}
	item := a.pending[id]
	if item == nil {
		if len(a.pending) >= maxPending {
			// A lost fragment must not stall all new datagrams until the
			// five-second timer expires. Bound memory by evicting oldest.
			delete(a.pending, oldest)
		}
		item = &partial{parts: make([][]byte, n), until: now.Add(fragmentTTL)}
		a.pending[id] = item
	}
	if len(item.parts) != n {
		return 0, "", nil, errFrame
	}
	if item.parts[i] == nil {
		item.parts[i] = append([]byte(nil), b[6:]...)
		item.received++
	}
	if item.received < n {
		return 0, "", nil, nil
	}
	delete(a.pending, id)
	p := make([]byte, 0, (n-1)*fragmentSize+len(item.parts[n-1]))
	for _, part := range item.parts {
		p = append(p, part...)
	}
	return DecodePacket(p)
}
