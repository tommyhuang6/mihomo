package mpquic

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// DatagramMux owns the sole DATAGRAM reader for a session. Closing one
// PacketConn does not tear down the transport or affect sibling flows.
type DatagramMux struct {
	hy2   bool
	c     *quic.Conn
	mu    sync.Mutex
	next  uint32
	flows map[uint32]*packetFlow
	send  chan packetWrite
	done  chan struct{}
}

type udpReply struct {
	from netip.AddrPort
	b    []byte
}

type packetWrite struct {
	buf    []byte
	result chan error
}

type packetFlow struct {
	m      *DatagramMux
	id     uint32
	recv   chan udpReply
	done   chan struct{}
	rd, wr packetDeadline
}

func NewDatagramMux(c *quic.Conn) *DatagramMux {
	return newDatagramMux(c, false)
}

func newDatagramMux(c *quic.Conn, hy2 bool) *DatagramMux {
	m := &DatagramMux{hy2: hy2, c: c, flows: make(map[uint32]*packetFlow), send: make(chan packetWrite), done: make(chan struct{})}
	go m.receive()
	go m.write()
	return m
}

func (m *DatagramMux) Open() (net.PacketConn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.flows == nil || m.c.Context().Err() != nil {
		return nil, net.ErrClosed
	}
	state := m.c.ConnectionState()
	if !state.SupportsMultipath || !state.SupportsDatagrams.Local || !state.SupportsDatagrams.Remote {
		return nil, errors.New("mpquic: DATAGRAM or multipath not negotiated")
	}
	if len(m.flows) >= 64 || m.next == ^uint32(0) {
		return nil, errors.New("mpquic: UDP flow limit reached")
	}
	m.next++
	p := &packetFlow{m: m, id: m.next, recv: make(chan udpReply, 16), done: make(chan struct{})}
	m.flows[p.id] = p
	return p, nil
}

func (m *DatagramMux) receive() {
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, p := range m.flows {
			close(p.done)
		}
		m.flows = nil
		close(m.done)
	}()
	var a Assembler
	push := a.Push
	if m.hy2 {
		var h hy2Assembler
		push = h.Push
	}
	for {
		b, err := m.c.ReceiveDatagram(m.c.Context())
		if err != nil {
			return
		}
		id, target, body, err := push(b)
		if err != nil || body == nil {
			continue
		}
		from, err := netip.ParseAddrPort(target)
		if err != nil {
			continue
		}
		m.mu.Lock()
		p := m.flows[id]
		m.mu.Unlock()
		if p != nil {
			// A slow consumer must not stall unrelated sessions.
			select {
			case p.recv <- udpReply{from, body}:
			default:
			}
		}
	}
}

// SendDatagram can block when its queue fills. Use one bounded writer per
// transport, not one goroutine per pending write or per timeout.
func (m *DatagramMux) write() {
	for {
		select {
		case <-m.done:
			return
		case req := <-m.send:
			if m.hy2 {
				id, addr, body, err := DecodePacket(req.buf)
				if err == nil {
					err = sendHY2(m.c.SendDatagram, nextMessage.Add(1), id, addr, body)
				}
				req.result <- err
			} else {
				req.result <- sendFragments(m.c.SendDatagram, nextMessage.Add(1), req.buf)
			}
		}
	}
}

func (p *packetFlow) LocalAddr() net.Addr { return p.m.c.LocalAddr() }

func (p *packetFlow) Close() error {
	p.m.mu.Lock()
	defer p.m.mu.Unlock()
	if p.m.flows[p.id] == p {
		delete(p.m.flows, p.id)
		close(p.done)
	}
	return nil
}

// Wake all existing waits when a deadline changes, including when cleared.
type packetDeadline struct {
	mu      sync.Mutex
	at      time.Time
	changed chan struct{}
}

func (d *packetDeadline) set(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.at = t
	if d.changed != nil {
		close(d.changed)
		d.changed = nil
	}
	return nil
}

func (p *packetFlow) SetReadDeadline(t time.Time) error  { return p.rd.set(t) }
func (p *packetFlow) SetWriteDeadline(t time.Time) error { return p.wr.set(t) }
func (p *packetFlow) SetDeadline(t time.Time) error {
	p.rd.set(t)
	return p.wr.set(t)
}

func (p *packetFlow) wait(d *packetDeadline, in <-chan udpReply, out chan<- packetWrite, req packetWrite) (udpReply, error) {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-p.done:
			return udpReply{}, net.ErrClosed
		default:
		}
		d.mu.Lock()
		if d.changed == nil {
			d.changed = make(chan struct{})
		}
		at, changed := d.at, d.changed
		d.mu.Unlock()
		var timeout <-chan time.Time
		if !at.IsZero() {
			left := time.Until(at)
			if left <= 0 {
				return udpReply{}, os.ErrDeadlineExceeded
			}
			if timer == nil {
				timer = time.NewTimer(left)
			} else {
				timer.Reset(left)
			}
			timeout = timer.C
		}
		var result <-chan error
		if out == nil {
			result = req.result
		}
		select {
		case <-p.done:
			return udpReply{}, net.ErrClosed
		case <-changed:
			continue
		case <-timeout:
			return udpReply{}, os.ErrDeadlineExceeded
		case out <- req:
			out = nil
		case err := <-result:
			return udpReply{}, err
		case pkt := <-in:
			return pkt, nil
		}
	}
}

func (p *packetFlow) ReadFrom(dst []byte) (int, net.Addr, error) {
	pkt, err := p.wait(&p.rd, p.recv, nil, packetWrite{})
	if err != nil {
		return 0, nil, err
	}
	return copy(dst, pkt.b), net.UDPAddrFromAddrPort(pkt.from), nil
}

func (p *packetFlow) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errFrame
	}
	buf, err := EncodePacket(p.id, addr.String(), b)
	if err != nil {
		return 0, err
	}
	_, err = p.wait(&p.wr, nil, p.m.send, packetWrite{buf, make(chan error, 1)})
	if err != nil {
		return 0, err
	}
	return len(b), nil
}
