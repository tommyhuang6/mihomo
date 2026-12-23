//go:build with_mpquic

package outbound

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	mp "github.com/metacubex/mihomo/adapter/outbound/mpquic"
	C "github.com/metacubex/mihomo/constant"
	quic "github.com/qoke/mp-quic-go"
)

type MPQUICOption struct {
	BasicOption
	Name       string `proxy:"name"`
	Primary    string `proxy:"primary"`
	Secondary  string `proxy:"secondary,omitempty"`
	ServerName string `proxy:"servername"`
	CA         string `proxy:"ca"`
	Cert       string `proxy:"certificate"`
	Key        string `proxy:"private-key"`
}

type mpSession struct {
	conn  *quic.Conn
	mux   *mp.DatagramMux
	users int
	idle  *time.Timer
}

type mpProxy struct {
	*Base
	opt     MPQUICOption
	tls     *tls.Config
	mu      sync.Mutex
	session *mpSession
	closed  bool
}

func NewMPQUIC(o MPQUICOption) (ProxyAdapter, error) {
	if o.ServerName == "" || o.Primary == "" || o.Name == "" {
		return nil, fmt.Errorf("mpquic: name, servername and primary required")
	}
	for _, file := range []*string{&o.CA, &o.Cert, &o.Key} {
		if *file == "" {
			return nil, fmt.Errorf("mpquic: ca, certificate and private-key required")
		}
		*file = C.Path.Resolve(*file)
		if !C.Path.IsSafePath(*file) {
			return nil, C.Path.ErrNotSafePath(*file)
		}
	}
	cfg, err := mp.Credentials(o.CA, o.Cert, o.Key, o.ServerName)
	if err != nil {
		return nil, err
	}
	b := NewBase(BaseOption{Name: o.Name, Addr: o.Primary, Type: C.MPQUIC, ProviderName: o.ProviderName, UDP: true, Prefer: o.IPVersion})
	return &mpProxy{Base: b, opt: o, tls: cfg}, nil
}

// One session across streams and DATAGRAM flows. Never replay a failed
// application request, even when a subsequent dial can open a new session.
func (p *mpProxy) get(ctx context.Context) (*mpSession, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.session != nil && p.session.conn.Context().Err() == nil {
		if p.session.idle != nil {
			p.session.idle.Stop()
			p.session.idle = nil
		}
		p.session.users++
		return p.session, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	conn, err := mp.DialPaths(ctx, p.tls, p.opt.Primary, p.opt.Secondary)
	if err != nil {
		return nil, err
	}
	p.session = &mpSession{users: 1, conn: conn, mux: mp.NewDatagramMux(conn)}
	return p.session, nil
}

// Stop keepalives when the selector has moved on. Old streams may finish.
func (p *mpProxy) put(s *mpSession) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s.users--
	if s.users != 0 || p.closed || p.session != s {
		return
	}
	s.idle = time.AfterFunc(time.Minute, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if s.users == 0 && p.session == s {
			p.session = nil
			s.conn.CloseWithError(0, "idle")
		}
	})
}

type leasedStream struct {
	net.Conn
	release func()
}

func (c *leasedStream) Close() error { defer c.release(); return c.Conn.Close() }
func (c *leasedStream) CloseWrite() error {
	return c.Conn.(interface{ CloseWrite() error }).CloseWrite()
}

type leasedPackets struct {
	net.PacketConn
	release func()
}

func (c *leasedPackets) Close() error { defer c.release(); return c.PacketConn.Close() }

func (p *mpProxy) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	s, err := p.get(ctx)
	if err != nil {
		return nil, err
	}
	c, err := mp.DialStream(ctx, s.conn, metadata.RemoteAddress())
	if err != nil {
		p.put(s)
		return nil, err
	}
	return NewConn(&leasedStream{c, sync.OnceFunc(func() { p.put(s) })}, p), nil
}

func (p *mpProxy) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if err := p.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	s, err := p.get(ctx)
	if err != nil {
		return nil, err
	}
	pc, err := s.mux.Open()
	if err != nil {
		p.put(s)
		return nil, err
	}
	return NewPacketConn(&leasedPackets{pc, sync.OnceFunc(func() { p.put(s) })}, p), nil
}

func (p *mpProxy) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if p.session != nil {
		return p.session.conn.CloseWithError(0, "")
	}
	return nil
}
