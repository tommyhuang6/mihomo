//go:build with_mpquic

package outbound

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mp "github.com/metacubex/mihomo/adapter/outbound/mpquic"
	C "github.com/metacubex/mihomo/constant"
	quic "github.com/qoke/mp-quic-go"
)

type MPQUICOption struct {
	BasicOption
	Name           string   `proxy:"name"`
	Primary        string   `proxy:"primary"`
	Secondary      string   `proxy:"secondary,omitempty"`
	PathMode       string   `proxy:"path-mode,omitempty"`
	FallbackGroup  string   `proxy:"fallback-group,omitempty"`
	RelayGroup     string   `proxy:"relay-group,omitempty"`
	Candidates     []string `proxy:"candidates,omitempty"`
	CandidateNames []string `proxy:"candidate-names,omitempty"`
	Tolerance      int      `proxy:"tolerance,omitempty"`
	Interval       int      `proxy:"interval,omitempty"`
	Status         string   `proxy:"status-address,omitempty"`
	TokenFile      string   `proxy:"status-token-file,omitempty"`
	HY2File        string   `proxy:"hy2-password-file,omitempty"`
	ServerName     string   `proxy:"servername"`
	CA             string   `proxy:"ca"`
	Cert           string   `proxy:"certificate"`
	Key            string   `proxy:"private-key"`
}

type mpSession struct {
	conn  *quic.Conn
	mux   *mp.DatagramMux
	users int
	idle  *time.Timer
}

type mpProxy struct {
	*Base
	opt         MPQUICOption
	tls         *tls.Config
	mu          sync.Mutex
	session     *mpSession
	active      atomic.Pointer[quic.Conn] // UI reads must not wait for a dial under mu
	closed      bool
	stopStatus  func()
	password    string
	policy      mp.GroupPolicy
	selection   *mp.PathSelection
	dialHistory mp.DialHistory // serialized by mu, scoped to this candidate list
}

func mpSecret(file string) (string, error) {
	if file == "" {
		return "", nil
	}
	path := C.Path.Resolve(file)
	if !C.Path.IsSafePath(path) {
		return "", C.Path.ErrNotSafePath(path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	val := strings.TrimSpace(string(b))
	if len(val) < 16 || len(val) > 1024 || strings.ContainsAny(val, "\r\n\x00") {
		return "", fmt.Errorf("mpquic: invalid secret file")
	}
	return val, nil
}

func NewMPQUIC(o MPQUICOption) (ProxyAdapter, error) {
	return newMPQUIC(o, 0)
}

func newMPQUIC(o MPQUICOption, automatic int) (ProxyAdapter, error) {
	if o.ServerName == "" || o.Primary == "" || o.Name == "" {
		return nil, fmt.Errorf("mpquic: name, servername and primary required")
	}
	if o.PathMode != "" && o.PathMode != "aggregate" && o.PathMode != "fallback" {
		return nil, fmt.Errorf("mpquic: path-mode must be aggregate or fallback")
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
	if o.Secondary != "" {
		if len(o.Candidates) != 0 {
			return nil, fmt.Errorf("mpquic: choose secondary or candidates, not both")
		}
		o.Candidates = []string{o.Secondary}
	}
	if o.Interval < 0 || o.Interval > 86400 || o.Tolerance < 0 || o.Tolerance > 60000 {
		return nil, fmt.Errorf("mpquic: invalid probe interval or tolerance")
	}
	var selection *mp.PathSelection
	if automatic > 0 {
		if err := mp.ValidateSelectionRelays(o.Primary, o.Candidates, automatic); err != nil {
			return nil, err
		}
		selection = mp.NewPathSelection(automatic)
	} else if err := mp.ValidateRelays(o.Primary, o.Candidates); err != nil {
		return nil, err
	}
	password, err := mpSecret(o.HY2File)
	if err != nil {
		return nil, err
	}
	if password != "" {
		cfg.NextProtos = []string{mp.HY2ALPN}
	}
	token, err := mpSecret(o.TokenFile)
	if err != nil {
		return nil, err
	}
	if len(o.CandidateNames) > 0 && len(o.CandidateNames) != len(o.Candidates) {
		return nil, fmt.Errorf("mpquic: expected one name per candidate")
	}
	stop, err := mp.StartStatusNamed(o.Status, token, o.CandidateNames)
	if err != nil {
		return nil, err
	}
	b := NewBase(BaseOption{Name: o.Name, Addr: o.Primary, Type: C.MPQUIC, ProviderName: o.ProviderName, UDP: true, Prefer: o.IPVersion})
	return &mpProxy{Base: b, opt: o, selection: selection, tls: cfg, stopStatus: stop, password: password}, nil
}

// ActivePathName is display-only: it must not feed back into group selection.
func (p *mpProxy) ActivePathName(primary string) string {
	index, ok := mp.ActiveCandidate(p.active.Load())
	if !ok || index < 0 || index > len(p.opt.CandidateNames) {
		return ""
	}
	if index == 0 {
		return primary
	}
	return p.opt.CandidateNames[index-1]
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
	if p.opt.Status != "" {
		ctx = mp.WithStatus(ctx)
	}
	if p.opt.PathMode == "fallback" {
		ctx = mp.WithFallback(ctx)
	}
	if p.policy != nil {
		ctx = mp.WithGroupPolicy(ctx, p.policy)
		ctx = mp.WithDialHistory(ctx, &p.dialHistory)
		if p.selection != nil {
			ctx = mp.WithPathSelection(ctx, p.selection)
		}
	} else if p.opt.FallbackGroup != "" || p.opt.RelayGroup != "" {
		return nil, fmt.Errorf("mpquic: unbound groups; define the node in the main proxies list")
	}
	conn, err := mp.DialCandidates(ctx, p.tls, p.opt.Primary, p.opt.Candidates, time.Duration(p.opt.Tolerance)*time.Millisecond, time.Duration(p.opt.Interval)*time.Second)
	if err != nil {
		return nil, err
	}
	newMux := mp.NewDatagramMux
	if p.password != "" {
		if err := mp.AuthHY2(ctx, conn, p.password); err != nil {
			conn.CloseWithError(1, "auth")
			return nil, err
		}
		newMux = mp.NewHY2DatagramMux
	}
	p.session = &mpSession{users: 1, conn: conn, mux: newMux(conn)}
	p.active.Store(conn)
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
			p.active.Store(nil)
			p.session = nil
			s.conn.CloseWithError(0, "idle")
		}
	})
}

type leasedStream struct {
	net.Conn
	release func()
	session *quic.Conn
}

func (c *leasedStream) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	mp.RecordGoodput(c.session, 0, n)
	return n, err
}
func (c *leasedStream) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	mp.RecordGoodput(c.session, n, 0)
	return n, err
}
func (c *leasedStream) Close() error { defer c.release(); return c.Conn.Close() }
func (c *leasedStream) CloseWrite() error {
	return c.Conn.(interface{ CloseWrite() error }).CloseWrite()
}

type leasedPackets struct {
	net.PacketConn
	release func()
	session *quic.Conn
}

func (c *leasedPackets) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := c.PacketConn.ReadFrom(b)
	mp.RecordGoodput(c.session, 0, n)
	return n, a, err
}
func (c *leasedPackets) WriteTo(b []byte, a net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(b, a)
	mp.RecordGoodput(c.session, n, 0)
	return n, err
}
func (c *leasedPackets) Close() error { defer c.release(); return c.PacketConn.Close() }

func (p *mpProxy) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	s, err := p.get(ctx)
	if err != nil {
		return nil, err
	}
	dial := mp.DialStream
	if p.password != "" {
		dial = mp.DialHY2Stream
	}
	c, err := dial(ctx, s.conn, metadata.RemoteAddress())
	if err != nil {
		p.put(s)
		return nil, err
	}
	return NewConn(&leasedStream{c, sync.OnceFunc(func() { p.put(s) }), s.conn}, p), nil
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
	return NewPacketConn(&leasedPackets{pc, sync.OnceFunc(func() { p.put(s) }), s.conn}, p), nil
}

func (p *mpProxy) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	p.active.Store(nil)
	p.stopStatus()
	if p.session != nil {
		return p.session.conn.CloseWithError(0, "")
	}
	return nil
}
