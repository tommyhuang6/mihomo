package mpquic

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	quic "github.com/qoke/mp-quic-go"
	"github.com/qoke/mp-quic-go/http3"
	"github.com/qoke/mp-quic-go/quicvarint"
)

// HY2ALPN enables Hysteria v2 application framing on a separate, mandatory
// multipath + mTLS endpoint. It never downgrades to a single-path peer.
const HY2ALPN = "h3"

var errHY2Auth = errors.New("hy2-mp: authentication or transport requirements not met")

func validHY2Secret(s string) bool {
	return len(s) > 0 && len(s) <= 1024 && s == strings.TrimSpace(s) && !strings.ContainsAny(s, "\x00\r\n")
}

func hy2TransportOK(c *quic.Conn) bool {
	state := c.ConnectionState()
	return state.SupportsMultipath && state.TLS.NegotiatedProtocol == HY2ALPN &&
		state.TLS.Version == tls.VersionTLS13 && len(state.TLS.VerifiedChains) > 0 &&
		state.SupportsDatagrams.Local && state.SupportsDatagrams.Remote
}

// AuthHY2 must succeed exactly once before using the connection for proxying.
// Enable DATAGRAM at the QUIC layer only: HY2 does not use RFC 9297 framing.
func AuthHY2(ctx context.Context, c *quic.Conn, password string) error {
	if !validHY2Secret(password) || !hy2TransportOK(c) {
		return errHY2Auth
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
	if err != nil {
		return err
	}
	r.Header.Set("Hysteria-Auth", password)
	r.Header.Set("Hysteria-CC-RX", "0")
	r.Header.Set("Hysteria-Padding", rand.Text())
	tr := &http3.Transport{MaxResponseHeaderBytes: 16 << 10}
	resp, err := tr.NewClientConn(c).RoundTrip(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 233 || resp.Header.Get("Hysteria-UDP") != "true" {
		return errHY2Auth
	}
	return nil
}

func NewHY2DatagramMux(c *quic.Conn) *DatagramMux {
	return newDatagramMux(c, true)
}

func ServeHY2(ctx context.Context, addr string, config *tls.Config, password string) error {
	return (ServerOptions{}).ServeHY2(ctx, addr, config, password)
}

func (o ServerOptions) ServeHY2(ctx context.Context, addr string, config *tls.Config, password string) error {
	if !validHY2Secret(password) || config == nil || config.ClientCAs == nil || config.GetConfigForClient != nil {
		return errHY2Auth
	}
	tc := config.Clone()
	tc.NextProtos = []string{HY2ALPN}
	tc.ClientAuth = tls.RequireAndVerifyClientCert
	tc.MinVersion = tls.VersionTLS13
	cfg := o.config()
	cfg.MaxIncomingStreams = 128
	cfg.MaxIncomingUniStreams = 8 // control and QPACK streams must be allowed
	ln, err := quic.ListenAddr(addr, tc, cfg)
	if err != nil {
		return err
	}
	defer ln.Close()
	leases := make(chan struct{}, 16)
	for {
		c, err := ln.Accept(ctx)
		if err != nil {
			return err
		}
		if !hy2TransportOK(c) {
			c.CloseWithError(1, "multipath required")
			continue
		}
		select {
		case leases <- struct{}{}:
			go func(c *quic.Conn) {
				defer func() { <-leases }()
				go auditPaths(c)
				serveHY2Conn(c, password, serveHY2TCP, serveHY2UDP)
			}(c)
		default:
			c.CloseWithError(2, "busy")
		}
	}
}

func serveHY2UDP(c *quic.Conn) {
	var a hy2Assembler
	serveUDPWith(c, a.Push, func(c *quic.Conn, id uint32, target string, b []byte) error {
		return sendHY2(c.SendDatagram, nextMessage.Add(1), id, target, b)
	})
}

func serveHY2TCP(ctx context.Context, s *quic.Stream) {
	defer s.CancelRead(0)
	defer s.Close()
	target, err := readHY2Request(s)
	if err != nil {
		return
	}
	dst, err := dial(ctx, "tcp", target)
	if err != nil {
		_ = writeHY2Response(s, false)
		return
	}
	defer dst.Close()
	if writeHY2Response(s, true) != nil {
		return
	}
	s.SetDeadline(time.Time{})
	pipeTCP(ctx, s, dst)
}

// Accept only the HY2 frame on authenticated streams. Peek leaves the full
// request intact for either the H3 parser or the TCP codec.
func hy2FrameType(s *quic.Stream) (uint64, error) {
	var buf [8]byte
	if _, err := s.Peek(buf[:1]); err != nil {
		return 0, err
	}
	n := 1 << (buf[0] >> 6)
	if _, err := s.Peek(buf[:n]); err != nil {
		return 0, err
	}
	typ, _, err := quicvarint.Parse(buf[:n])
	return typ, err
}

func serveHY2Conn(c *quic.Conn, password string, tcp func(context.Context, *quic.Stream), udp func(*quic.Conn)) {
	defer c.CloseWithError(0, "")
	if !hy2TransportOK(c) || !validHY2Secret(password) {
		return
	}
	var authed atomic.Bool
	expire := time.AfterFunc(12*time.Second, func() {
		if !authed.Load() {
			c.CloseWithError(1, "timeout")
		}
	})
	defer expire.Stop()
	srv := &http3.Server{MaxHeaderBytes: 16 << 10, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Host != "hysteria" || r.URL.RequestURI() != "/auth" ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get("Hysteria-Auth")), []byte(password)) != 1 {
			http.NotFound(w, r)
			return
		}
		if authed.CompareAndSwap(false, true) {
			expire.Stop()
			go udp(c)
		}
		w.Header().Set("Hysteria-UDP", "true")
		w.Header().Set("Hysteria-CC-RX", "auto")
		w.Header().Set("Hysteria-Padding", rand.Text())
		w.WriteHeader(233)
	})}
	h3, err := srv.NewRawServerConn(c)
	if err != nil {
		return
	}
	go func() {
		for {
			stream, err := c.AcceptUniStream(c.Context())
			if err != nil {
				return
			}
			go h3.HandleUnidirectionalStream(stream)
		}
	}()
	for {
		s, err := c.AcceptStream(c.Context())
		if err != nil {
			return
		}
		go func(s *quic.Stream) {
			s.SetDeadline(time.Now().Add(12 * time.Second))
			typ, err := hy2FrameType(s)
			if err != nil || (typ == hy2TCPRequestType && !authed.Load()) {
				s.CancelRead(1)
				s.CancelWrite(1)
				return
			}
			if typ == hy2TCPRequestType {
				tcp(c.Context(), s)
				return
			}
			h3.HandleRequestStream(s)
		}(s)
	}
}
