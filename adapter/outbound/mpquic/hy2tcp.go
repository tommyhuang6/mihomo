package mpquic

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	randv2 "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"time"

	quic "github.com/qoke/mp-quic-go"
	"github.com/qoke/mp-quic-go/quicvarint"
)

const (
	hy2TCPRequestType = 0x401
	hy2TCPMaxField    = 2048
	hy2TCPMaxPadding  = 4096
)

// HY2 uses a QUIC varint frame type for requests, but a single status byte for
// replies. Both prefixes are followed by two length-prefixed byte strings.
func writeHY2TCPFrame(w io.Writer, prefix uint64, field string, minPad, maxPad int) error {
	n := minPad + randv2.IntN(maxPad-minPad)
	b := quicvarint.Append(make([]byte, 0, 16+len(field)+n), prefix)
	b = quicvarint.Append(b, uint64(len(field)))
	b = append(b, field...)
	b = quicvarint.Append(b, uint64(n))
	padding := b[len(b) : len(b)+n]
	if _, err := rand.Read(padding); err != nil {
		return err
	}
	b = b[:len(b)+n]
	written, err := w.Write(b)
	if err == nil && written != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func validHY2Target(target string) bool {
	if len(target) == 0 || len(target) > hy2TCPMaxField || strings.ContainsAny(target, "\x00\r\n\t ") {
		return false
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n != 0
}

func writeHY2Request(w io.Writer, target string) error {
	if !validHY2Target(target) {
		return errFrame
	}
	return writeHY2TCPFrame(w, hy2TCPRequestType, target, 64, 512)
}

func writeHY2Response(w io.Writer, ok bool) error {
	if !ok {
		return writeHY2TCPFrame(w, 1, "dial failed", 128, 1024)
	}
	return writeHY2TCPFrame(w, 0, "", 128, 1024)
}

// Never buffer past the header: the next byte can be application payload.
func readHY2TCPField(r io.Reader) (string, error) {
	br := quicvarint.NewReader(r)
	n, err := quicvarint.Read(br)
	if err != nil {
		return "", err
	}
	if n > hy2TCPMaxField {
		return "", errFrame
	}
	b := make([]byte, int(n))
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	padding, err := quicvarint.Read(br)
	if err != nil {
		return "", err
	}
	if padding > hy2TCPMaxPadding {
		return "", errFrame
	}
	if _, err := io.CopyN(io.Discard, r, int64(padding)); err != nil {
		return "", err
	}
	return string(b), nil
}

func readHY2Request(r io.Reader) (string, error) {
	frame, err := quicvarint.Read(quicvarint.NewReader(r))
	if err != nil {
		return "", err
	}
	if frame != hy2TCPRequestType {
		return "", errFrame
	}
	target, err := readHY2TCPField(r)
	if err != nil {
		return "", err
	}
	if !validHY2Target(target) {
		return "", errFrame
	}
	return target, nil
}

func readHY2Response(r io.Reader) error {
	var status [1]byte
	if _, err := io.ReadFull(r, status[:]); err != nil {
		return err
	}
	if status[0] > 1 {
		return errFrame
	}
	if _, err := readHY2TCPField(r); err != nil {
		return err
	}
	if status[0] != 0 {
		return errors.New("hy2: relay rejected destination or dial failed")
	}
	return nil
}

// DialHY2Stream may only be called after successful HTTP/3 authentication.
func DialHY2Stream(ctx context.Context, c *quic.Conn, target string) (net.Conn, error) {
	if !validHY2Target(target) {
		return nil, errFrame
	}
	st := c.ConnectionState()
	if !st.SupportsMultipath || !st.TLS.HandshakeComplete || st.TLS.Version != tls.VersionTLS13 ||
		st.TLS.NegotiatedProtocol != "h3" || len(st.TLS.VerifiedChains) == 0 {
		return nil, errors.New("hy2: verified multipath HTTP/3 session required")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	abort := func() { s.CancelRead(1); s.CancelWrite(1) }
	stop := context.AfterFunc(ctx, abort)
	if err = writeHY2Request(s, target); err == nil {
		err = readHY2Response(s)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if err != nil {
		abort()
		return nil, err
	}
	return &streamConn{Stream: s, c: c}, nil
}
