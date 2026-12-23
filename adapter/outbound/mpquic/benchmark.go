package mpquic

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

const (
	// Reserved stream target, deliberately not a valid host:port. Never dial it.
	benchPrefix  = "\x00mp-bench/1\x00"
	benchLimit   = 8 << 20
	benchTimeout = 20 * time.Second
)

var (
	benchZeroes [16 << 10]byte
	benchSlot   = make(chan struct{}, 1)
)

func benchTarget(n int, upload bool) (string, error) {
	if n <= 0 || n > benchLimit {
		return "", errors.New("mpquic: benchmark length outside 1..8388608 bytes")
	}
	var fields [5]byte
	if upload {
		fields[0] = 1
	}
	binary.BigEndian.PutUint32(fields[1:], uint32(n))
	return benchPrefix + string(fields[:]), nil
}

// Fixed memory regardless of probe size. QUIC does not compress stream data.
func writeBench(w io.Writer, size int) error {
	for size > 0 {
		n := min(size, len(benchZeroes))
		written, err := w.Write(benchZeroes[:n])
		if err != nil {
			return err
		}
		if written != n {
			return io.ErrShortWrite
		}
		size -= n
	}
	return nil
}

// Called only after Serve has verified the client certificate, ALPN and
// multipath. One active probe per server; no sockets or DNS lookups.
func serveBenchmark(ctx context.Context, s *quic.Stream, target string) bool {
	fields, match := strings.CutPrefix(target, benchPrefix)
	if !match {
		return false
	}
	if len(fields) != 5 || fields[0] > 1 {
		s.Write([]byte{1})
		return true
	}
	n := binary.BigEndian.Uint32([]byte(fields[1:]))
	if n == 0 || n > benchLimit || ctx.Err() != nil {
		s.Write([]byte{1})
		return true
	}
	select {
	case benchSlot <- struct{}{}:
		defer func() { <-benchSlot }()
	default:
		s.Write([]byte{1})
		return true
	}
	s.SetDeadline(time.Now().Add(benchTimeout))
	if _, err := s.Write([]byte{0}); err != nil {
		return true
	}
	if fields[0] == 1 {
		// Do not count the sender's local QUIC buffer as delivered bytes.
		if _, err := io.CopyN(io.Discard, s, int64(n)); err == nil {
			s.Write([]byte{0})
		}
	} else if err := writeBench(s, int(n)); err != nil {
		s.CancelWrite(1)
	}
	return true
}

// Benchmark measures an explicit single-stream transfer over an established
// authenticated session. Elapsed time includes request/response latency, not
// the QUIC handshake. A short read or an unconfirmed upload is not a result.
func Benchmark(ctx context.Context, c *quic.Conn, bytes int, upload bool) (time.Duration, error) {
	target, err := benchTarget(bytes, upload)
	if err != nil {
		return 0, err
	}
	if c == nil {
		return 0, errors.New("mpquic: no session")
	}
	if state := c.ConnectionState(); state.TLS.NegotiatedProtocol != ALPN || len(state.TLS.VerifiedChains) == 0 {
		return 0, errors.New("mpquic: authenticated session required")
	}
	ctx, cancel := context.WithTimeout(ctx, benchTimeout)
	defer cancel()
	start := time.Now()
	stream, err := DialStream(ctx, c, target)
	if err != nil {
		return 0, err
	}
	defer stream.Close()
	deadline, _ := ctx.Deadline()
	if err = stream.SetDeadline(deadline); err != nil {
		return 0, err
	}
	stop := context.AfterFunc(ctx, func() { stream.SetDeadline(time.Now()) })
	defer stop()
	if upload {
		if err = writeBench(stream, bytes); err == nil {
			var ack [1]byte
			if _, err = io.ReadFull(stream, ack[:]); err == nil && ack[0] != 0 {
				err = errFrame
			}
		}
	} else {
		_, err = io.CopyN(io.Discard, stream, int64(bytes))
	}
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err != nil {
		return 0, err
	}
	return time.Since(start), nil
}
