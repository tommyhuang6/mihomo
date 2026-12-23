package mpquic

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

func benchIdentity(b *testing.B, usage x509.ExtKeyUsage) (tls.Certificate, *x509.CertPool) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(int64(usage)),
		NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"mp.test"}, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		b.Fatal(err)
	}
	leaf, err = x509.ParseCertificate(der)
	if err != nil {
		b.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

type shapedDatagram struct {
	due  time.Time
	dst  netip.AddrPort
	data []byte
}

// Reserve serialization time, not propagation time. Sharing this object
// makes two downlinks compete for a single FIFO transmission budget.
type benchSerializer struct {
	mu   sync.Mutex
	free time.Time
	mbps int
}

func (s *benchSerializer) reserve(n int) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now := time.Now(); s.free.Before(now) {
		s.free = now
	}
	s.free = s.free.Add(time.Duration(n*8) * time.Microsecond / time.Duration(s.mbps))
	return s.free
}

func shapedRelay(b *testing.B, server net.Addr, link *benchSerializer, rtt time.Duration, down *atomic.Uint64) string {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	dst := server.(*net.UDPAddr).AddrPort()
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	ctx, cancel := context.WithCancel(b.Context())
	var wg sync.WaitGroup
	b.Cleanup(func() {
		cancel()
		pc.Close()
		wg.Wait()
	})
	var queues [2]chan shapedDatagram
	for dir := range queues {
		queues[dir] = make(chan shapedDatagram, 1024)
		wg.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case p := <-queues[dir]:
					if delay := time.Until(p.due); delay > 0 {
						select {
						case <-ctx.Done():
							return
						case <-time.After(delay):
						}
					}
					n, err := pc.WriteToUDPAddrPort(p.data, p.dst)
					if err != nil {
						return
					}
					if dir == 1 {
						down.Add(uint64(n))
					}
				}
			}
		})
	}
	wg.Go(func() {
		var client netip.AddrPort
		links := [2]*benchSerializer{{mbps: link.mbps}, link} // private uplink
		var buf [65535]byte
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			dir, target := 0, dst
			if from == dst {
				if !client.IsValid() {
					continue
				}
				dir, target = 1, client
			} else if !client.IsValid() {
				client = from
			} else if client != from {
				continue
			}
			due := links[dir].reserve(n).Add(rtt / 2)
			select {
			case queues[dir] <- shapedDatagram{due, target, bytes.Clone(buf[:n])}:
			case <-ctx.Done():
				return
			}
		}
	})
	return pc.LocalAddr().String()
}

// Run with -run '^$' -bench '^BenchmarkShapedDownload$' -benchtime=1x
// -count=3 for independent cold connections; setup and verification are untimed.
func BenchmarkShapedDownload(b *testing.B) {
	benchShapedDownload(b, 1<<20)
}

func BenchmarkShapedLargeDownload(b *testing.B) {
	benchShapedDownload(b, 4<<20)
}

func benchShapedDownload(b *testing.B, size int) {
	for _, tc := range []struct {
		name              string
		firstM, firstMS   int
		secondM, secondMS int
		shared            bool
	}{
		{"direct_4M_40ms", 4, 40, 0, 0, false},
		{"direct_12M_250ms", 12, 250, 0, 0, false},
		{"dual_4M_40ms+4M_55ms", 4, 40, 4, 55, false},
		{"shared_4M_40ms+55ms", 4, 40, 4, 55, true},
		{"dual_4M_40ms+1M_250ms", 4, 40, 1, 250, false},
		{"dual_4M_40ms+1M_500ms", 4, 40, 1, 500, false},
		{"dual_4M_40ms+12M_250ms", 4, 40, 12, 250, false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			sid, sp := benchIdentity(b, x509.ExtKeyUsageServerAuth)
			cid, cp := benchIdentity(b, x509.ExtKeyUsageClientAuth)
			ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{sid}, NextProtos: []string{ALPN},
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cp,
			}, Config())
			if err != nil {
				b.Fatal(err)
			}
			defer ln.Close()
			var direct, relay atomic.Uint64
			link := &benchSerializer{mbps: tc.firstM}
			first := shapedRelay(b, ln.Addr(), link, time.Duration(tc.firstMS)*time.Millisecond, &direct)
			second := ""
			if tc.secondM != 0 {
				if !tc.shared {
					link = &benchSerializer{mbps: tc.secondM}
				}
				second = shapedRelay(b, ln.Addr(), link, time.Duration(tc.secondMS)*time.Millisecond, &relay)
			}
			ctx, cancel := context.WithTimeout(b.Context(), 10*time.Second)
			defer cancel()
			client, err := DialPaths(ctx, &tls.Config{
				Certificates: []tls.Certificate{cid}, NextProtos: []string{ALPN},
				RootCAs: sp, ServerName: "mp.test",
			}, first, second)
			if err != nil {
				b.Fatal(err)
			}
			defer client.CloseWithError(0, "")
			server, err := ln.Accept(ctx)
			if err != nil {
				b.Fatal(err)
			}
			defer server.CloseWithError(0, "")
			for second != "" && (!bothActive(client) || !bothActive(server)) {
				select {
				case <-ctx.Done():
					b.Fatal("second path never validated")
				case <-time.After(10 * time.Millisecond):
				}
			}
			payload := make([]byte, size)
			rand.Read(payload)
			received := make([]byte, len(payload))
			beforeA, beforeB := direct.Load(), relay.Load()
			b.SetBytes(int64(len(payload)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				benchStream(b, server, client, payload, received)
				b.StopTimer()
				if !bytes.Equal(received, payload) {
					b.Fatal("single-stream content mismatch")
				}
				if i+1 < b.N {
					b.StartTimer()
				}
			}
			b.ReportMetric(float64(b.N)*float64(len(payload))*8/1e6/b.Elapsed().Seconds(), "goodput-Mbps")
			b.ReportMetric(float64(direct.Load()-beforeA)/float64(b.N), "direct-wire-B/op")
			b.ReportMetric(float64(relay.Load()-beforeB)/float64(b.N), "relay-wire-B/op")
		})
	}
}

func benchStream(b *testing.B, server, client *quic.Conn, payload, received []byte) {
	ctx, cancel := context.WithTimeout(b.Context(), 30*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	w, err := server.OpenStreamSync(ctx)
	if err != nil {
		b.Fatal(err)
	}
	w.SetWriteDeadline(deadline)
	sent := make(chan error, 1)
	go func() {
		_, err := w.Write(payload)
		if err == nil {
			err = w.Close()
		}
		sent <- err
	}()
	r, err := client.AcceptStream(ctx)
	if err != nil {
		b.Fatal(err)
	}
	r.SetReadDeadline(deadline)
	if _, err := io.ReadFull(r, received); err != nil {
		b.Fatal(err)
	}
	if n, err := r.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		b.Fatalf("unexpected stream ending n=%d err=%v", n, err)
	}
	if err := <-sent; err != nil {
		b.Fatal(err)
	}
}
