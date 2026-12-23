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
	mu    sync.Mutex
	free  time.Time
	mbps  int
	limit time.Duration // FIFO serialization budget; zero means unlimited
}

func (s *benchSerializer) reserve(n int) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.free.Before(now) {
		s.free = now
	}
	next := s.free.Add(time.Duration(n*8) * time.Microsecond / time.Duration(s.mbps))
	// Drop before enqueue, without reserving link time for a discarded packet.
	if s.limit > 0 && next.Sub(now) > s.limit {
		return time.Time{}
	}
	s.free = next
	return s.free
}

// Only the secondary downlink worker changes seen and until. Faults are
// armed after path validation, and dropped packets consume wire capacity.
type benchFault struct {
	blackout       bool
	heavy          bool
	seen           int
	until          time.Time
	dropped, after atomic.Uint64
}

func (f *benchFault) drop() bool {
	f.seen++
	if f.heavy {
		return f.seen%3 == 0
	}
	if !f.blackout {
		return f.seen%6 == 0
	}
	if f.seen == 6 {
		f.until = time.Now().Add(500 * time.Millisecond)
		return true
	}
	return !f.until.IsZero() && time.Now().Before(f.until)
}

func shapedRelay(b *testing.B, server net.Addr, link *benchSerializer, rtt time.Duration, down, queueDrops *atomic.Uint64, fault *atomic.Pointer[benchFault]) string {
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
					var f *benchFault
					if dir == 1 && fault != nil {
						f = fault.Load()
						if f != nil && f.drop() {
							f.dropped.Add(1)
							continue
						}
					}
					n, err := pc.WriteToUDPAddrPort(p.data, p.dst)
					if err != nil {
						return
					}
					if dir == 1 {
						down.Add(uint64(n))
						if f != nil && !f.until.IsZero() {
							f.after.Add(uint64(n))
						}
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
			due := links[dir].reserve(n)
			if due.IsZero() {
				queueDrops.Add(1)
				continue
			}
			due = due.Add(rtt / 2)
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

type shapedCase struct {
	name              string
	firstM, firstMS   int
	secondM, secondMS int
	shared            bool
}

func benchShapedDownload(b *testing.B, size int) {
	for _, tc := range []shapedCase{
		{"direct_4M_40ms", 4, 40, 0, 0, false},
		{"direct_12M_250ms", 12, 250, 0, 0, false},
		{"dual_4M_40ms+4M_55ms", 4, 40, 4, 55, false},
		{"shared_4M_40ms+55ms", 4, 40, 4, 55, true},
		{"dual_4M_40ms+1M_250ms", 4, 40, 1, 250, false},
		{"dual_4M_40ms+1M_500ms", 4, 40, 1, 500, false},
		{"dual_4M_40ms+12M_250ms", 4, 40, 12, 250, false},
	} {
		b.Run(tc.name, func(b *testing.B) { runShapedCase(b, size, tc, "") })
	}
}

// Hold both rates and delays constant, vary only the secondary downlink.
// Its sixth datagram starts the impairment; blackout ends after 500 ms.
func BenchmarkImpairedDownload(b *testing.B) {
	tc := shapedCase{"dual_4M_40ms+2M_150ms", 4, 40, 2, 150, false}
	for _, mode := range []string{"clean", "loss_1in6", "blackout_500ms"} {
		b.Run(tc.name+"/"+mode, func(b *testing.B) { runShapedCase(b, 1<<20, tc, mode) })
	}
}

// The slow link is deliberately lossy enough to test whether admitting
// more out-of-order data can hurt the single in-order stream.
func BenchmarkSlowLoss(b *testing.B) {
	tc := shapedCase{"dual_14M_75ms+2M_320ms", 14, 75, 2, 320, false}
	for _, mode := range []string{"direct", "clean", "loss_1in3"} {
		x := tc
		if mode == "direct" {
			x.secondM = 0
		}
		b.Run(mode, func(b *testing.B) { runShapedCase(b, 2<<20, x, mode) })
	}
}

// Same shared downlink rate for both cases. Propagation time is separate
// from the shared tail-drop FIFO. Each direction has its own return link.
// Run -run '^$' -bench '^BenchmarkSharedQueue$' -benchtime=1x -count=3.
func BenchmarkSharedQueue(b *testing.B) {
	for _, limit := range []time.Duration{30 * time.Millisecond, 80 * time.Millisecond} {
		for _, tc := range []shapedCase{
			{"direct_14M_75ms", 14, 75, 0, 0, true},
			{"dual_14M_75ms+320ms", 14, 75, 14, 320, true},
		} {
			b.Run(limit.String()+"/"+tc.name, func(b *testing.B) {
				runQueueCase(b, 2<<20, tc, "", limit)
			})
		}
	}
}

func runShapedCase(b *testing.B, size int, tc shapedCase, mode string) {
	runQueueCase(b, size, tc, mode, 0)
}

func runQueueCase(b *testing.B, size int, tc shapedCase, mode string, limit time.Duration) {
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
	var direct, relay, queueA, queueB atomic.Uint64
	var fault atomic.Pointer[benchFault]
	var drops, recovered uint64
	link := &benchSerializer{mbps: tc.firstM}
	first := shapedRelay(b, ln.Addr(), link, time.Duration(tc.firstMS)*time.Millisecond, &direct, &queueA, nil)
	second := ""
	if tc.secondM != 0 {
		if !tc.shared {
			link = &benchSerializer{mbps: tc.secondM}
		}
		second = shapedRelay(b, ln.Addr(), link, time.Duration(tc.secondMS)*time.Millisecond, &relay, &queueB, &fault)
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
	if limit > 0 {
		link.mu.Lock()
		link.limit = limit // arm only after handshake and secondary validation
		link.mu.Unlock()
	}
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if mode == "loss_1in6" || mode == "blackout_500ms" || mode == "loss_1in3" {
			fault.Store(&benchFault{blackout: mode == "blackout_500ms", heavy: mode == "loss_1in3"})
		}
		benchStream(b, server, client, payload, received)
		b.StopTimer()
		if f := fault.Swap(nil); f != nil {
			drops += f.dropped.Load()
			recovered += f.after.Load()
		}
		if !bytes.Equal(received, payload) {
			b.Fatal("single-stream content mismatch")
		}
		if i+1 < b.N {
			b.StartTimer()
		}
	}
	if limit > 0 {
		b.ReportMetric(float64(queueA.Load())/float64(b.N), "direct-drops/op")
		b.ReportMetric(float64(queueB.Load())/float64(b.N), "relay-drops/op")
	}
	if mode != "" {
		b.ReportMetric(0, "direct-drops/op")
		b.ReportMetric(float64(drops)/float64(b.N), "relay-drops/op")
		if mode != "clean" && mode != "direct" && drops == 0 {
			b.Fatal("secondary path did not see enough traffic to exercise the impairment")
		}
		if mode == "blackout_500ms" {
			b.ReportMetric(float64(recovered)/float64(b.N), "relay-after-blackout-B/op")
		}
	}
	if m, ok := server.MultipathController().(*scheduler); ok {
		var holds uint64
		for id := range m.GetStatistics() {
			holds += m.streamHolds(id)
		}
		b.ReportMetric(float64(holds)/float64(b.N), "holds/op")
	}
	b.ReportMetric(float64(b.N)*float64(len(payload))*8/1e6/b.Elapsed().Seconds(), "goodput-Mbps")
	b.ReportMetric(float64(direct.Load()-beforeA)/float64(b.N), "direct-wire-B/op")
	b.ReportMetric(float64(relay.Load()-beforeB)/float64(b.N), "relay-wire-B/op")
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
