package mpquic

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

func TestBenchLimits(t *testing.T) {
	for _, n := range []int{-1, 0, benchLimit + 1} {
		if _, err := benchTarget(n, false); err == nil {
			t.Fatalf("accepted length %d", n)
		}
	}
	if _, err := benchTarget(benchLimit, true); err != nil {
		t.Fatal(err)
	}
	if serveBenchmark(t.Context(), nil, "example.org:443") {
		t.Fatal("normal proxy request intercepted")
	}
	if _, err := Benchmark(t.Context(), nil, 1, false); err == nil {
		t.Fatal("probe without a session")
	}
}

func TestAuthenticatedBench(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	sid, sp := localIdentity(t, x509.ExtKeyUsageServerAuth)
	cid, cp := localIdentity(t, x509.ExtKeyUsageClientAuth)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{sid}, NextProtos: []string{ALPN},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cp,
	}, Config())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := quic.DialAddr(ctx, ln.Addr().String(), &tls.Config{
		Certificates: []tls.Certificate{cid}, NextProtos: []string{ALPN},
		RootCAs: sp, ServerName: "mp.test",
	}, Config())
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer server.CloseWithError(0, "")
	go func() {
		for {
			s, err := server.AcceptStream(ctx)
			if err != nil {
				return
			}
			serveTCP(server.Context(), s)
		}
	}()
	for _, target := range []string{benchPrefix, benchPrefix + "\x00\x00\x00\x00\x00", benchPrefix + "\x01\xff\xff\xff\xff"} {
		if c, err := DialStream(ctx, client, target); err == nil {
			c.Close()
			t.Fatal("accepted malformed probe")
		}
	}
	for _, upload := range []bool{false, true} {
		if elapsed, err := Benchmark(ctx, client, (128<<10)+3, upload); err != nil || elapsed <= 0 {
			t.Fatalf("upload=%v: elapsed=%v err=%v", upload, elapsed, err)
		}
	}
}
