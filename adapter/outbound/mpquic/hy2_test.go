package mpquic

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

func TestHY2RejectInvalidConfig(t *testing.T) {
	for _, s := range []string{"", " ", "key\r\n", "a\nb"} {
		if validHY2Secret(s) {
			t.Fatal("accepted invalid credential")
		}
	}
	if !errors.Is(ServeHY2(t.Context(), "127.0.0.1:0", &tls.Config{}, "test"), errHY2Auth) {
		t.Fatal("server did not require client trust")
	}
}

// Test only local sockets. The echo callbacks stand in for the final
// public Internet dial. No change to the production public-address ACL.
func TestHY2OverMultipath(t *testing.T) {
	for _, ok := range []bool{true, false} {
		name := "valid"
		if !ok {
			name = "wrong-password"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			serverCert, serverRoots := localIdentity(t, x509.ExtKeyUsageServerAuth)
			clientCert, clientRoots := localIdentity(t, x509.ExtKeyUsageClientAuth)
			ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{serverCert}, ClientCAs: clientRoots, ClientAuth: tls.RequireAndVerifyClientCert, NextProtos: []string{HY2ALPN},
			}, Config())
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			a, b := loopbackRelay(t, ln.Addr()), loopbackRelay(t, ln.Addr())
			c, err := DialPaths(ctx, &tls.Config{
				Certificates: []tls.Certificate{clientCert}, RootCAs: serverRoots, ServerName: "mp.test", NextProtos: []string{HY2ALPN},
			}, a.addr, b.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseWithError(0, "")
			s, err := ln.Accept(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer s.CloseWithError(0, "")
			tcp := func(_ context.Context, stream *quic.Stream) {
				defer stream.Close()
				defer stream.CancelRead(0)
				target, err := readHY2Request(stream)
				if err != nil || target != "example.com:443" {
					return
				}
				if writeHY2Response(stream, true) != nil {
					return
				}
				_, _ = io.Copy(stream, stream)
			}
			udp := func(c *quic.Conn) {
				var a hy2Assembler
				for {
					packet, err := c.ReceiveDatagram(c.Context())
					if err != nil {
						return
					}
					id, target, body, err := a.Push(packet)
					if err != nil {
						return
					}
					if body != nil {
						_ = sendHY2(c.SendDatagram, 10, id, target, body)
						return
					}
				}
			}
			go serveHY2Conn(s, "test-key", tcp, udp)
			if !ok {
				if err := AuthHY2(ctx, c, "bad-key"); !errors.Is(err, errHY2Auth) {
					t.Fatalf("bad auth: %v", err)
				}
				if stream, err := DialHY2Stream(ctx, c, "example.com:443"); err == nil {
					stream.Close()
					t.Fatal("TCP accepted without authentication")
				}
				return
			}
			if err := AuthHY2(ctx, c, "test-key"); err != nil {
				t.Fatal(err)
			}
			for !bothActive(c) || !bothActive(s) {
				select {
				case <-ctx.Done():
					t.Fatal("missing dual path")
				case <-time.After(5 * time.Millisecond):
				}
			}
			stream, err := DialHY2Stream(ctx, c, "example.com:443")
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			deadline, _ := ctx.Deadline()
			stream.SetDeadline(deadline)
			payload := bytes.Repeat([]byte("HY2/MP"), 400)
			if _, err := stream.Write(payload); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(stream, got); err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("TCP echo: %v", err)
			}
			pc, err := NewHY2DatagramMux(c).Open()
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			pc.SetDeadline(deadline)
			target := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 37), Port: 9999}
			if _, err := pc.WriteTo(payload, target); err != nil {
				t.Fatal(err)
			}
			clear(got)
			n, from, err := pc.ReadFrom(got)
			if err != nil || n != len(payload) || from.String() != target.String() || !bytes.Equal(got, payload) {
				t.Fatalf("UDP echo: n=%d addr=%v err=%v", n, from, err)
			}
		})
	}
}
