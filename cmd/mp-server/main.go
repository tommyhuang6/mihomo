//go:build with_mpquic

// mp-server is the companion endpoint for the opt-in MPQUIC outbound.
// It speaks a distinct ALPN and must not replace an existing HY2 listener.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	mp "github.com/metacubex/mihomo/adapter/outbound/mpquic"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:8443", "UDP listen address")
	ca := flag.String("ca", "ca.crt", "private client CA bundle")
	cert := flag.String("cert", "server.crt", "server certificate chain")
	key := flag.String("key", "server.key", "server private key")
	hy2 := flag.String("hy2-password-file", "", "use HY2 framing plus mandatory multipath and mutual TLS on a dedicated port")
	var opts mp.ServerOptions
	flag.BoolVar(&opts.Handover, "handover", false, "reserve extra QUIC path IDs for rapid network changes")
	flag.UintVar(&opts.AccessMbps, "access-mbps", 0, "optional shared download capacity hint in Mbps, not a cap (dedicated client only)")
	flag.Parse()
	t, err := mp.Credentials(*ca, *cert, *key, "")
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *hy2 != "" {
		b, e := os.ReadFile(*hy2)
		if e != nil {
			log.Fatal(e)
		}
		password := strings.TrimSpace(string(b))
		if len(password) < 16 {
			log.Fatal("hy2-mp: expected a strong, independent password")
		}
		err = opts.ServeHY2(ctx, *addr, t, password)
	} else {
		err = opts.Serve(ctx, *addr, t)
	}
	if err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
