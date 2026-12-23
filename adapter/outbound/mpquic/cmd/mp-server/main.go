// mp-server is the companion endpoint for the opt-in MPQUIC outbound.
// It speaks a distinct ALPN and must not replace an existing HY2 listener.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	mp "github.com/metacubex/mihomo/adapter/outbound/mpquic"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:8443", "UDP listen address")
	ca := flag.String("ca", "ca.crt", "private client CA bundle")
	cert := flag.String("cert", "server.crt", "server certificate chain")
	key := flag.String("key", "server.key", "server private key")
	flag.Parse()
	t, err := mp.Credentials(*ca, *cert, *key, "")
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err = mp.Serve(ctx, *addr, t); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
