# Experimental MPQUIC outbound (opt-in)

Base: MetaCubeX/mihomo v1.19.35. No replacement for HY2, no changes to
fallback, URL testing, or the root dependency graph. This is a separate
client/server protocol (`mihomo-mp/1`) over the IETF multipath implementation
in qoke/mp-quic-go v0.3.1, **not** wire-compatible with Hysteria. The original
HY2 port, TLS config and credentials must remain separate. Do not deploy this
experiment as a public multi-user service.

## Build

Use a **fresh checkout** and Go 1.26+ (tested with Go 1.27 on Linux arm64).
The workspace is local to the opt-in build. Do not commit generated workspace
files, certificates, runtime configuration or binaries.

```sh
go work init . ./adapter/outbound/mpquic
go work edit -go=1.26.0
(cd adapter/outbound/mpquic && go vet ./... && go test -v -count=3 ./...)
CGO_ENABLED=0 go build -trimpath -o mp-server ./adapter/outbound/mpquic/cmd/mp-server
CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -trimpath -tags with_mpquic -o mihomo-mp .
# Unmodified dependency selection and no MPQUIC support in the regular build:
GOWORK=off go build -o mihomo-stock .
```

The two endpoints require a dedicated private trust bundle (or the exact
self-signed peer leaf), separate client/server certificates with the appropriate
EKUs and a DNS SAN matching the configured servername. Generate the private keys
at the respective endpoints. Exchange only public certificates over an
authenticated channel. No skip-verify switch. Plan certificate rotation before
expiry. On the server, as an unprivileged user:

```sh
./mp-server -listen 0.0.0.0:8443 -cert server.crt -key server.key -ca trusted-client.crt
```

Allow UDP only as necessary. Only public destination addresses are accepted;
this is not a substitute for host/network egress policies. Configure both IPv4
and IPv6 filtering if applicable. Never publish client keys or a SOCKS password.

## Compatibility with an unmodified Android app

Run the tagged binary with a private home directory and the following config.
Use a unique, long random password, not the placeholder here. All certificate
paths must be under its home. Protect this directory and its logs. This
second process does not install a VPN or replace the Android app.

```yaml
socks-port: 19861
allow-lan: false
bind-address: 127.0.0.1
authentication: ["local:CHANGE-ME"]
mode: rule
proxies:
  - name: MP
    type: mpquic
    primary: 127.0.0.1:19862
    secondary: 127.0.0.1:19863
    servername: mp.example.net
    ca: trusted-server.crt
    certificate: client.crt
    private-key: client.key
rules: [MATCH,MP]
```

In the **existing** VPN core add the following to the respective lists, not
duplicate keys. Replace the documentation address with the actual server and
`RawRelay` with a UDP-capable upstream that does **not** route back into the
selector, the MP proxy or a complete HY2 chain. Do not let any of the
loopback ports conflict with other listeners. No additional VPN is required.

```yaml
tunnels:
  - {network: [udp], address: '127.0.0.1:19862', target: '192.0.2.1:8443', proxy: DIRECT}
  - {network: [udp], address: '127.0.0.1:19863', target: '192.0.2.1:8443', proxy: RawRelay}
proxies:
  - {name: MPQUIC, type: socks5, server: 127.0.0.1, port: 19861, username: local, password: 'CHANGE-ME', udp: true}
```

Append MPQUIC to a **manual select** group only. Preserve the first member,
existing saved selection, automatic groups, tests and rules. A group-wide
manual speed test can still dial this node. Switching back changes future
connections; no transparent migration between the old HY2 protocol and MP.
The tagged binary may also be used as a single core with both tunnels and the
new outbound, without the extra SOCKS hop.

## Scope and validation

* One authenticated QUIC session carries TCP streams (2-byte big-endian
  target length, host:port, 1-byte result then payload) and UDP DATAGRAM flows
  (bounded fragmentation). Failed application requests are never replayed.
  Losing UDP DATAGRAMs can still drop an application packet.
* The second path joins asynchronously. Once both are validated they are
  available, not forced backup. A missing path can be retried; loss recovery,
  pacing, packet protection and congestion windows remain library functions.
  The session closes one minute after the last flow is released.
* The scheduler uses RTT, RTT variation, recent loss and window pressure,
  with a short-burst vs sustained-load heuristic. It is not a bandwidth
  measurement, application classifier, dynamic airport-node selector or a
  guarantee of throughput improvement. Observer ACK rotation avoids locking
  pure downloads to a dead return route. Watch both ends for active paths,
  different source IPs where expected, loss, RTT and actual delivered bytes.
  Wire counters include overhead. Server logs omit addresses.
* Run TestMultipathStreamFailover to blackhole each of two UDP loopback
  paths during a single authenticated stream, verify actual dropped bytes,
  continued progress and byte-exact EOF. This does not measure WAN speed.
  In the field compare the **same** download on each path alone and together.
  A shared bottleneck, relay policing or loss can make this slower.
* To revert, select the old node, drain connections, stop the companion,
  remove the optional entries and stop the separate server. Keep independent
  administrative access throughout testing. The client and server must be
  running for the optional node; startup persistence is deployment-specific.
