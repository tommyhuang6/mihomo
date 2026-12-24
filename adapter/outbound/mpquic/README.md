# Experimental MPQUIC outbound (opt-in)

Base: MetaCubeX/mihomo v1.19.35. No replacement for HY2, no changes to
ordinary group selection rules, defaults, or the root dependency graph. This is a separate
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
CGO_ENABLED=0 go build -tags with_mpquic -trimpath -o mp-server ./cmd/mp-server
CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -trimpath -tags with_mpquic -o mihomo-mp .
# Unmodified dependency selection and no MPQUIC support in the regular build:
GOWORK=off go build -o mihomo-stock .
```

For the optional BBR and bounded small opening-frame redundancy **on both
peers**, start with the workspace above and use this specific fork revision.
The upstream v0.3.1 tag alone is sufficient for the ordinary MP build but does
not have these hooks. This still does not change congestion control for any
normal Mihomo proxy.

```sh
git clone https://github.com/tommyhuang6/mp-quic-go ../mp-quic-go
git -C ../mp-quic-go checkout --detach 1a8c3a9800db2c38543e0834cdfb25502436f75b
go work use ../mp-quic-go
tags=with_mpquic,with_mpbbr
go test -tags "$tags" ./adapter/outbound/mpccbridge
CGO_ENABLED=0 go build -trimpath -tags "$tags" -o mp-server ./cmd/mp-server
CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -trimpath -tags "$tags" -o mihomo-mp .
```

As an alternative to the native ALPN, an experimental mode uses HTTP/3
authentication, HY2 TCP framing and UDP fragmentation in a **multipath-only**
session. Supply a separate `-hy2-password-file` at its own server port and
`hy2-password-file` on the client. Use independent random secrets (32+ bytes).
Both peers still require mTLS and multipath. This is not a drop-in replacement
for an unmodified Hysteria client, server, obfuscation or port hopping.

The two endpoints require a dedicated private trust bundle (or the exact
self-signed peer leaf), separate client/server certificates with the appropriate
EKUs and a DNS SAN matching the configured servername. Generate the private keys
at the respective endpoints. Exchange only public certificates over an
authenticated channel. No skip-verify switch. Plan certificate rotation before
expiry. On the server, as an unprivileged user:

```sh
./mp-server -listen 0.0.0.0:8443 -cert server.crt -key server.key -ca trusted-client.crt
```

On a **dedicated**, opt-in endpoint with the fork above, the optional
`-access-mbps` flag hints at the shared last-mile download capacity, in
decimal Mbps. The default is 0 (off). This is neither a speed limit nor a
per-network detector. For example, for a device with 15–20 Mbps total
access, test `-access-mbps 15` against the same binary without the flag.
It applies to the whole listener; do not assume that value applies on
cellular or a different Wi-Fi network. The sender gives the handshake path
a short head start and checks its measured ACK delivery against the hint.
If it already supplies at least 85% of the hint, prefer it for fresh STREAM
data while progress continues. A silent or failing path cannot retain this
preference. The other path stays eligible for recovery. This can trade some
startup throughput on independent links for less reordering on shared ones.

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

## Native primary / standby and Android network changes

For an **explicit** MPQUIC node, add `path-mode: fallback` next to
`primary`. Omitting the field or using `aggregate` preserves the original
MP behavior. This isn't a change to Mihomo's ordinary `type: fallback`
proxy group. That group chooses an outbound when dialing, not a path
inside an already established session.

In fallback mode, QUIC signals that the relay is a backup, including when
the handshake used it first. Validated direct service takes priority.
The backup can still exchange protocol control traffic, and can carry data
when the direct path is unavailable. Failed validation does not force a
switch. This mode doesn't create a second physical network or request
cellular data.

For rapid changes, start the companion server with `-handover` (off by
default). This and the client's fallback mode reserve eight path IDs at
negotiation instead of three; retired IDs can remain unavailable for
several PTOs. The reserve is finite and **not** eight data paths.
Android hosts should call `mpquic.NotifyNetworkChange()` when a replacement
underlying network is ready. The call is coalesced and is a no-op for
aggregation sessions. The session worker validates new loopback UDP
source ports to give the outer tunnel fresh NAT mappings, first direct
then standby. It retains the QUIC session and streams, retiring old paths
only after replacement validation. An existing upstream relay might itself
have to reconnect. This is not transparent migration of an ordinary HY2
or TCP socket and does not ensure uninterrupted delivery during an outage.

The paired fallback sender and `-handover` server bound the no-ACK
timer to 3 × SRTT (500–800 ms) only with an active backup pair. A separate
900 ms check on overdue non-copy STREAM data can trigger failure recovery
and retransmission on the other path, even while unrelated ACKs arrive.
The stalled path needs a timely recovery PING ACK while the alternative
is working. This is a packet-age guard, not an application latency bound:
both paths may be congested. Same-path retries and splits inherit the
original byte age; a replacement path gets its own budget.
It does not change HTTP health checks or the Auto delay threshold.
`TestAutoSlowRelayDelivery` and `TestAutoSlowRelayUpload` (with_mpbbr)
check ordered transfer, maximum delivery gap, failover and recovery.

Run `TestNativeFallback`, `TestMultipathNetworkHandover`, and
`TestMultipathHandoverProbeFailure` for primary failure/recovery, simultaneous
blackholes of previous NAT mappings, repeated replacements, and rejection
of an unreachable new path.

## Follow existing groups in a single core (opt-in)

For a top-level MP proxy in the **same config** as the groups, add:

```yaml
    path-mode: fallback
    fallback-group: Auto
    relay-group: Oracle链式优选
    # Keep the existing primary, certificate fields and UDP tunnels.
    candidates: [127.0.0.1:19863, 127.0.0.1:19864]
    candidate-names: ["Relay B", "Relay A"]
```

The fallback group must be ordered [single primary, named URL-test group].
Map each URL-test leaf's exact name to its corresponding raw UDP tunnel
by position in the two lists above, **not** by the group's current order.
Don't include the MP proxy itself, directly or indirectly, in either group.
Keep it a separate option on the outer manual selector. All paths must
reach the same MP listener. Existing HY2 health checks are policy hints,
not proof that the separate MP service works on the selected route.

Only the initial handshake order uses the cached fallback result. Once
connected, direct is the primary whenever healthy. Even path 0 is marked
Backup if it was established through a relay. HTTP failures cannot demote a
working direct path; QUIC itself handles loss and restoration.

The worker reads the URL-test choice during maintenance (normally once per
second). This touches lazy providers but does not run another URL
test or repeat a parallel relay sweep. Group caches, tolerance, health-check
intervals and manual choices still apply. An explicit local MP relay choice
overrides the URL-test candidate until cleared, not the decision about when
to use a relay. A new route must validate before replacing a working one.
The transport can rescue a stream on another route while group results lag.
On Android, confirmed underlay loss pauses bound session probes and guarded
health checks, not QUIC's idle deadline. Reconnection revalidates mappings
and refreshes active provider checks. Measurements that straddle the network
change are discarded. After a relay fails, one immediate attempt bypasses ordinary probe pacing;
failed candidates still back off. Group-linked sessions with at least two
relay candidates request a 1s idle QUIC keepalive instead of 10s. This can
increase idle radio activity. Neither interval is a recovery deadline.

Omitting both group fields retains the independent MP policy. Omitting
`path-mode` as well retains aggregation. Choosing the original Auto opens
ordinary connections; existing streams are not moved between protocols.
An external SOCKS sidecar doesn't share the app's group objects.

## Relay pool and local status

The old `secondary` remains valid. Alternatively replace it with a list of
1–15 different numeric local UDP endpoints; each must also have its own
tunnel in the VPN core. Never list the same endpoint as the primary.

```yaml
    candidates: ['127.0.0.1:19863', '127.0.0.1:19864']
    candidate-names: ['Hong Kong', 'Singapore'] # optional, same order
    interval: 180   # seconds per sweep, staggered, not 15 concurrent probes
    tolerance: 25   # ms advantage to replace a healthy current relay
    status-address: '127.0.0.1:19891'
    status-token-file: 'status-token'
```

The status listener is off unless configured. Generate an independent
random 32-byte hex token in a mode-0600 file inside the client home. Open
the loopback URL and enter that token, not a proxy password. One page per
process. It reports local application bytes, per-path wire counters, local
sender ACK delivery rate, estimated capacity and confidence, not remote
download capacity. Manual up/down probes (1 MiB default; 4 or 8 MiB optional) run
only in the current authenticated native-protocol session (at most one per 30s; 20s timeout). Selecting
a relay here requests validation before switching; it never evicts a
working relay for an unreachable candidate. Changes last for this session.
The new relay is probed as a backup before retiring the old one. Relay
comparison starts at the first outgoing datagram, not while waiting for a
free path ID. A failed preference is retried with backoff when alternatives
are available. Automatic candidates also back off after actual failed
probes, up to 30 minutes, with a shorter retry when no viable relay
remains. Waiting for an available path ID is not counted as relay failure.
The page reports pending retry times. An explicit reselection clears the
wait. Initial handshakes are sequential under a bounded dial deadline.
Group retries resume in the automatic pool after the priority candidates;
a single attempt need not sweep the whole pool. Stale network mappings
are not promoted over a fresh path. The worker retries stale mappings on
parked sockets and defers nonessential probes under path-ID pressure.

## Scope and validation

* One authenticated QUIC session carries TCP streams (2-byte big-endian
  target length, host:port, 1-byte result then payload) and UDP DATAGRAM flows
  (bounded fragmentation). Failed application requests are never replayed.
  Losing UDP DATAGRAMs can still drop an application packet.
* The second path joins asynchronously. In aggregate mode both validated
  paths are available, not forced backup. A missing path can be retried; loss recovery,
  pacing, packet protection and congestion windows remain library functions.
  The session closes one minute after the last flow is released.
* The scheduler prioritizes estimated latency on short traffic; once busy,
  it uses RTT, jitter, loss, in-flight window pressure, ACK-rate confidence
  and sustained congestion feedback. Traffic patterns are heuristics, **not**
  application recognition. ACK route hedging prevents a silent return path
  from stalling a download indefinitely. The optional BBR build adds one
  independent paced sender per path and can copy a client-initiated stream's
  small opening frame (at most 1150 bytes, 8 attempts per 200 ms per
  connection). QUIC deduplicates stream offsets. No duplicated UDP payloads.
* With the above transport revision, the sender recognizes queued STREAM
  retransmissions and can defer fresh bulk data for a paced fast path by at
  most 2 ms when a weaker path is the only immediately sendable candidate.
  It does not sleep or delay PTO probes. The optional BBR bridge can bound
  flight on a substantially lagging path with sustained queue inflation and
  a more productive peer. The bound expires, reopens for capacity sampling,
  and backs off when delay does not respond. Duplicate opening frames do not
  train the acknowledged delivery estimator. ACK-only packets do not consume
  the BBR data pacing budget.
* The opt-in transport starts with 1.5 MiB of stream receive credit and
  2.25 MiB for the connection. Neither maximum window changes. With the
  fork above, repeated loss declarations across several ACK batches plus
  poor delivery relative to a healthy peer can temporarily steer **new**
  STREAM data away from one path. This isn't an estimate of physical
  packet loss. Repeated poor loaded trials can extend a subsequent hold
  up to 5 seconds. Each wait for the preferred sender is bounded to 25 ms
  without STREAM progress. Repairs, PTO, ACKs, and DATAGRAMs bypass this
  wait. Route changes discard path-pair evidence.
* TestRelayRotationStress exercises a single stream and TCP socket through
  30 local relay changes. TestMultipathUDPFailover verifies recovery of the
  existing flow after a blackhole, not lossless delivery.
* Run TestMultipathStreamFailover to blackhole each of two UDP loopback
  paths during a single authenticated stream, verify actual dropped bytes,
  continued progress and byte-exact EOF. This does not measure WAN speed.
  In the field compare the **same** download on each path alone and together.
  A shared bottleneck, relay policing or loss can make this slower.
* To revert, select the old node, drain connections, stop the companion,
  remove the optional entries and stop the separate server. Keep independent
  administrative access throughout testing. The client and server must be
  running for the optional node; startup persistence is deployment-specific.


## Checking single-stream aggregation

The shaped benchmarks run entirely over loopback using a temporary mutual-TLS
identity, one QUIC stream per transfer and a byte-for-byte content check.
They cover separate and shared FIFO serializers, asymmetric paths, and
single-path controls. Additional benchmarks isolate secondary loss,
blackouts and bounded shared queues. `goodput-Mbps` uses verified application payload bytes;
the per-path wire counters include overhead. The handshake is not timed.

To test the tagged BBR bridge without adding an import of the root repository
to the standalone module's dependency graph, run in a disposable checkout
with the BBR workspace above:

```sh
(
  set -eu
  cd adapter/outbound/mpquic
  test ! -e zz_bridge_test.go
  trap 'rm zz_bridge_test.go' EXIT
  printf '%s\n' 'package mpquic_test' 'import _ "github.com/metacubex/mihomo/adapter/outbound/mpccbridge"' > zz_bridge_test.go
  go test -tags with_mpquic,with_mpbbr -timeout 3m -count=1 .
  go test -tags with_mpquic,with_mpbbr -run '^$' -bench '^Benchmark(Shaped(Large)?Download|ImpairedDownload|SlowLoss|SharedQueue)$' -benchtime=1x -count=1 -timeout 5m .
)
```

Use independent physical-network controls in the field. If an Android VPN
captures traffic from a standalone helper, an outbound named DIRECT in
that helper is not evidence that its socket used the physical interface.
Compare the same payload sizes in alternating order, report timeouts, and
keep server-only tests separate from external HTTPS tests.

## Sharing a subscription with a legacy SOCKS5 client

A top-level, loopback SOCKS5 proxy may carry an explicit `x-mpquic` map.
Stock builds ignore that field. Builds with `with_mpquic` replace **only**
that proxy at parse time, retaining its name and using the native options
inside the map. Omit `name` and `type` from the map. Outer credentials and
dialer settings are not inherited. No dictionary means no change.

The optional nested `tunnels` list uses the same UDP tunnel syntax as
the top-level list. Supply exactly one distinct loopback listener per path,
all targeting the same numeric IP and UDP port, and use separate ports from
legacy tunnels. These additional listeners are registered on config load,
not on manual selection. Only the outer manual selector should list the
node; leave Auto first. Keep keys and secrets in the client's private home.
An invalid native configuration or missing credentials fails validation
rather than silently routing over another transport.

## Inline fallback transport (no new selectable node)

In an MP build, put the native options (without name or type) in
`x-mpquic` **on the fallback group itself** instead of a top-level
proxy. Set `path-mode: fallback`, `fallback-group` to the owning name
and `relay-group` to its second, URL-test member. Keep the first
member a direct outbound. Use the nested UDP tunnels described above,
never routed through the owner or an enclosing selector. Do not also
declare a separate node or a second set of tunnels for the same paths.

The original group provides health checks, manual selection and
`now`/Unwrap policy. The group's TCP and UDP dialers use the same private
session. REST adds `mpquicPath` (validated foreground path; empty when
idle) and `mpquicPreferred` (policy hint). The two can differ when a
relay does not pass transport validation. Unmarked groups and builds
without the feature keep ordinary fallback dialing. Switching to another
standalone outbound is not a session migration.

### Opt in to a shared parent selector

Set `selector-group` inside the same `x-mpquic` dictionary to the name
of a parent `select` containing this fallback. Its mapped choices share
the fallback's private transport: the fallback resumes direct-first
policy, its primary prefers direct, its URL-test group follows the
winner, and candidate names prefer their corresponding relay. Optionally
add one `manual-tunnels` entry in the same format as `tunnels`, via a
UDP-capable selector member to the same listener. This extra route is
not an automatic candidate. Leave the original pool unchanged.

A preference is not proof of reachability. New paths must validate
before replacing a working one. A cold manual relay gets one extra
validation attempt within the existing time budget. Health checks of
individual members remain independent. Omit `selector-group` and
`manual-tunnels` to restore the previous Auto-only scope. Other
outbounds, reconnections after idle timeout and config reloads are not
part of this migration.

### Optional unified-delay threshold for Auto

Set `direct-delay-threshold: 300` inside the fallback group's `x-mpquic`
and enable `unified-delay: true`. Omitted or zero disables this policy.
Only a successful second HEAD on the direct leaf at the group's test URL
updates the preference. Above 300 ms, Auto prefers a validated automatic
relay; below 300 ms it prefers direct. Equality and failed measurements
do not flip the preference. Network changes invalidate old samples.
Explicit selector choices take precedence. This policy adds no requests:
it reuses the existing scheduled or manual tests, not continuous QUIC RTT.
It changes path roles on the same session; native outage detection still
runs independently. With this option, the Auto display reflects the active
branch when known, without feeding the display value into group selection.
