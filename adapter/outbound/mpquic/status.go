package mpquic

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	quic "github.com/qoke/mp-quic-go"
)

//go:embed status.html
var statusHTML []byte

type statusBoard struct {
	host, auth string
	names      []string
	active     atomic.Pointer[statusConn]
	serial     atomic.Uint64
	mu         sync.Mutex
	running    bool
	last       time.Time
}

type statusConn struct {
	conn     *quic.Conn
	serial   uint64
	up, down atomic.Uint64
	mu       sync.Mutex
	routes   map[quic.PathID]statusLink
}

type statusLink struct {
	r     *relayConn
	index int
}

var currentBoard atomic.Pointer[statusBoard]

type statusKey struct{}

// WithStatus scopes monitoring to a client that explicitly enabled the page.
func WithStatus(ctx context.Context) context.Context {
	return context.WithValue(ctx, statusKey{}, currentBoard.Load())
}

// StatusSession registers a client, never a server or another unmonitored proxy.
func StatusSession(ctx context.Context, c *quic.Conn) {
	b, _ := ctx.Value(statusKey{}).(*statusBoard)
	if b == nil || b != currentBoard.Load() || c == nil {
		return
	}
	s := &statusConn{conn: c, serial: b.serial.Add(1), routes: make(map[quic.PathID]statusLink)}
	b.active.Store(s)
	context.AfterFunc(c.Context(), func() { b.active.CompareAndSwap(s, nil) })
}

func statusFor(c *quic.Conn) *statusConn {
	if b := currentBoard.Load(); b != nil {
		if s := b.active.Load(); s != nil && s.conn == c {
			return s
		}
	}
	return nil
}

func statusRoute(c *quic.Conn, id quic.PathID, r *relayConn, index int) {
	s := statusFor(c)
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r == nil {
		delete(s.routes, id)
		return
	}
	s.routes[id] = statusLink{r, index}
}

// RecordGoodput counts application bytes once, separately from encrypted
// UDP payload sizes and QUIC ACKs. No stream IDs or targets are retained.
func RecordGoodput(c *quic.Conn, up, down int) {
	if s := statusFor(c); s != nil {
		if up > 0 {
			s.up.Add(uint64(up))
		}
		if down > 0 {
			s.down.Add(uint64(down))
		}
	}
}

type statusSnapshot struct {
	Session    uint64         `json:"session"`
	Up         uint64         `json:"up"`
	Down       uint64         `json:"down"`
	Candidates int            `json:"candidates"`
	Names      []string       `json:"names,omitempty"`
	Backoffs   []RelayBackoff `json:"backoffs,omitempty"`
	CanProbe   bool           `json:"canProbe"`
	ProbeWait  int            `json:"probeWait,omitempty"`
	Preferred  int            `json:"preferred"`
	Selected   int            `json:"selected"`
	Paths      []pathSnapshot `json:"paths"`
}

type pathSnapshot struct {
	ID         quic.PathID `json:"id"`
	Candidate  int         `json:"candidate"`
	Active     bool        `json:"active"`
	Tx         uint64      `json:"tx"`
	Rx         uint64      `json:"rx"`
	Sent       uint64      `json:"sent"`
	Lost       uint64      `json:"lost"`
	RTT        float64     `json:"rtt"`
	Jitter     float64     `json:"jitter"`
	Cwnd       int64       `json:"cwnd"`
	Delivery   float64     `json:"delivery"`
	Estimate   float64     `json:"estimate"`
	Confidence float64     `json:"confidence"`
	Limited    bool        `json:"limited"`
}

func (s *statusConn) snapshot() statusSnapshot {
	out := statusSnapshot{Paths: []pathSnapshot{}}
	if s == nil || s.conn.Context().Err() != nil {
		return out
	}
	out.Session, out.Up, out.Down = s.serial, s.up.Load(), s.down.Load()
	_, secondary, preferred := RelayStatus(s.conn)
	candidates := RelayCandidates(s.conn)
	out.Candidates = len(candidates)
	// Like Names, these are indexed by candidate number minus one. Do not
	// expose relay addresses or attach stale metrics after session teardown.
	if items := RelayBackoffs(s.conn); len(items) == out.Candidates {
		out.Backoffs = items
	}
	out.CanProbe = hasProbeProtocol(s.conn)
	for i, a := range candidates {
		if a == secondary {
			out.Selected = i + 1
		}
		if a == preferred {
			out.Preferred = i + 1
		}
	}
	// Never acquire the controller lock while holding the route lock or
	// calling QUIC APIs. Never serialize a net.Addr or remote hostname.
	paths := s.conn.Paths()
	s.mu.Lock()
	for _, p := range paths {
		link, ok := s.routes[p.ID]
		if !ok || p.State == quic.PathStateAbandoned {
			continue
		}
		out.Paths = append(out.Paths, pathSnapshot{ID: p.ID, Candidate: link.index, Active: p.State == quic.PathStateActive, Tx: link.r.tx.Load(), Rx: link.r.rx.Load()})
	}
	s.mu.Unlock()
	sort.Slice(out.Paths, func(i, j int) bool { return out.Paths[i].Candidate < out.Paths[j].Candidate })
	if sch, ok := s.conn.MultipathController().(*scheduler); ok {
		now := time.Now()
		sch.mu.Lock()
		for i := range out.Paths {
			p := &out.Paths[i]
			if m := sch.paths[p.ID]; m != nil {
				p.Active = p.Active && !m.failed
				p.Sent, p.Lost, p.Cwnd = m.PacketsSent, m.PacketsLost, int64(m.CongestionWindow)
				p.RTT, p.Jitter = float64(m.SmoothedRTT)/1e6, float64(m.RTTVar)/1e6
				sample := m.bw.snapshot(now)
				p.Delivery, p.Estimate, p.Confidence, p.Limited = sample.DeliveryBps, sample.BandwidthBps, sample.Confidence, sample.AppLimited
			}
		}
		sch.mu.Unlock()
	}
	return out
}

var tokenFormat = regexp.MustCompile("^[A-Za-z0-9_-]{32,128}$")

// StartStatus starts at most one opt-in phone-local dashboard. Pass a
// generated high-entropy token; the URL fragment is consumed by the page,
// never accepted by the server as a credential.
func StartStatus(addr, token string) (func(), error) {
	return StartStatusNamed(addr, token, nil)
}

// Explicit display labels only. Never derive names from paths, endpoints or
// credentials. Empty or unsafe labels fall back to the candidate number.
var unsafeLabel = regexp.MustCompile(`(?i)[[:cntrl:]<>@.:/\\=?&#%"'${}~+。：]|[\p{Cf}\p{Zl}\p{Zp}]|[a-z0-9_-]{16,}|secret|token|password|private[ _-]?key|bearer |localhost`)

func displayLabels(names []string, token string) []string {
	labels := make([]string, len(names))
	for i, raw := range names {
		if len(raw) > 4*48 || !utf8.ValidString(raw) || utf8.RuneCountInString(raw) > 48 || unsafeLabel.MatchString(raw) || (token != "" && strings.Contains(raw, token)) {
			continue
		}
		name := strings.TrimSpace(raw)
		if name != "自动优选" && name != "直连" {
			labels[i] = name
		}
	}
	return labels
}

// StartStatusNamed is StartStatus with optional non-sensitive labels in
// configured relay order, excluding the primary. Labels never set routes.
func StartStatusNamed(addr, token string, names []string) (func(), error) {
	if addr == "" {
		return func() {}, nil
	}
	if len(names) > 15 {
		return nil, errors.New("mpquic: too many relay names")
	}
	a, err := netip.ParseAddrPort(addr)
	if err != nil || a.Addr() != netip.MustParseAddr("127.0.0.1") || a.Port() == 0 || !tokenFormat.MatchString(token) {
		return nil, errors.New("mpquic: status requires 127.0.0.1:port and a random base64url or hex token (32-128 characters)")
	}
	l, err := net.Listen("tcp4", a.String())
	if err != nil {
		return nil, err
	}
	b := &statusBoard{host: l.Addr().String(), auth: "Bearer " + token, names: displayLabels(names, token)}
	if !currentBoard.CompareAndSwap(nil, b) {
		l.Close()
		return nil, errors.New("mpquic: only one dashboard is supported")
	}
	srv := &http.Server{Handler: b, ReadTimeout: 4 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192}
	go func() { _ = srv.Serve(l); currentBoard.CompareAndSwap(b, nil) }()
	return func() { currentBoard.CompareAndSwap(b, nil); _ = srv.Close() }, nil
}

func (b *statusBoard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
	origin := r.Header.Get("Origin")
	if len(r.Header.Values("Origin")) > 1 || r.Host != b.host || (origin != "" && origin != "http://"+b.host) || r.URL.RawQuery != "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/" {
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.Write(statusHTML)
		return
	}
	if len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(b.auth)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s := b.active.Load()
	if r.Method == "GET" && r.URL.Path == "/api/status" {
		h.Set("Content-Type", "application/json")
		out := s.snapshot()
		out.ProbeWait = b.probeWait(time.Now())
		if out.Candidates == len(b.names) {
			out.Names = b.names
		}
		json.NewEncoder(w).Encode(out)
		return
	}
	if r.Method != "POST" || (r.URL.Path != "/api/prefer" && r.URL.Path != "/api/benchmark") {
		http.NotFound(w, r)
		return
	}
	if origin != "http://"+b.host || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "same-origin JSON required", http.StatusForbidden)
		return
	}
	req, err := readStatusCommand(http.MaxBytesReader(w, r.Body, 512), r.URL.Path == "/api/prefer")
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if s == nil || s != b.active.Load() || s.serial != req.Session || s.conn.Context().Err() != nil {
		http.Error(w, "session changed", http.StatusConflict)
		return
	}
	if r.URL.Path == "/api/prefer" {
		list := RelayCandidates(s.conn)
		if req.Candidate == nil || *req.Candidate < 0 || *req.Candidate > len(list) {
			http.Error(w, "invalid relay index", http.StatusBadRequest)
			return
		}
		endpoint := ""
		if *req.Candidate > 0 {
			endpoint = list[*req.Candidate-1]
		}
		if PreferRelay(s.conn, endpoint) != nil {
			http.Error(w, "unavailable", http.StatusConflict)
			return
		}
		h.Set("Content-Type", "application/json")
		w.Write([]byte("{}"))
		return
	}
	if !hasProbeProtocol(s.conn) {
		http.Error(w, "unsupported protocol", http.StatusNotImplemented)
		return
	}
	if r.Context().Err() != nil {
		return
	}
	if !b.beginProbe(time.Now()) {
		h.Set("Retry-After", strconv.Itoa(max(1, b.probeWait(time.Now()))))
		http.Error(w, "please retry later", http.StatusTooManyRequests)
		return
	}
	defer func() { b.mu.Lock(); b.running = false; b.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(r.Context(), benchTimeout)
	defer cancel()
	size := req.SizeMiB << 20
	elapsed, err := Benchmark(ctx, s.conn, size, req.Upload)
	h.Set("X-Probe-Wait", strconv.Itoa(b.probeWait(time.Now())))
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	writeProbeResult(w, req, elapsed, err)
}

// Only complete probes have a speed. The requested payload size is not
// evidence of delivery on a failed or cancelled stream.
func writeProbeResult(w http.ResponseWriter, req statusCommand, elapsed time.Duration, err error) {
	if err != nil || elapsed <= 0 || elapsed > benchTimeout {
		http.Error(w, "probe failed", http.StatusBadGateway)
		return
	}
	size := req.SizeMiB << 20
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"session": req.Session, "upload": req.Upload, "bytes": size,
		"seconds": elapsed.Seconds(), "bytesPerSecond": float64(size) / elapsed.Seconds(),
	})
}

const probeInterval = 30 * time.Second

// The cooldown belongs to the board, not the tab, direction or probe size.
func (b *statusBoard) probeWait(now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	left := b.last.Add(probeInterval).Sub(now)
	if left <= 0 {
		if b.running {
			return 1
		}
		return 0
	}
	return int((left + time.Second - 1) / time.Second)
}

func (b *statusBoard) beginProbe(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.running || now.Sub(b.last) < probeInterval {
		return false
	}
	b.running, b.last = true, now
	return true
}

func hasProbeProtocol(c *quic.Conn) bool {
	t := c.ConnectionState().TLS
	return t.NegotiatedProtocol == ALPN && len(t.VerifiedChains) > 0
}

type statusCommand struct {
	Session   uint64
	Candidate *int
	Upload    bool
	SizeMiB   int
}

// Only the session and relay index OR probe options may be submitted. Reject
// duplicate fields, nulls and ambiguous requests instead of performing a
// different action or charging the user for an unintended download.
func readStatusCommand(src io.Reader, prefer bool) (statusCommand, error) {
	var cmd statusCommand
	d := json.NewDecoder(src)
	bad := errors.New("invalid status command")
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return cmd, bad
	}
	var upload *bool
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return cmd, bad
		}
		switch key {
		case "session":
			if cmd.Session != 0 || d.Decode(&cmd.Session) != nil || cmd.Session == 0 {
				return cmd, bad
			}
		case "candidate":
			if !prefer || cmd.Candidate != nil || d.Decode(&cmd.Candidate) != nil || cmd.Candidate == nil || *cmd.Candidate < 0 {
				return cmd, bad
			}
		case "upload":
			if prefer || upload != nil || d.Decode(&upload) != nil || upload == nil {
				return cmd, bad
			}
			cmd.Upload = *upload
		case "sizeMiB":
			if prefer || cmd.SizeMiB != 0 || d.Decode(&cmd.SizeMiB) != nil {
				return cmd, bad
			}
			switch cmd.SizeMiB {
			case 1, 4, 8:
			default:
				return cmd, bad
			}
		default:
			return cmd, bad
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') || d.Decode(&struct{}{}) != io.EOF || cmd.Session == 0 || (prefer && cmd.Candidate == nil) {
		return cmd, bad
	}
	if !prefer && cmd.SizeMiB == 0 {
		cmd.SizeMiB = 1 // Legacy benchmark requests omit the size.
	}
	return cmd, nil
}
