package mpquic

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

func TestStatusExplicitOnly(t *testing.T) {
	stop, err := StartStatus("", "")
	if err != nil {
		t.Fatal(err)
	}
	stop()
	token := strings.Repeat("a", 43)
	for _, addr := range []string{"0.0.0.0:9000", "localhost:9000", "[::1]:9000", "127.0.0.1:0", ":1234"} {
		if stop, err := StartStatus(addr, token); err == nil {
			stop()
			t.Fatalf("permitted %s", addr)
		}
	}
	for _, token := range []string{"", "weak", token + "#", "Bearer " + token} {
		if stop, err := StartStatus("127.0.0.1:9123", token); err == nil {
			stop()
			t.Fatal("bad token permitted")
		}
	}
}

func TestStatusHTTP(t *testing.T) {
	const host = "127.0.0.1:9123"
	const origin = "http://" + host
	const key = "Bearer 0123456789ABCDEF0123456789ABCDEF"
	b := &statusBoard{host: host, auth: key}
	for _, tc := range []struct {
		method, path, auth, origin, body string
		want                             int
	}{
		{"GET", "/", "", "", "", 200},
		{"GET", "/api/status", "", "", "", 401},
		{"GET", "/api/status?token=x", key, "", "", 403},
		{"GET", "/api/status", key, "https://example.net", "", 403},
		{"GET", "/api/status", key, "", "", 200},
		{"GET", "/api/benchmark", key, origin, "", 404},
		{"POST", "/api/benchmark", key, "", "{}", 403},
		{"POST", "/api/benchmark", key, origin, `{"bytes":123}`, 400},
		{"POST", "/api/benchmark", key, origin, `{"session":1}`, 409},
		{"POST", "/api/benchmark", key, origin, `{"session":1,"upload":true,"sizeMiB":8}`, 409},
		{"POST", "/api/benchmark", key, origin, `{"session":1,"sizeMiB":16}`, 400},
		{"POST", "/api/prefer", key, origin, `{"endpoint":"example.net"}`, 400},
		{"POST", "/api/prefer", key, origin, `{}{}`, 400},
		{"POST", "/api/prefer", key, origin, `{"session":1,"candidate":0}`, 409},
	} {
		req := httptest.NewRequest(tc.method, origin+tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", tc.auth)
		req.Header.Set("Origin", tc.origin)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, req)
		if rec.Code != tc.want || rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), key[7:]) {
			t.Errorf("%s %s: got %d, want %d, or invalid cache/auth handling", tc.method, tc.path, rec.Code, tc.want)
		}
		if tc.path == "/api/status" && rec.Code == 200 {
			var s statusSnapshot
			if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil || s.Session != 0 || s.Paths == nil {
				t.Error("invalid idle status")
			}
		}
	}
	if b.probeWait(time.Now()) != 0 || !b.last.IsZero() {
		t.Fatal("rejected request started the probe cooldown")
	}
	r := httptest.NewRequest("GET", "http://example.net:9123/api/status", nil)
	r.Header.Set("Authorization", key)
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Error("unexpected Host allowed")
	}
}

func TestProbeInterval(t *testing.T) {
	b := new(statusBoard)
	now := time.Now()
	if !b.beginProbe(now) || b.beginProbe(now.Add(time.Minute)) {
		t.Fatal("concurrent probe")
	}
	b.running = false
	if b.beginProbe(now.Add(29*time.Second)) || !b.beginProbe(now.Add(30*time.Second)) {
		t.Fatal("bad cooldown")
	}
}

func TestStatusFlowIsolation(t *testing.T) {
	b := new(statusBoard)
	if !currentBoard.CompareAndSwap(nil, b) {
		t.Fatal("another status board")
	}
	defer currentBoard.CompareAndSwap(b, nil)
	c := new(quic.Conn)
	other := new(quic.Conn)
	s := &statusConn{conn: c, routes: make(map[quic.PathID]statusLink)}
	b.active.Store(s)
	RecordGoodput(other, 11, 17)
	RecordGoodput(c, -1, -1)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			RecordGoodput(c, 3, 7)
		}()
	}
	wg.Wait()
	if s.up.Load() != 24 || s.down.Load() != 56 {
		t.Error("invalid payload totals")
	}
	statusRoute(other, 3, new(relayConn), 7)
	statusRoute(c, 4, new(relayConn), 9)
	if len(s.routes) != 1 || s.routes[4].index != 9 {
		t.Error("cross-session route")
	}
	statusRoute(c, 4, nil, 0)
	if len(s.routes) != 0 {
		t.Error("retired route was retained")
	}
}

func TestStatusRelayNames(t *testing.T) {
	name := "🇭🇰【亚洲】香港02丨直连"
	maxName := strings.Repeat("港", 48)
	names := []string{name, maxName, maxName + "超", "127.0.0.1", "[::1]:19863", "www.example.org", "<script>", "line\nbreak", "abcd_token", "localhost", "1234567890abcdef12345", "隐藏\u202e值", "\xff", "直连", "自动优选", "-----BEGIN PRIVATE KEY-----"}
	clean := displayLabels(names, "")
	names[0] = "overwritten"
	if clean[0] != name || clean[1] != maxName || len(clean) != len(names) {
		t.Fatal("valid relay display labels lost")
	}
	for i, v := range clean[2:] {
		if v != "" {
			t.Errorf("unsafe label %d was not suppressed", i+2)
		}
	}
}

func TestStatusProbeCommand(t *testing.T) {
	for _, tc := range []struct {
		body               string
		prefer, upload, ok bool
	}{
		{`{"session":1}`, false, false, true},
		{`{"session":1,"upload":false}`, false, false, true},
		{`{"upload":true,"session":2}`, false, true, true},
		{`{"session":1,"candidate":0}`, true, false, true},
		{`{"session":1,"candidate":null}`, true, false, false},
		{`{"session":1,"candidate":2,"upload":true}`, true, false, false},
		{`{"session":1,"candidate":5}`, false, false, false},
		{`{"session":1,"upload":true,"upload":false}`, false, false, false},
		{`{"session":1,"upload":null}`, false, false, false},
		{`{"session":1,"upload":"true"}`, false, false, false},
		{`{"session":1,"session":2}`, false, false, false},
		{`{"upload":true}`, false, false, false},
		{`{"session":1}{}`, false, false, false},
		{`{"session":1,"bytes":1024}`, false, false, false},
	} {
		c, err := readStatusCommand(strings.NewReader(tc.body), tc.prefer)
		if (err == nil) != tc.ok || (tc.ok && c.Upload != tc.upload) {
			t.Errorf("body %s: unexpected command or error %v", tc.body, err)
		}
	}
}

func TestStatusBenchmarkSize(t *testing.T) {
	for _, tc := range []struct {
		body   string
		size   int
		upload bool
	}{
		{`{"session":1}`, 1, false},
		{`{"session":1,"upload":true}`, 1, true},
		{`{"sizeMiB":1,"session":1}`, 1, false},
		{`{"session":1,"sizeMiB":4,"upload":true}`, 4, true},
		{`{"session":1,"upload":false,"sizeMiB":8}`, 8, false},
	} {
		cmd, err := readStatusCommand(strings.NewReader(tc.body), false)
		if err != nil || cmd.SizeMiB != tc.size || cmd.Upload != tc.upload || cmd.SizeMiB<<20 > benchLimit {
			t.Fatalf("%s: unexpected result %+v, err=%v", tc.body, cmd, err)
		}
	}
	for _, bad := range []string{`null`, `true`, `"4"`, `0`, `-1`, `2`, `5`, `9`, `[1]`, `1.0`, `8e0`, `1,"sizeMiB":4`, `1,"sizeMiB":null`, `1,"SizeMiB":8`, `18446744073709551617`} {
		body := `{"session":1,"sizeMiB":` + bad + "}"
		if _, err := readStatusCommand(strings.NewReader(body), false); err == nil {
			t.Errorf("accepted invalid size: %s", body)
		}
	}
	if _, err := readStatusCommand(strings.NewReader(`{"session":1,"candidate":0,"sizeMiB":1}`), true); err == nil {
		t.Fatal("accepted probe size on preference request")
	}
}

func TestStatusConcurrentProbes(t *testing.T) {
	b := new(statusBoard)
	now := time.Now()
	if b.probeWait(now) != 0 {
		t.Fatal("idle board must not charge cooldown")
	}
	var wg sync.WaitGroup
	results := make(chan bool, 8)
	for i := 0; i < cap(results); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- b.beginProbe(now)
		}()
	}
	wg.Wait()
	close(results)
	started := 0
	for ok := range results {
		if ok {
			started++
		}
	}
	if started != 1 || b.probeWait(now) != 30 || b.probeWait(now.Add(30*time.Second)) == 0 {
		t.Fatal("duplicate requests must share one slot and timer")
	}
	b.running = false
	if b.probeWait(now.Add(29500*time.Millisecond)) != 1 || b.probeWait(now.Add(30*time.Second)) != 0 {
		t.Fatal("invalid countdown")
	}
}

func TestStatusBackoffOrder(t *testing.T) {
	snap := statusSnapshot{
		Candidates: 2,
		Backoffs: []RelayBackoff{
			{Failures: 2, RemainingSeconds: 59},
			{},
		},
	}
	b, err := json.Marshal(snap)
	var out struct {
		Backoffs []struct {
			Failures int `json:"failures"`
			Seconds  int `json:"remaining_seconds"`
		} `json:"backoffs"`
	}
	if err != nil || json.Unmarshal(b, &out) != nil || len(out.Backoffs) != 2 ||
		out.Backoffs[0].Failures != 2 || out.Backoffs[0].Seconds != 59 ||
		out.Backoffs[1].Failures != 0 || out.Backoffs[1].Seconds != 0 {
		t.Fatalf("candidate order or backoff fields lost: %s, %v", b, err)
	}
}

func TestStatusProbeResult(t *testing.T) {
	req := statusCommand{Session: 6, Upload: true, SizeMiB: 4}
	rec := httptest.NewRecorder()
	writeProbeResult(rec, req, 2*time.Second, nil)
	var result struct {
		Session        uint64
		Upload         bool
		Bytes          int
		Seconds        float64
		BytesPerSecond float64
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || rec.Code != 200 ||
		result.Session != req.Session || !result.Upload || result.Bytes != 4<<20 ||
		result.Seconds != 2 || result.BytesPerSecond != 2<<20 {
		t.Fatalf("invalid complete result: %s", rec.Body.String())
	}
	for _, tc := range []struct {
		elapsed time.Duration
		err     error
	}{
		{0, nil}, {benchTimeout + 1, nil}, {time.Second, errFrame},
	} {
		rec = httptest.NewRecorder()
		writeProbeResult(rec, req, tc.elapsed, tc.err)
		if rec.Code != 502 || strings.Contains(rec.Body.String(), "bytes") || strings.Contains(rec.Body.String(), "seconds") {
			t.Fatal("failed probe reported transfer statistics")
		}
	}
}
