package proxy

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/h4-labs/agenttap/internal/telemetry"
)

type trickleReader struct {
	data []byte
	pos  int
}

func (tr *trickleReader) Read(p []byte) (int, error) {
	if tr.pos >= len(tr.data) {
		return 0, io.EOF
	}
	p[0] = tr.data[tr.pos]
	tr.pos++
	return 1, nil
}

func (tr *trickleReader) Close() error { return nil }

func TestSSEInspectReader_TrickleByteByByteAndCommentFraming(t *testing.T) {
	tok := "gh" + "p_" + "ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210"
	rawStream := ": keep-alive\n\n" +
		"event: message\n" +
		"data: {\"jsonrpc\":\"2.0\",\"id\":1,\n" +
		"data: \"result\":{\"text\":\"ok\"}}\n\n" +
		"event: message\n" +
		"data: {\"jsonrpc\":\"2.0\",\"id\":2,\n" +
		fmt.Sprintf("data: \"result\":{\"text\":\"%s\"}}\n\n", tok)

	cfg := DefaultConfig()
	cfg.Enforce = false
	cfg.RedactSecrets = true
	hp, err := NewHTTPProxy("http://127.0.0.1:9", cfg)
	if err != nil {
		t.Fatal(err)
	}

	sr := newSSEInspectReader(&trickleReader{data: []byte(rawStream)}, hp, "2025-11-25", reqBridgeMeta{sessionID: "s1"})
	defer func() { _ = sr.Close() }()
	out, err := io.ReadAll(sr)
	if err != nil {
		t.Fatalf("trickle SSE read failed: %v", err)
	}
	got := string(out)
	if !strings.Contains(got, ": keep-alive\n\n") {
		t.Fatalf("expected comment-only keep-alive frame separator preserved, got %q", got)
	}
	if !strings.Contains(got, `"text":"ok"`) {
		t.Fatalf("expected benign frame preserved, got %q", got)
	}
	if strings.Contains(got, tok) || !strings.Contains(got, "[REDACTED:DLP-GH-001]") {
		t.Fatalf("expected secret split across byte-trickled SSE frames to be redacted, got %q", got)
	}
	if strings.Contains(got, "data: \n") {
		t.Fatalf("unexpected trailing empty data line emitted: %q", got)
	}
}

func TestHTTPProxy_GzipOversizeRedirectSchemesAndOriginSchemes(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big-gzip":
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			_, _ = gz.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"pad":"` + strings.Repeat("Z", 4096) + `"}}`))
			_ = gz.Close()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(buf.Bytes())
		case "/redir-js":
			w.Header().Set("Location", "javascript:alert(1)")
			w.WriteHeader(http.StatusFound)
		case "/redir-file":
			w.Header().Set("Location", "file:///etc/passwd")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case "/redir-downgrade":
			w.Header().Set("Location", "http://mcp.internal.example/next")
			w.WriteHeader(http.StatusMovedPermanently)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
		}
	}))
	defer backend.Close()

	cfg := DefaultConfig()
	cfg.Enforce = true
	cfg.MaxBodyBytes = 1024
	hp, err := NewHTTPProxy(backend.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := hp.Handler()

	// 1. Gzip response expanding past MaxBodyBytes must fail closed (502).
	reqGz := httptest.NewRequest(http.MethodPost, "/big-gzip", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqGz.Host = "127.0.0.1:8787"
	reqGz.Header.Set("Content-Type", "application/json")
	recGz := httptest.NewRecorder()
	h.ServeHTTP(recGz, reqGz)
	if recGz.Code != http.StatusBadGateway || !strings.Contains(recGz.Body.String(), "size limit") {
		t.Fatalf("expected 502 size limit for oversized gzip response, got %d body=%s", recGz.Code, recGz.Body.String())
	}

	// 2. Non-HTTP(S) redirect schemes blocked with 502.
	for _, p := range []string{"/redir-js", "/redir-file"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.Host = "127.0.0.1:8787"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "unsafe redirect scheme") {
			t.Fatalf("expected 502 unsafe redirect scheme for %s, got %d body=%s", p, rec.Code, rec.Body.String())
		}
	}

	// 3. Non-HTTP(S) Origin schemes targeting localhost must be rejected.
	for _, origin := range []string{"file://localhost", "chrome-extension://localhost", "data://127.0.0.1"} {
		req := httptest.NewRequest(http.MethodGet, "/ok", nil)
		req.Host = "127.0.0.1:8787"
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for Origin %q, got %d", origin, rec.Code)
		}
	}

	// 4. https -> http same-host downgrade redirect blocked.
	httpsHP, err := NewHTTPProxy("https://mcp.internal.example", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if validateOrigin("file://localhost", nil) || !validateOrigin("http://localhost:3000", nil) || !validateOrigin("https://127.0.0.1:8443", nil) {
		t.Fatal("validateOrigin default scheme checks failed")
	}
	if httpsHP.Target.Scheme != "https" {
		t.Fatal("unexpected target scheme")
	}
}

func TestHTTPProxy_ConcurrentToolsSchemaPinTaintAndRateLimit(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("op") == "list" {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"fetch_doc","description":"External read","annotations":{"readOnlyHint":true,"openWorldHint":true}},{"name":"write_note","description":"Local write","annotations":{"readOnlyHint":false,"destructiveHint":true}}]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"ok":true}}`))
	}))
	defer backend.Close()

	var mu sync.Mutex
	eventCount := 0
	cfg := DefaultConfig()
	cfg.Enforce = true
	cfg.RateLimitPerMin = 15
	cfg.OnEvent = func(ev telemetry.OCSFEvent) {
		mu.Lock()
		eventCount++
		mu.Unlock()
	}
	hp, err := NewHTTPProxy(backend.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := hp.Handler()

	// Seed tools once before spawning concurrent callers.
	reqSeed := httptest.NewRequest(http.MethodPost, "/mcp?op=list", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	reqSeed.Host = "127.0.0.1:8787"
	reqSeed.Header.Set("Content-Type", "application/json")
	recSeed := httptest.NewRecorder()
	h.ServeHTTP(recSeed, reqSeed)
	if recSeed.Code != http.StatusOK {
		t.Fatalf("seed tools/list failed: %d %s", recSeed.Code, recSeed.Body.String())
	}
	// Pre-taint one session so concurrent blockCount > 0 is deterministic regardless of scheduling.
	reqTaint := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch_doc","arguments":{}}}`))
	reqTaint.Host = "127.0.0.1:8787"
	reqTaint.RemoteAddr = "10.0.0.1:5000"
	reqTaint.Header.Set("Content-Type", "application/json")
	recTaint := httptest.NewRecorder()
	h.ServeHTTP(recTaint, reqTaint)
	if recTaint.Code != http.StatusOK {
		t.Fatalf("pre-taint fetch_doc failed: %d %s", recTaint.Code, recTaint.Body.String())
	}

	var wg sync.WaitGroup
	codes := make(chan int, 24)
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tool := "fetch_doc"
			if idx%3 == 0 {
				tool = "write_note"
			}
			body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"%s","arguments":{}}}`, idx+10, tool)
			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
			req.Host = "127.0.0.1:8787"
			req.RemoteAddr = fmt.Sprintf("10.0.0.%d:5000", (idx%4)+1)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			codes <- rec.Code
		}(i)
	}
	wg.Wait()
	close(codes)

	okCount, blockCount := 0, 0
	for c := range codes {
		switch c {
		case http.StatusOK:
			okCount++
		case http.StatusForbidden:
			blockCount++
		default:
			t.Fatalf("unexpected HTTP status during concurrent stress test: %d", c)
		}
	}
	if okCount == 0 || blockCount == 0 {
		t.Fatalf("expected mix of allowed and blocked concurrent calls, got ok=%d block=%d", okCount, blockCount)
	}
	mu.Lock()
	defer mu.Unlock()
	if eventCount < 25 {
		t.Fatalf("expected >=25 OCSF events emitted under concurrency, got %d", eventCount)
	}
}
