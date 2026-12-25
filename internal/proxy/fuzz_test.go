package proxy

import (
	"bytes"
	"io"
	"testing"
)

func FuzzSSEInspectReader(f *testing.F) {
	f.Add([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n\n"))
	f.Add([]byte(": keep-alive\n\ndata: plain text\n\n"))
	f.Add([]byte("data: {\"a\":1,\ndata: \"b\":2}\n\n"))
	f.Fuzz(func(t *testing.T, stream []byte) {
		if len(stream) > 256*1024 {
			return
		}
		cfg := DefaultConfig()
		cfg.Enforce = true
		cfg.MaxFrameBytes = 16 * 1024
		cfg.MaxSSEBytes = 64 * 1024
		hp, err := NewHTTPProxy("http://127.0.0.1:9", cfg)
		if err != nil {
			t.Fatal(err)
		}
		sr := newSSEInspectReader(io.NopCloser(bytes.NewReader(stream)), hp, "2025-11-25", reqBridgeMeta{sessionID: "fuzz"})
		_, _ = io.ReadAll(sr)
		_ = sr.Close()
	})
}
