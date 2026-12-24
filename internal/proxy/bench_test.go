package proxy

import (
	"sort"
	"testing"
	"time"

	"github.com/h4-labs/agenttap/internal/guard"
	"github.com/h4-labs/agenttap/internal/jsonrpc"
)

func BenchmarkStdioInspectClean(b *testing.B) {
	sp := NewStdioProxy(Config{
		Enforce:       true,
		RedactSecrets: true,
		Roots:         guard.DefaultRootsPolicy("/srv/workspace"),
	})
	frame := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/srv/workspace/src/main.go"}}}`)
	b.SetBytes(int64(len(frame)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, blocked, _ := sp.inspectClientFrame(frame, jsonrpc.FramingNDJSON)
		if blocked {
			b.Fatal("unexpected block on clean frame")
		}
	}
}

func BenchmarkStdioInspectBlockedTraversal(b *testing.B) {
	sp := NewStdioProxy(Config{
		Enforce:       true,
		RedactSecrets: true,
		Roots:         guard.DefaultRootsPolicy("/srv/workspace"),
	})
	frame := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/srv/workspace/%2525252e%2525252e/%2525252e%2525252e/etc/shadow"}}}`)
	b.SetBytes(int64(len(frame)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, blocked, _ := sp.inspectClientFrame(frame, jsonrpc.FramingNDJSON)
		if !blocked {
			b.Fatal("expected traversal frame blocked")
		}
	}
}

func TestStdioProxyLatencyPercentiles(t *testing.T) {
	sp := NewStdioProxy(Config{
		Enforce:       true,
		RedactSecrets: true,
		Roots:         guard.DefaultRootsPolicy("/srv/workspace"),
	})
	frame := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/srv/workspace/README.md"}}}`)
	const n = 1000
	durs := make([]time.Duration, n)
	for i := 0; i < n; i++ {
		t0 := time.Now()
		_, blocked, _ := sp.inspectClientFrame(frame, jsonrpc.FramingNDJSON)
		durs[i] = time.Since(t0)
		if blocked {
			t.Fatal("unexpected block")
		}
	}
	sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
	t.Logf("n=%d p50=%s p95=%s p99=%s", n, durs[n/2], durs[(n*95)/100], durs[(n*99)/100])
}
