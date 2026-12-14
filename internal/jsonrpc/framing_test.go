package jsonrpc

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

func TestReadWriteFramesAndMaxDepth(t *testing.T) {
	// NDJSON roundtrip
	ndIn := `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"
	raw, fr, err := ReadFrame(bufio.NewReader(strings.NewReader(ndIn)))
	if err != nil || fr != FramingNDJSON {
		t.Fatalf("NDJSON ReadFrame: err=%v fr=%v", err, fr)
	}
	msg, err := ParseMessage(raw, fr)
	if err != nil || !msg.IsRequest() || msg.Method != "ping" {
		t.Fatalf("ParseMessage: err=%v msg=%+v", err, msg)
	}
	var out bytes.Buffer
	if err := WriteFrame(&out, raw, fr); err != nil || out.String() != ndIn {
		t.Fatalf("WriteFrame NDJSON: err=%v out=%q", err, out.String())
	}

	// Content-Length roundtrip
	body := `{"jsonrpc":"2.0","id":2,"result":{"ok":true}}`
	clIn := "Content-Length: 45\r\n\r\n" + body
	raw2, fr2, err := ReadFrame(bufio.NewReader(strings.NewReader(clIn)))
	if err != nil || fr2 != FramingContentLength || string(raw2) != body {
		t.Fatalf("Content-Length ReadFrame: err=%v fr=%v raw=%q", err, fr2, string(raw2))
	}

	// Nesting depth guard (> DefaultMaxDepth)
	deep := strings.Repeat("[", DefaultMaxDepth+5) + strings.Repeat("]", DefaultMaxDepth+5)
	if _, err := ParseMessage([]byte(deep), FramingNDJSON); err != ErrMaxDepthExceeded {
		t.Fatalf("expected ErrMaxDepthExceeded, got %v", err)
	}
}
