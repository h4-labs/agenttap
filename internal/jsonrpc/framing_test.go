package jsonrpc

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestCheckMaxDepthAndParseBatchOrMessage(t *testing.T) {
	deep := strings.Repeat("[", DefaultMaxDepth+1) + strings.Repeat("]", DefaultMaxDepth+1)
	if err := CheckMaxDepth([]byte(deep), DefaultMaxDepth); !errors.Is(err, ErrMaxDepthExceeded) {
		t.Fatalf("expected ErrMaxDepthExceeded, got %v", err)
	}
	// Brackets inside string literals must not trigger depth limit.
	inStr := `{"jsonrpc":"2.0","id":1,"method":"echo","params":{"s":"` + strings.Repeat("[", DefaultMaxDepth+50) + `\"` + `"}}`
	if err := CheckMaxDepth([]byte(inStr), DefaultMaxDepth); err != nil {
		t.Fatalf("unexpected depth error for brackets inside string: %v", err)
	}

	if _, _, err := ParseBatchOrMessage([]byte("   "), FramingNDJSON); err == nil {
		t.Fatal("expected error on empty payload")
	}
	if _, _, err := ParseBatchOrMessage(make([]byte, MaxMessageBytes+1), FramingNDJSON); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("expected ErrMessageTooLarge, got %v", err)
	}

	msgs, isBatch, err := ParseBatchOrMessage([]byte(`[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":"2","result":{"ok":true}}]`), FramingNDJSON)
	if err != nil || !isBatch || len(msgs) != 2 {
		t.Fatalf("batch parse failed: len=%d isBatch=%v err=%v", len(msgs), isBatch, err)
	}
	if !msgs[0].IsRequest() || msgs[0].IDString() != "1" {
		t.Fatalf("unexpected first message: %+v", msgs[0])
	}
	if !msgs[1].IsResponse() || msgs[1].IDString() != "2" {
		t.Fatalf("unexpected second message: %+v", msgs[1])
	}

	if _, _, err := ParseBatchOrMessage([]byte(`[{"bad":`), FramingNDJSON); err == nil {
		t.Fatal("expected error on malformed batch")
	}
	if _, _, err := ParseBatchOrMessage([]byte(`[123]`), FramingNDJSON); err == nil {
		t.Fatal("expected error on non-object batch item")
	}
	if _, _, err := ParseBatchOrMessage([]byte(`[]`), FramingNDJSON); !errors.Is(err, ErrEmptyBatch) {
		t.Fatalf("expected ErrEmptyBatch for empty array, got %v", err)
	}
	if _, _, err := ParseBatchOrMessage([]byte(`[null]`), FramingNDJSON); !errors.Is(err, ErrInvalidBatchItem) {
		t.Fatalf("expected ErrInvalidBatchItem for null item, got %v", err)
	}
	if _, _, err := ParseBatchOrMessage([]byte(`["str"]`), FramingNDJSON); !errors.Is(err, ErrInvalidBatchItem) {
		t.Fatalf("expected ErrInvalidBatchItem for string item, got %v", err)
	}
}

func TestReadWriteFrameRoundTrip(t *testing.T) {
	// NDJSON with leading blank lines.
	in := "\n  \n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n"
	body, framing, err := ReadFrame(bufio.NewReader(strings.NewReader(in)))
	if err != nil || framing != FramingNDJSON {
		t.Fatalf("ReadFrame NDJSON failed: framing=%v err=%v", framing, err)
	}
	var out bytes.Buffer
	if err := WriteFrame(&out, body, FramingNDJSON); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(out.String(), "\n") || strings.Contains(out.String(), "Content-Length:") {
		t.Fatalf("unexpected NDJSON output: %q", out.String())
	}

	// Content-Length with extra header line.
	payload := `{"jsonrpc":"2.0","id":2,"result":{"ok":true}}`
	cl := "Content-Length: " + "45" + "\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n" + payload
	got, framing, err := ReadFrame(bufio.NewReader(strings.NewReader(cl)))
	if err != nil || framing != FramingContentLength || string(got) != payload {
		t.Fatalf("ReadFrame Content-Length failed: framing=%v err=%v got=%q", framing, err, string(got))
	}
	out.Reset()
	if err := WriteFrame(&out, got, FramingContentLength); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "Content-Length: 45\r\n\r\n") {
		t.Fatalf("unexpected Content-Length output: %q", out.String())
	}

	// Invalid Content-Length rejected.
	if _, _, err := ReadFrame(bufio.NewReader(strings.NewReader("Content-Length: -5\r\n\r\n"))); err == nil {
		t.Fatal("expected error for negative Content-Length")
	}
	if _, _, err := ReadFrame(bufio.NewReader(strings.NewReader("Content-Length: +5\r\n\r\nhello"))); err == nil {
		t.Fatal("expected error for signed Content-Length")
	}
	if _, _, err := ReadFrame(bufio.NewReader(strings.NewReader("Content-Length: 5\r\nContent-Length: 10\r\n\r\nhello"))); err == nil {
		t.Fatal("expected error for conflicting duplicate Content-Length headers")
	}
	// Identical duplicate Content-Length is accepted cleanly.
	if b, fr, err := ReadFrame(bufio.NewReader(strings.NewReader("Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}"))); err != nil || fr != FramingContentLength || string(b) != "{}" {
		t.Fatalf("expected matching duplicate Content-Length to succeed, got b=%q fr=%v err=%v", string(b), fr, err)
	}
	// Clean EOF on empty reader.
	if _, _, err := ReadFrame(bufio.NewReader(strings.NewReader("\n\n"))); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF, got %v", err)
	}
}
