package jsonrpc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	MaxMessageBytes = 16 * 1024 * 1024
	DefaultMaxDepth = 1000
)

var (
	ErrMaxDepthExceeded = fmt.Errorf("json: exceeded maximum nesting depth of %d", DefaultMaxDepth)
	ErrMessageTooLarge  = errors.New("jsonrpc: message exceeds 16 MiB limit")
	ErrEmptyBatch       = errors.New("jsonrpc: empty batch array is invalid")
	ErrInvalidBatchItem = errors.New("jsonrpc: batch items must be JSON objects")
)

type Framing int

const (
	FramingNDJSON Framing = iota
	FramingContentLength
)

// Message represents a single parsed JSON-RPC 2.0 frame with original framing metadata.
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
	Raw     []byte          `json:"-"`
	Framing Framing         `json:"-"`
}

func (m *Message) IsRequest() bool  { return m.Method != "" }
func (m *Message) IsResponse() bool { return m.Method == "" && (len(m.Result) > 0 || len(m.Error) > 0) }
func (m *Message) IDString() string { return strings.Trim(strings.TrimSpace(string(m.ID)), `"`) }

// CheckMaxDepth verifies JSON nesting depth does not exceed maxDepth in a single linear pass.
func CheckMaxDepth(data []byte, maxDepth int) error {
	var depth int
	var inStr, escaped bool
	for _, b := range data {
		if inStr {
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				inStr = false
			}
			continue
		}
		switch b {
		case '"':
			inStr = true
		case '{', '[':
			depth++
			if depth > maxDepth {
				return ErrMaxDepthExceeded
			}
		case '}', ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return nil
}

// ParseMessage validates nesting depth and parses a single JSON-RPC 2.0 payload.
func ParseMessage(raw []byte, framing Framing) (*Message, error) {
	if len(raw) > MaxMessageBytes {
		return nil, ErrMessageTooLarge
	}
	if err := CheckMaxDepth(raw, DefaultMaxDepth); err != nil {
		return nil, err
	}
	var m Message
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	m.Raw = append([]byte(nil), raw...)
	m.Framing = framing
	return &m, nil
}

// ParseBatchOrMessage validates size and nesting depth, then parses either a single JSON-RPC 2.0
// object or a JSON-RPC 2.0 batch array `[...]` into individual Message elements.
func ParseBatchOrMessage(raw []byte, framing Framing) ([]*Message, bool, error) {
	if len(raw) > MaxMessageBytes {
		return nil, false, ErrMessageTooLarge
	}
	if err := CheckMaxDepth(raw, DefaultMaxDepth); err != nil {
		return nil, false, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false, errors.New("jsonrpc: empty payload")
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, true, err
		}
		if len(items) == 0 {
			return nil, true, ErrEmptyBatch
		}
		out := make([]*Message, 0, len(items))
		for _, item := range items {
			it := bytes.TrimSpace(item)
			if len(it) == 0 || it[0] != '{' {
				return nil, true, ErrInvalidBatchItem
			}
			var m Message
			if err := json.Unmarshal(it, &m); err != nil {
				return nil, true, err
			}
			m.Raw = append([]byte(nil), it...)
			m.Framing = framing
			out = append(out, &m)
		}
		return out, true, nil
	}
	m, err := ParseMessage(trimmed, framing)
	if err != nil {
		return nil, false, err
	}
	return []*Message{m}, false, nil
}

// readBoundedLine reads a header/NDJSON line bounded by maxBytes to prevent unterminated-line OOM.
func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(line)+len(frag) > maxBytes {
			return nil, ErrMessageTooLarge
		}
		line = append(line, frag...)
		if err == bufio.ErrBufferFull {
			continue
		}
		return line, err
	}
}

// ReadFrame reads the next JSON-RPC message from r, supporting both NDJSON and Content-Length framing.
func ReadFrame(br *bufio.Reader) ([]byte, Framing, error) {
	const maxHeaderLineBytes = 16 * 1024
	for {
		line, err := readBoundedLine(br, MaxMessageBytes)
		if err != nil && len(line) == 0 {
			return nil, FramingNDJSON, err
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			if err != nil {
				return nil, FramingNDJSON, err
			}
			continue
		}
		if bytes.HasPrefix(bytes.ToLower(trimmed), []byte("content-length:")) {
			n, convErr := parseStrictContentLength(trimmed[len("content-length:"):])
			if convErr != nil {
				return nil, FramingContentLength, convErr
			}
			// Drain remaining headers until blank line and reject conflicting duplicate Content-Length headers.
			for {
				hline, herr := readBoundedLine(br, maxHeaderLineBytes)
				if herr != nil && len(hline) == 0 {
					return nil, FramingContentLength, herr
				}
				ht := bytes.TrimSpace(hline)
				if len(ht) == 0 {
					break
				}
				if bytes.HasPrefix(bytes.ToLower(ht), []byte("content-length:")) {
					dupN, dupErr := parseStrictContentLength(ht[len("content-length:"):])
					if dupErr != nil {
						return nil, FramingContentLength, dupErr
					}
					if dupN != n {
						return nil, FramingContentLength, fmt.Errorf("conflicting duplicate Content-Length headers: %d vs %d", n, dupN)
					}
				}
			}
			body := make([]byte, n)
			if _, rerr := io.ReadFull(br, body); rerr != nil {
				return nil, FramingContentLength, rerr
			}
			return body, FramingContentLength, nil
		}
		return trimmed, FramingNDJSON, nil
	}
}

func parseStrictContentLength(raw []byte) (int, error) {
	valStr := strings.TrimSpace(string(raw))
	if valStr == "" {
		return 0, fmt.Errorf("invalid Content-Length %q", valStr)
	}
	for i := 0; i < len(valStr); i++ {
		if valStr[i] < '0' || valStr[i] > '9' {
			return 0, fmt.Errorf("invalid Content-Length %q", valStr)
		}
	}
	n, err := strconv.Atoi(valStr)
	if err != nil || n < 0 || n > MaxMessageBytes {
		return 0, fmt.Errorf("invalid Content-Length %q", valStr)
	}
	return n, nil
}

// WriteFrame writes payload preserving the original NDJSON or Content-Length framing.
func WriteFrame(w io.Writer, payload []byte, framing Framing) error {
	if framing == FramingContentLength {
		header := fmt.Sprintf("Content-Length: %d\r\n\r\n", len(payload))
		if _, err := io.WriteString(w, header); err != nil {
			return err
		}
		_, err := w.Write(payload)
		return err
	}
	clean := bytes.TrimRight(payload, "\r\n")
	if _, err := w.Write(clean); err != nil {
		return err
	}
	_, err := w.Write([]byte("\n"))
	return err
}
