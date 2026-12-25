package jsonrpc

import (
	"bufio"
	"bytes"
	"testing"
)

func FuzzReadFrame(f *testing.F) {
	f.Add([]byte("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n"))
	f.Add([]byte("Content-Length: 40\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}"))
	f.Add([]byte("Content-Length: 999999999\r\n\r\n{}"))
	f.Add([]byte("[[[[[[[[[[[[[[["))
	f.Add([]byte("{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"tools/call\",\"params\":{}}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		br := bufio.NewReader(bytes.NewReader(data))
		for i := 0; i < 8; i++ {
			raw, fr, err := ReadFrame(br)
			if err != nil {
				break
			}
			_, _, _ = ParseBatchOrMessage(raw, fr)
		}
	})
}
