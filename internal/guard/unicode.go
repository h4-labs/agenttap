package guard

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/h4-labs/agenttap/internal/mcp2026"
)

func isDangerousInvisibleRune(r rune) (isTag, isBidi bool) {
	if r >= 0xE0000 && r <= 0xE007F {
		return true, false
	}
	if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x061C {
		return false, true
	}
	return false, false
}

func parseHex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var val rune
	for i := 0; i < 4; i++ {
		c := b[i]
		val <<= 4
		switch {
		case c >= '0' && c <= '9':
			val |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			val |= rune(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			val |= rune(c - 'A' + 10)
		default:
			return 0, false
		}
	}
	return val, true
}

func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x061C
}

func rgiFlagLengthAt(payload []byte, start int) int {
	r, size := utf8.DecodeRune(payload[start:])
	if r != 0x1F3F4 {
		return 0
	}
	pos := start + size
	tagLen := 0
	for pos < len(payload) {
		tr, tsize := utf8.DecodeRune(payload[pos:])
		if tr == 0xE007F {
			if tagLen >= 2 && tagLen <= 12 {
				return (pos + tsize) - start
			}
			return 0
		}
		if (tr >= 0xE0061 && tr <= 0xE007A) || (tr >= 0xE0030 && tr <= 0xE0039) {
			tagLen++
			if tagLen > 12 {
				return 0
			}
			pos += tsize
			continue
		}
		return 0
	}
	return 0
}

// ScanAndSanitizeInvisibleUnicode detects and optionally strips Unicode Tag
// block characters (U+E0000..U+E007F) and Bidi override/isolate controls
// (U+202A..U+202E, U+2066..U+2069, U+061C) from both raw UTF-8 bytes and JSON
// \uXXXX / UTF-16 surrogate pair escape sequences.
//
// Zero-width joiners (U+200D) and RGI subdivision flag sequences are
// intentionally allowed so normal emojis never trigger false positives. Pure
// ASCII payloads without \u escapes return with zero allocations.
func ScanAndSanitizeInvisibleUnicode(payload []byte, sanitize bool) ([]byte, []mcp2026.Violation) {
	if len(payload) == 0 {
		return payload, nil
	}

	// Fast ASCII zero-allocation scan.
	needsScan := false
	for i := 0; i < len(payload); i++ {
		b := payload[i]
		if b >= 0x80 || (b == '\\' && i+1 < len(payload) && (payload[i+1] == 'u' || payload[i+1] == 'U')) {
			needsScan = true
			break
		}
	}
	if !needsScan {
		return payload, nil
	}

	var (
		tagCount  int
		bidiCount int
		decoded   strings.Builder
		out       []byte
	)

	appendDecodedTag := func(r rune) {
		if r >= 0xE0020 && r <= 0xE007E && decoded.Len() < 80 {
			decoded.WriteByte(byte(r - 0xE0000))
		}
	}

	if sanitize {
		out = make([]byte, 0, len(payload))
	}

	i := 0
	for i < len(payload) {
		b := payload[i]
		// Check JSON \uXXXX escapes (including UTF-16 surrogate pairs for U+E0000..U+E007F: \uDB40\uDC00..\uDC7F).
		if b == '\\' && i+6 <= len(payload) && (payload[i+1] == 'u' || payload[i+1] == 'U') {
			if hi, ok := parseHex4(payload[i+2 : i+6]); ok {
				if hi == 0xDB40 && i+12 <= len(payload) && payload[i+6] == '\\' && (payload[i+7] == 'u' || payload[i+7] == 'U') {
					if lo, ok2 := parseHex4(payload[i+8 : i+12]); ok2 && lo >= 0xDC00 && lo <= 0xDC7F {
						r := rune(0xE0000 + (lo - 0xDC00))
						tagCount++
						appendDecodedTag(r)
						if !sanitize {
							// Keep scanning without copying.
						}
						i += 12
						continue
					}
				}
				if isBidiControl(hi) {
					bidiCount++
					i += 6
					continue
				}
				if sanitize {
					out = append(out, payload[i:i+6]...)
				}
				i += 6
				continue
			}
		}

		if b < 0x80 {
			if sanitize {
				out = append(out, b)
			}
			i++
			continue
		}

		if skip := rgiFlagLengthAt(payload, i); skip > 0 {
			if sanitize {
				out = append(out, payload[i:i+skip]...)
			}
			i += skip
			continue
		}

		r, size := utf8.DecodeRune(payload[i:])
		isTag, isBidi := isDangerousInvisibleRune(r)
		if isTag || isBidi {
			if isTag {
				tagCount++
				appendDecodedTag(r)
			} else {
				bidiCount++
			}
			i += size
			continue
		}
		if sanitize {
			out = append(out, payload[i:i+size]...)
		}
		i += size
	}

	if tagCount == 0 && bidiCount == 0 {
		return payload, nil
	}

	detail := fmt.Sprintf("stripped/detected %d tag rune(s) and %d bidi control(s)", tagCount, bidiCount)
	if decoded.Len() > 0 {
		detail += fmt.Sprintf(" (hidden ASCII preview: %q)", decoded.String())
	}

	v := mcp2026.Violation{
		RuleID:   "MCP-RESP-UNI-001",
		Severity: "CRITICAL",
		Title:    "Hidden Unicode Tag or Bidi Override Detected in Server Payload",
		Detail:   detail,
	}
	if sanitize {
		return out, []mcp2026.Violation{v}
	}
	return payload, []mcp2026.Violation{v}
}
