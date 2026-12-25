package telemetry

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

const maxOCSFLineBytes = 16 * 1024 * 1024

// readLineBounded reads up to maxBytes for a single JSONL line without unbounded heap growth.
func readLineBounded(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		frag, err := br.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			if len(out)+len(frag) > maxBytes {
				return nil, fmt.Errorf("JSONL line exceeds max size (%d bytes)", maxBytes)
			}
			out = append(out, frag...)
			continue
		}
		if len(out)+len(frag) > maxBytes {
			return nil, fmt.Errorf("JSONL line exceeds max size (%d bytes)", maxBytes)
		}
		if len(out) == 0 {
			return bytes.Clone(frag), err
		}
		out = append(out, frag...)
		return out, err
	}
}

// CanonicalEventHash computes a deterministic SHA-256 digest over an OCSFEvent excluding record_integrity.
func CanonicalEventHash(ev OCSFEvent) string {
	ev.RecordIntegrity = nil
	b, _ := json.Marshal(ev)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ComputeEventHMAC computes an HMAC-SHA256 external witness tag over chain linkage and event hash.
func ComputeEventHMAC(key []byte, chainUID string, seq uint64, prevHash, eventHash string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(mac, "v1\x00%s\x00%d\x00%s\x00%s", chainUID, seq, prevHash, eventHash)
	return hex.EncodeToString(mac.Sum(nil))
}

// ChainReport summarizes cryptographic integrity verification of an OCSF JSONL log.
type ChainReport struct {
	TotalEvents    int      `json:"total_events"`
	VerifiedEvents int      `json:"verified_events"`
	ChainUIDs      []string `json:"chain_uids,omitempty"`
	HMACChecked    bool     `json:"hmac_checked"`
	Valid          bool     `json:"valid"`
	Failures       []string `json:"failures,omitempty"`
}

// VerifyOCSFChain validates record_integrity SHA-256 chains (and optional HMAC witness tags) across an OCSF JSONL stream.
func VerifyOCSFChain(r io.Reader, hmacKey []byte) (ChainReport, error) {
	rep := ChainReport{
		Valid:       true,
		HMACChecked: len(hmacKey) > 0,
	}
	br := bufio.NewReaderSize(r, 1024*1024)

	type chainState struct {
		lastSeq  uint64
		lastHash string
	}
	chains := make(map[string]*chainState)
	seenChain := make(map[string]bool)

	lineNo := 0
	for {
		line, err := readLineBounded(br, maxOCSFLineBytes)
		if len(line) > 0 {
			lineNo++
			trimmed := strings.TrimSpace(string(line))
			if trimmed != "" {
				var ev OCSFEvent
				if jerr := json.Unmarshal([]byte(trimmed), &ev); jerr != nil {
					rep.Valid = false
					rep.Failures = append(rep.Failures, fmt.Sprintf("line %d: malformed JSON: %v", lineNo, jerr))
				} else {
					rep.TotalEvents++
					ri := ev.RecordIntegrity
					if ri == nil {
						rep.Valid = false
						rep.Failures = append(rep.Failures, fmt.Sprintf("line %d: missing record_integrity block", lineNo))
					} else {
						if !seenChain[ri.ChainUID] {
							seenChain[ri.ChainUID] = true
							rep.ChainUIDs = append(rep.ChainUIDs, ri.ChainUID)
						}
						st := chains[ri.ChainUID]
						if st == nil {
							st = &chainState{}
							chains[ri.ChainUID] = st
						}
						lineValid := true
						if ri.Seq != st.lastSeq+1 {
							lineValid = false
							rep.Failures = append(rep.Failures, fmt.Sprintf("line %d (chain %s): sequence gap got %d want %d", lineNo, ri.ChainUID, ri.Seq, st.lastSeq+1))
						}
						if ri.PrevEventHash != st.lastHash {
							lineValid = false
							rep.Failures = append(rep.Failures, fmt.Sprintf("line %d (seq %d): prev_event_hash mismatch", lineNo, ri.Seq))
						}
						wantHash := CanonicalEventHash(ev)
						if ri.EventHash != wantHash {
							lineValid = false
							rep.Failures = append(rep.Failures, fmt.Sprintf("line %d (seq %d): event_hash tampering detected", lineNo, ri.Seq))
						}
						if len(hmacKey) > 0 {
							wantMAC := ComputeEventHMAC(hmacKey, ri.ChainUID, ri.Seq, ri.PrevEventHash, ri.EventHash)
							if !hmac.Equal([]byte(strings.ToLower(ri.HMACSHA256)), []byte(wantMAC)) {
								lineValid = false
								rep.Failures = append(rep.Failures, fmt.Sprintf("line %d (seq %d): hmac_sha256 mismatch", lineNo, ri.Seq))
							}
						}
						st.lastSeq = ri.Seq
						st.lastHash = ri.EventHash
						if lineValid {
							rep.VerifiedEvents++
						} else {
							rep.Valid = false
						}
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return rep, err
		}
	}
	if rep.TotalEvents == 0 {
		rep.Valid = false
		rep.Failures = append(rep.Failures, "empty OCSF log: zero events verified")
	}
	return rep, nil
}
