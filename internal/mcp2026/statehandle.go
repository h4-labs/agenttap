package mcp2026

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

var (
	ErrMalformedHandle = errors.New("malformed authenticated state handle")
	ErrInvalidMAC      = errors.New("invalid state handle HMAC or subject/issuer mismatch")
)

// StateHandleProtector wraps MCP 2026-07-28 stateless state handles and MRTR
// requestState opaque tokens with HMAC-SHA256 bound to the authenticated OAuth
// subject (sub) and issuer (iss), preventing cross-user replay or enumeration.
type StateHandleProtector struct {
	key []byte
}

// NewStateHandleProtector creates an HMAC-SHA256 protector using a >= 16-byte secret key.
func NewStateHandleProtector(key []byte) (*StateHandleProtector, error) {
	if len(key) < 16 {
		return nil, errors.New("state handle HMAC key must be at least 16 bytes")
	}
	cp := make([]byte, len(key))
	copy(cp, key)
	return &StateHandleProtector{key: cp}, nil
}

// Seal binds an opaque handle to (issuer, subject) and returns a compact token:
//
//	v1.<base64url(handle)>.<base64url(HMAC-SHA256(key, "v1\x00" + issuer + "\x00" + subject + "\x00" + handle))>
func (p *StateHandleProtector) Seal(issuer, subject, handle string) string {
	enc := base64.RawURLEncoding.EncodeToString([]byte(handle))
	mac := p.computeMAC(issuer, subject, handle)
	sig := base64.RawURLEncoding.EncodeToString(mac)
	return "v1." + enc + "." + sig
}

// Open verifies the HMAC under (issuer, subject) in constant time and returns the original handle.
func (p *StateHandleProtector) Open(issuer, subject, sealed string) (string, error) {
	parts := strings.Split(sealed, ".")
	if len(parts) != 3 || parts[0] != "v1" {
		return "", ErrMalformedHandle
	}
	rawHandle, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("%w: decode handle: %v", ErrMalformedHandle, err)
	}
	gotMAC, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", fmt.Errorf("%w: decode mac: %v", ErrMalformedHandle, err)
	}
	wantMAC := p.computeMAC(issuer, subject, string(rawHandle))
	if !hmac.Equal(gotMAC, wantMAC) {
		return "", ErrInvalidMAC
	}
	return string(rawHandle), nil
}

func (p *StateHandleProtector) computeMAC(issuer, subject, handle string) []byte {
	mac := hmac.New(sha256.New, p.key)
	mac.Write([]byte("v1"))
	mac.Write([]byte{0})
	mac.Write([]byte(issuer))
	mac.Write([]byte{0})
	mac.Write([]byte(subject))
	mac.Write([]byte{0})
	mac.Write([]byte(handle))
	return mac.Sum(nil)
}
