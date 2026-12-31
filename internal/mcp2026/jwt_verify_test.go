package mcp2026

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"testing"
	"time"
)

func signHS256JWT(t *testing.T, secret []byte, alg string, claimsJSON string) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"alg":%q,"typ":"JWT"}`, alg)))
	pay := base64.RawURLEncoding.EncodeToString([]byte(claimsJSON))
	signingInput := hdr + "." + pay
	if alg == "none" {
		return signingInput + "."
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig
}

func TestRedTeam_JWTVerifyHS256AndES256(t *testing.T) {
	secret := []byte("super-secret-hmac-key-2026")
	expFuture := time.Now().Add(10 * time.Minute).Unix()
	expPast := time.Now().Add(-5 * time.Minute).Unix()

	validClaims := fmt.Sprintf(`{"iss":"https://auth.example.org","sub":"svc-agent","aud":"https://mcp.example.org","exp":%d}`, expFuture)
	validHS := signHS256JWT(t, secret, "HS256", validClaims)

	cfgHS := JWTVerifyConfig{HMACSecret: secret}
	claims, vs := InspectBearerHeaderVerified("Bearer "+validHS, "https://auth.example.org", "https://mcp.example.org", true, cfgHS)
	if len(vs) != 0 || !claims.Verified || claims.Subject != "svc-agent" {
		t.Fatalf("expected verified HS256 JWT, got claims=%+v vs=%+v", claims, vs)
	}

	// Tampered signature rejected.
	tampered := validHS[:len(validHS)-2] + "AA"
	if _, vs := InspectBearerHeaderVerified("Bearer "+tampered, "https://auth.example.org", "https://mcp.example.org", true, cfgHS); !hasRule(vs, "MCP-OAUTH-005") {
		t.Fatalf("expected MCP-OAUTH-005 on tampered HS256 JWT, got %+v", vs)
	}

	// alg=none rejected even without verification key.
	noneTok := signHS256JWT(t, secret, "none", validClaims)
	if _, vs := InspectBearerHeaderVerified("Bearer "+noneTok, "https://auth.example.org", "https://mcp.example.org", true, JWTVerifyConfig{}); !hasRule(vs, "MCP-OAUTH-005") {
		t.Fatalf("expected MCP-OAUTH-005 on alg=none JWT, got %+v", vs)
	}

	// Expired token rejected.
	expiredClaims := fmt.Sprintf(`{"iss":"https://auth.example.org","sub":"svc-agent","aud":"https://mcp.example.org","exp":%d}`, expPast)
	expiredHS := signHS256JWT(t, secret, "HS256", expiredClaims)
	if _, vs := InspectBearerHeaderVerified("Bearer "+expiredHS, "https://auth.example.org", "https://mcp.example.org", true, cfgHS); !hasRule(vs, "MCP-OAUTH-005") {
		t.Fatalf("expected MCP-OAUTH-005 on expired JWT, got %+v", vs)
	}

	// ES256 sign & verify with PEM public key.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	hdrES := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"JWT"}`))
	payES := base64.RawURLEncoding.EncodeToString([]byte(validClaims))
	inputES := hdrES + "." + payES
	sum := sha256.Sum256([]byte(inputES))
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	_ = crypto.SHA256
	rawSig := make([]byte, 64)
	r.FillBytes(rawSig[:32])
	s.FillBytes(rawSig[32:])
	tokES := inputES + "." + base64.RawURLEncoding.EncodeToString(rawSig)

	cfgES := JWTVerifyConfig{PublicKeyPEM: pubPEM}
	claimsES, vsES := InspectBearerHeaderVerified("Bearer "+tokES, "https://auth.example.org", "https://mcp.example.org", true, cfgES)
	if len(vsES) != 0 || !claimsES.Verified || claimsES.Subject != "svc-agent" {
		t.Fatalf("expected verified ES256 JWT, got claims=%+v vs=%+v", claimsES, vsES)
	}

	// Wrong signature with wrong key fails closed.
	wrongSum := sha256.Sum256([]byte(inputES + "tamper"))
	r2, s2, _ := ecdsa.Sign(rand.Reader, priv, wrongSum[:])
	_ = new(big.Int)
	badSig := make([]byte, 64)
	r2.FillBytes(badSig[:32])
	s2.FillBytes(badSig[32:])
	tokBadES := inputES + "." + base64.RawURLEncoding.EncodeToString(badSig)
	if _, vs := InspectBearerHeaderVerified("Bearer "+tokBadES, "https://auth.example.org", "https://mcp.example.org", true, cfgES); !hasRule(vs, "MCP-OAUTH-005") {
		t.Fatalf("expected MCP-OAUTH-005 on invalid ES256 signature, got %+v", vs)
	}
}

func TestV012JWTRejectsUnsupportedCritAndReservedIPs(t *testing.T) {
	secret := []byte("super-secret-hmac-key-2026")
	expFuture := time.Now().Add(10 * time.Minute).Unix()
	claims := fmt.Sprintf(`{"iss":"https://auth.example.org","sub":"svc-agent","aud":"https://mcp.example.org","exp":%d}`, expFuture)
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT","crit":["b64"]}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(claims))
	input := hdr + "." + pay
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	tok := input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if _, vs := InspectBearerHeaderVerified("Bearer "+tok, "https://auth.example.org", "https://mcp.example.org", true, JWTVerifyConfig{HMACSecret: secret}); !hasRule(vs, "MCP-OAUTH-005") {
		t.Fatalf("expected MCP-OAUTH-005 for unsupported JWT crit header, got %+v", vs)
	}

	for _, u := range []string{"https://192.0.0.1/meta", "https://240.0.0.1/meta"} {
		if vs := AuditCIMDURL(u); !hasRule(vs, "MCP-CIMD-006") {
			t.Fatalf("expected MCP-CIMD-006 for reserved IP %s, got %+v", u, vs)
		}
		if _, blocked := CheckSSRFURL(u, nil); !blocked {
			t.Fatalf("expected CheckSSRFURL to block reserved IP %s", u)
		}
	}
}
