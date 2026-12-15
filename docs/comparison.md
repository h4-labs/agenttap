# agenttap Architecture Comparison and Honest Limits

## Architectural Positioning

`agenttap` targets the runtime wire boundary and local agent workstation configuration plane without requiring Docker, Kubernetes, external cloud APIs, or an LLM judge in the hot path (`CGO_ENABLED=0`, zero external dependencies in `go.mod`).

| Capability | `agenttap` (`v0.7.0`) | `pipelab-org/pipelock` | `cisco-ai-defense/mcp-scanner` + `skill-scanner` | `snyk/agent-scan` | `docker/mcp-gateway` | `stacklok/toolhive` |
|---|---|---|---|---|---|---|
| **Runtime Binary** | Single static Go binary (`CGO_ENABLED=0`), `<10 MB` | Single Go binary + Landlock/seccomp | Python scanners + Go hooks (`defenseclaw`) | Python CLI + cloud API | Docker CLI plugin (requires Docker Engine) | Go CLI + container runtime / K8s |
| **Zero-Cloud / Zero-LLM Hot Path** | Yes (100% deterministic offline) | Yes (LLM optional/none) | Partial (best `SKILL.md` recall relies on LLM judge) | No (`SNYK_TOKEN` cloud API) | Yes | Yes (Sentry opt-out in Studio UI) |
| **Zero-Arg Local Fleet + `SKILL.md` Scan** | Yes (`agenttap` / `scan` across 4 scopes incl. Codex TOML) | `claude setup` + paid fleet mode | Yes | Yes | Connects profiles (`connect`) | Auto-configures IDEs |
| **MCP `2026-07-28` + `2025-x` Dual Bridge** | Yes (`initialize` <-> `server/discover`, SEP-2243 `-32020`) | Transport normalization | Negotiates `2026-07-28` | Metadata inspection | Gateway proxy | Gateway + OIDC proxy |
| **Cross-Server Toxic-Flow Taint Guard** | Deterministic per-session source -> sink FSM (`MCP-TAINT-001`) | Adaptive session chain & kill switch | Heuristic / YARA | `--full-toxic-flows` cloud analysis | Manual tool allowlists | Claim-based tool filtering |
| **Argument Guards (`CLI flags`, Strict Schema, Read-Only SQL)** | Yes (`-output` flag block, JCS schema check, SQL lexer) | DLP & injection patterns | Regex / YARA / LLM | Cloud heuristics | None | None |
| **Tamper-Evident OCSF 1.3+ & Embedded Sigma v2** | Native OCSF (`ai_agent`/`ai_capability`/`record_integrity`) + 19 Sigma rules + `replay` | Ed25519 Rekor receipts + OTel | SARIF / HTML / JSON (no OCSF/Sigma) | Structured JSON (no OCSF/OTel) | Call logs (no OCSF/Sigma) | OTel / Prometheus (no OCSF/Sigma) |
| **OS Sandbox Integration** | Generates `~/.srt-settings.json` (`protect --with-srt`) for Anthropic `srt` | Built-in Landlock / seccomp / sandbox-exec | Via `defenseclaw` hooks | None | Docker container isolation | Container isolation |

## Honest Limits (What `agenttap` Intentionally Does Not Claim to Solve)

1. **Direct Process File/Socket Access Outside MCP (`AST06`):** If a malicious `stdio` MCP server binary reads `~/.ssh/id_rsa` or opens raw outbound sockets directly inside its own OS process without sending payloads over JSON-RPC `stdin`/`stdout`, no wire-layer proxy can intercept that syscall. Pair `agenttap wrap` with OS kernel containment such as `@anthropic-ai/sandbox-runtime` (`agenttap protect --with-srt`), `bubblewrap`, `seccomp`, or containers.
2. **Pure Natural-Language Prompt Injection Recall (`MCP06` / `AST01` / `AST08`):** Subtle multi-turn natural-language persuasion in pure prose without code indicators, hidden Unicode, or dangerous sink commands evades static pattern matchers (a fundamental limit measured across static benchmarks). `agenttap` mitigates downstream impact deterministically via **Cross-Server Toxic-Flow Taint** (`openWorldHint` / untrusted source -> sink gating), **RFC 8785 Schema Pinning**, **Read-Only SQL / CLI Flag guards**, and **`Roots` confinement** rather than claiming magical English NLP classification.
3. **Remote OIDC JWKS Rotation Lookups:** `agenttap proxy` verifies JWT framing, rejects `alg=none`, enforces `exp`/`nbf` lifetimes, verifies offline `HS256`/`RS256`/`ES256` signatures (`--jwt-hmac-secret`, `--jwt-pubkey-pem`), and validates strict RFC 9207 `iss` + RFC 8707 `aud` bindings. Live remote HTTPS JWKS endpoint polling and key rotation are left to your upstream IDP gateway so the hot path remains zero-network and dependency-free.
4. **Windows / Linux Desktop Sandbox Profile Portability:** `agenttap protect --with-srt` emits hardened `.srt-settings.json` policies for Anthropic's `sandbox-runtime` (`srt`), which uses Seatbelt (`sandbox-exec`) on macOS and `bubblewrap` + `seccomp` on Linux; on Windows hosts, isolate local `stdio` servers using dedicated non-privileged accounts or container/VM boundaries.
