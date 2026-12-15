package rules

import (
	"embed"

	"github.com/h4-labs/agenttap/internal/telemetry"
)

//go:embed sigma/mcp/*.yml
var EmbeddedSigmaFS embed.FS

// LoadEmbeddedMCPRules returns a compiled SigmaEngine using the bundled MCP rules.
func LoadEmbeddedMCPRules() (*telemetry.SigmaEngine, error) {
	return telemetry.LoadSigmaFS(EmbeddedSigmaFS, "sigma/mcp")
}
