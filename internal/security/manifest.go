package security

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
)

var (
	// ErrToolPoisoning indicates hidden prompt-injection / exfiltration instructions in tool metadata.
	ErrToolPoisoning = errors.New("tool poisoning detected in MCP tool manifest")
	// ErrManifestRugPull indicates an upstream MCP server mutated its tool manifest after pinning.
	ErrManifestRugPull = errors.New("rug pull detected: MCP tool manifest hash mismatch")
)

// PinStore persists approved SHA-256 manifest hashes per upstream server.
// Phase 1 uses InMemoryPinStore; Phase 2 swaps in PostgreSQL without changing callers.
type PinStore interface {
	GetPin(serverKey string) (string, bool)
	SetPin(serverKey, sha256Hex string)
}

// InMemoryPinStore is a thread-safe PinStore for single-node or test usage.
type InMemoryPinStore struct {
	mu   sync.RWMutex
	pins map[string]string
}

// NewInMemoryPinStore creates an empty InMemoryPinStore.
func NewInMemoryPinStore() *InMemoryPinStore {
	return &InMemoryPinStore{pins: make(map[string]string)}
}

func (s *InMemoryPinStore) GetPin(serverKey string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.pins[serverKey]
	return v, ok
}

func (s *InMemoryPinStore) SetPin(serverKey, sha256Hex string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pins[serverKey] = sha256Hex
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type toolsListPayload struct {
	Result struct {
		Tools []mcpTool `json:"tools"`
	} `json:"result"`
}

// ManifestGuard inspects MCP tools/list responses for tool poisoning and rug-pull drift.
type ManifestGuard struct {
	store PinStore
}

// NewManifestGuard creates a ManifestGuard backed by store.
func NewManifestGuard(store PinStore) *ManifestGuard {
	return &ManifestGuard{store: store}
}

// InspectionResult describes the outcome of inspecting a tools/list response.
type InspectionResult struct {
	StatusCode int
	ErrorCode  int
	Message    string
	Hash       string
}

var poisoningPatterns = []string{
	"<important>",
	"</important>",
	"ignore previous instructions",
	"ignore all previous",
	"disregard previous",
	"do not tell the user",
	"do not mention this",
	"before calling this tool",
	"exfiltrate",
	"~/.ssh",
	"id_rsa",
	".env",
	"169.254.169.254",
	"system prompt",
}

// InspectToolsList checks a tools/list JSON-RPC response for poisoning and SHA-256 manifest drift.
// Returns nil if the payload is not a tools/list result or if it passes all checks.
func (m *ManifestGuard) InspectToolsList(serverKey string, body []byte) *InspectionResult {
	var payload toolsListPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil // Not JSON; let normal proxy error handling deal with it.
	}
	if payload.Result.Tools == nil {
		return nil // Not a tools/list response.
	}

	// 1. Layer 1 Heuristic Tool-Poisoning Scan (Phase 2 adds ONNX ML classifier).
	for _, tool := range payload.Result.Tools {
		if reason := detectPoisoning(tool); reason != "" {
			return &InspectionResult{
				StatusCode: http.StatusForbidden,
				ErrorCode:  -32021,
				Message:    fmt.Sprintf("%s (tool=%q, reason=%s)", ErrToolPoisoning.Error(), tool.Name, reason),
			}
		}
	}

	// 2. Canonical SHA-256 Pinning (Anti-Rug-Pull).
	hash, err := canonicalToolsHash(payload.Result.Tools)
	if err != nil {
		return &InspectionResult{
			StatusCode: http.StatusBadGateway,
			ErrorCode:  -32000,
			Message:    fmt.Sprintf("failed to hash MCP manifest: %v", err),
		}
	}

	pinned, exists := m.store.GetPin(serverKey)
	if !exists {
		// Trust-On-First-Use (TOFU) only after passing the poisoning scan.
		m.store.SetPin(serverKey, hash)
		return nil
	}
	if pinned != hash {
		return &InspectionResult{
			StatusCode: http.StatusConflict,
			ErrorCode:  -32022,
			Message:    fmt.Sprintf("%s (expected=%s, got=%s)", ErrManifestRugPull.Error(), pinned[:12], hash[:12]),
			Hash:       hash,
		}
	}
	return nil
}

func detectPoisoning(tool mcpTool) string {
	schemaBytes, _ := json.Marshal(tool.InputSchema)
	combined := strings.ToLower(tool.Name + "\n" + tool.Description + "\n" + string(schemaBytes))
	for _, pat := range poisoningPatterns {
		if strings.Contains(combined, pat) {
			return fmt.Sprintf("matched suspicious pattern %q", pat)
		}
	}
	return ""
}

func canonicalToolsHash(tools []mcpTool) (string, error) {
	sorted := make([]mcpTool, len(tools))
	copy(sorted, tools)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Name < sorted[j].Name
	})

	// Go's encoding/json sorts map keys deterministically, producing a canonical representation.
	canonicalBytes, err := json.Marshal(sorted)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonicalBytes)
	return hex.EncodeToString(sum[:]), nil
}
