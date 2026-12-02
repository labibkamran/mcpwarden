// Fallback for servers on MCP 2025-11-25 and older, which is every server built on an SDK 1.x.
// They answer the stateless 2026-07-28 tools/list with a JSON-RPC error instead of tools: 400
// "Unsupported protocol version", or "Server not initialized" and "Mcp-Session-Id header is
// required" from a stateful server. Without the fallback the scan grades such a server on an
// error, and an open server passes MW001 and MW007. legacyToolsList runs the 2025-11-25 lifecycle
// instead: initialize, the initialized notification, then tools/list with the negotiated
// MCP-Protocol-Version and the Mcp-Session-Id the server issued, if any. All three are read-only
// (FR-011). The session is left to expire, because closing it takes a DELETE, which the read-only
// transport refuses. Every request carries the same extra headers as the tools/list it replaces,
// so the foreign-origin and authenticated probes test the same thing on both protocols.

package probe

import (
	"context"
	"encoding/json"
	"net/http"
)

const legacyProtocolVersion = "2025-11-25"

func needsLegacyFallback(ex *Exchange) bool {
	if isAuthChallenge(ex) || !speaksMCP(ex) {
		return false
	}
	_, listed := DecodeToolsList(ex.Header.Get("Content-Type"), ex.Body)
	return !listed
}

func (p *prober) legacyToolsList(ctx context.Context, endpoint string, extra func(*http.Request)) (*Exchange, error) {
	handshake, err := p.sendRPC(ctx, endpoint, initializeMethod, p.initializeBody, "", extra)
	if err != nil || !handshake.Succeeded() {
		return handshake, err
	}
	version := negotiatedVersion(handshake)
	session := func(req *http.Request) {
		if id := handshake.Header.Get("Mcp-Session-Id"); id != "" {
			req.Header.Set("Mcp-Session-Id", id)
		}
		extra(req)
	}
	if _, err := p.sendRPC(ctx, endpoint, initializedMethod, []byte(initializedBody), version, session); err != nil {
		return nil, err
	}
	return p.sendRPC(ctx, endpoint, toolsListMethod, []byte(legacyToolsListBody), version, session)
}

func (p *prober) sendRPC(ctx context.Context, endpoint, method string, body []byte, version string, extra func(*http.Request)) (*Exchange, error) {
	req, err := newRPCRequest(ctx, endpoint, method, version, body)
	if err != nil {
		return nil, err
	}
	extra(req)
	return p.send(req)
}

func negotiatedVersion(ex *Exchange) string {
	var msg struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
	}
	if json.Unmarshal(jsonPayload(ex.Header.Get("Content-Type"), ex.Body), &msg) != nil || msg.Result.ProtocolVersion == "" {
		return legacyProtocolVersion
	}
	return msg.Result.ProtocolVersion
}

const (
	initializedBody     = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	legacyToolsListBody = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
)

func initializeBody(clientVersion string) []byte {
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  initializeMethod,
		"params": map[string]any{
			"protocolVersion": legacyProtocolVersion,
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]string{"name": "mcpwarden", "version": clientVersion},
		},
	})
	return body
}
