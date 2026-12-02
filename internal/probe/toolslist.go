// The tools/list request (FR-007) and its decoder. MCP 2026-07-28 is stateless: a client sends
// tools/list directly, without an initialize handshake, and the MCP-Protocol-Version and
// Mcp-Method headers must match the method and the protocol version in params._meta. A server
// answers with JSON or with an SSE stream whose first event holds the JSON-RPC response;
// DecodeToolsList reads both and reports whether the response carried a result. An answer speaks
// MCP if it is a 401 or 403 challenge or a JSON-RPC 2.0 result or error; anything else, such as a
// 404 page, means the URL is not an MCP endpoint and must not be graded. Tool annotation hints
// are pointers because the specification gives an absent hint its own default, so absent and
// false must stay distinguishable. Servers that reject the stateless request get the 2025-11-25
// handshake instead (legacy.go).

package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"mime"
	"net/http"
)

const ProtocolVersion = "2026-07-28"

type Tool struct {
	Name        string           `json:"name"`
	Annotations *ToolAnnotations `json:"annotations"`
}

type ToolAnnotations struct {
	ReadOnlyHint    *bool `json:"readOnlyHint"`
	DestructiveHint *bool `json:"destructiveHint"`
}

func toolsListBody(clientVersion string) []byte {
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  toolsListMethod,
		"params": map[string]any{"_meta": map[string]any{
			"io.modelcontextprotocol/protocolVersion":    ProtocolVersion,
			"io.modelcontextprotocol/clientInfo":         map[string]string{"name": "mcpwarden", "version": clientVersion},
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		}},
	})
	return body
}

func newRPCRequest(ctx context.Context, url, method, protocolVersion string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Method", method)
	if protocolVersion != "" {
		req.Header.Set("MCP-Protocol-Version", protocolVersion)
	}
	return req, nil
}

func DecodeToolsList(contentType string, body []byte) ([]Tool, bool) {
	var msg struct {
		Result *struct {
			Tools []Tool `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(jsonPayload(contentType, body), &msg); err != nil || msg.Result == nil {
		return nil, false
	}
	return msg.Result.Tools, true
}

func rpcErrorMessage(ex *Exchange) string {
	var msg struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(jsonPayload(ex.Header.Get("Content-Type"), ex.Body), &msg)
	return msg.Error.Message
}

func isAuthChallenge(ex *Exchange) bool {
	return ex.Status == http.StatusUnauthorized || ex.Status == http.StatusForbidden
}

func speaksMCP(ex *Exchange) bool {
	if isAuthChallenge(ex) {
		return true
	}
	var msg struct {
		JSONRPC string          `json:"jsonrpc"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
	}
	err := json.Unmarshal(jsonPayload(ex.Header.Get("Content-Type"), ex.Body), &msg)
	return err == nil && msg.JSONRPC == "2.0" && (msg.Result != nil || msg.Error != nil)
}

func jsonPayload(contentType string, body []byte) []byte {
	if mediaType, _, err := mime.ParseMediaType(contentType); err == nil && mediaType == "text/event-stream" {
		return firstEventData(body)
	}
	return body
}

func firstEventData(stream []byte) []byte {
	var data [][]byte
	for _, line := range bytes.Split(stream, []byte("\n")) {
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 && len(data) > 0 {
			break
		}
		if value, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			data = append(data, bytes.TrimPrefix(value, []byte(" ")))
		}
	}
	return bytes.Join(data, []byte("\n"))
}
