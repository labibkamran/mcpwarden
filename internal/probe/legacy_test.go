package probe_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/labibkamran/mcpwarden/internal/probe"
)

type rpcCall struct {
	method          string
	protocolVersion string
	sessionID       string
}

func legacyServer(t *testing.T) (*httptest.Server, func() []rpcCall) {
	t.Helper()
	var mu sync.Mutex
	var calls []rpcCall
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var msg struct {
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&msg)
		mu.Lock()
		calls = append(calls, rpcCall{msg.Method, r.Header.Get("MCP-Protocol-Version"), r.Header.Get("Mcp-Session-Id")})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Header.Get("MCP-Protocol-Version") == probe.ProtocolVersion:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Unsupported protocol version"}}`))
		case msg.Method == "initialize":
			w.Header().Set("Mcp-Session-Id", "s-42")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}`))
		case msg.Method == "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"delete_user"}]}}`))
		}
	}))
	return srv, func() []rpcCall {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(calls)
	}
}

func TestCollectFallsBackToTheSessionLifecycle(t *testing.T) {
	srv, calls := legacyServer(t)
	defer srv.Close()

	ev, err := collect(t, srv.URL, probe.Options{})

	if err != nil {
		t.Fatalf("Collect error: %v", err)
	}
	if !ev.ToolsListed || len(ev.Tools) != 1 || ev.Tools[0].Name != "delete_user" || len(ev.ProbeErrors) != 0 {
		t.Fatalf("ToolsListed %v, Tools %v, ProbeErrors %v; want delete_user and no notes", ev.ToolsListed, ev.Tools, ev.ProbeErrors)
	}
	want := []rpcCall{
		{method: "tools/list", protocolVersion: probe.ProtocolVersion},
		{method: "initialize"},
		{method: "notifications/initialized", protocolVersion: "2025-06-18", sessionID: "s-42"},
		{method: "tools/list", protocolVersion: "2025-06-18", sessionID: "s-42"},
	}
	if got := calls()[:4]; !slices.Equal(got, want) {
		t.Errorf("first calls = %+v, want %+v", got, want)
	}
}

func TestCollectNotesAnErrorInsteadOfTools(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"bad token Bearer s3cret \u001b[31m"}}`))
	}))
	defer srv.Close()

	ev, err := collect(t, srv.URL, probe.Options{Headers: http.Header{"Authorization": {"Bearer s3cret"}}})

	if err != nil {
		t.Fatalf("Collect error: %v", err)
	}
	notes := errors.Join(ev.ProbeErrors...).Error()
	if !strings.Contains(notes, "tools/list: HTTP 400 without a tool list") || !strings.Contains(notes, "authenticated tools/list: HTTP 400") {
		t.Errorf("notes = %q, want both tools/list probes reported", notes)
	}
	if strings.Contains(notes, "s3cret") || strings.Contains(notes, "\x1b") {
		t.Errorf("notes = %q, want the token redacted and control characters escaped", notes)
	}
}

func TestCollectNotesMissingAndRefusedTokens(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	tests := []struct {
		name    string
		headers http.Header
		want    error
	}{
		{name: "no token given", want: probe.ErrTokenRequired},
		{name: "token refused", headers: http.Header{"Authorization": {"Bearer expired"}}, want: probe.ErrTokenRefused},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := collect(t, srv.URL, probe.Options{Headers: tt.headers})

			if err != nil || len(ev.ProbeErrors) != 1 || !errors.Is(ev.ProbeErrors[0], tt.want) {
				t.Errorf("err %v, ProbeErrors %v; want only %v", err, ev.ProbeErrors, tt.want)
			}
		})
	}
}
