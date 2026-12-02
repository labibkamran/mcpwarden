// Package probe collects evidence about one MCP server with read-only requests. It is the only
// package that touches the network (SRS 6.1). The first request is an unauthenticated tools/list
// (FR-007); if it fails at the network level the target is unreachable (FR-014) and Collect
// returns an error. If its answer does not speak MCP, SpeaksMCP is false and no further request
// is sent, because nothing at the URL can be judged. Later probes that fail leave their field nil
// and add to ProbeErrors, because checks treat missing evidence as "cannot tell", never as a
// finding. ResourceMetadataMissing is true only when every metadata location answered and none
// held a document. With --header values the tools are also listed as the user's client (auth.go).
// Every tools/list falls back to the 2025-11-25 lifecycle when the server rejects the 2026-07-28
// request (legacy.go). An answer without a tool list adds a note, never a silent pass: the
// server's error message is quoted with %q, so control characters cannot reach a terminal, cut
// to maxMessageBytes and stripped of --header values (FR-022). A 401 or 403 adds ErrTokenRequired
// when no --header was given and ErrTokenRefused when it was, since the checks that need a token
// could not run.
package probe

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/labibkamran/mcpwarden/internal/target"
)

type Options struct {
	Timeout       time.Duration
	UserAgent     string
	ClientVersion string
	Headers       http.Header
}

type Evidence struct {
	Target        target.Target
	ToolsList     *Exchange
	Tools         []Tool
	ToolsListed   bool
	SpeaksMCP     bool
	ForeignOrigin *Exchange
	Preflight     *Exchange

	AuthToolsList   *Exchange
	AuthTools       []Tool
	AuthToolsListed bool
	TokenAudience   []string

	ResourceMetadata        *ResourceMetadata
	ResourceMetadataMissing bool
	AuthServerMetadata      *AuthServerMetadata

	ProbeErrors []error
}

type prober struct {
	client         *http.Client
	opts           Options
	toolsBody      []byte
	initializeBody []byte
}

const maxMessageBytes = 200

func Collect(ctx context.Context, t target.Target, opts Options) (*Evidence, error) {
	p := &prober{
		client:         newClient(opts.Timeout),
		opts:           opts,
		toolsBody:      toolsListBody(opts.ClientVersion),
		initializeBody: initializeBody(opts.ClientVersion),
	}
	endpoint := t.URL.String()
	ev := &Evidence{Target: t}

	toolsList, err := p.toolsList(ctx, endpoint, noExtraHeaders, ev)
	if err != nil {
		return nil, fmt.Errorf("tools/list: %w", err)
	}
	ev.ToolsList = toolsList
	ev.Tools, ev.ToolsListed = DecodeToolsList(toolsList.Header.Get("Content-Type"), toolsList.Body)
	if ev.SpeaksMCP = speaksMCP(toolsList); !ev.SpeaksMCP {
		return ev, nil
	}
	p.noteUnlistedTools(ev)

	ev.ForeignOrigin, err = p.foreignOriginToolsList(ctx, endpoint, ev)
	ev.note("foreign-origin tools/list", err)
	ev.Preflight, err = p.preflight(ctx, endpoint)
	ev.note("CORS preflight", err)
	if len(p.opts.Headers) > 0 {
		p.collectAuthenticated(ctx, endpoint, ev)
	}

	ev.ResourceMetadata, err = p.resourceMetadata(ctx, t.URL, toolsList)
	ev.note("protected resource metadata", err)
	ev.ResourceMetadataMissing = ev.ResourceMetadata == nil && err == nil
	ev.AuthServerMetadata, err = p.authServerMetadata(ctx, ev.ResourceMetadata)
	ev.note("authorization server metadata", err)
	return ev, nil
}

func (p *prober) collectAuthenticated(ctx context.Context, endpoint string, ev *Evidence) {
	answer, err := p.toolsList(ctx, endpoint, p.addUserHeaders, ev)
	ev.note("authenticated tools/list", err)
	if answer != nil {
		ev.AuthToolsList = answer
		ev.AuthTools, ev.AuthToolsListed = DecodeToolsList(answer.Header.Get("Content-Type"), answer.Body)
		if !ev.AuthToolsListed {
			ev.note("authenticated tools/list", p.noToolsError(answer))
		}
	}
	ev.TokenAudience = tokenAudience(p.opts.Headers.Get("Authorization"))
}

func (p *prober) toolsList(ctx context.Context, endpoint string, extra func(*http.Request), ev *Evidence) (*Exchange, error) {
	answer, err := p.sendRPC(ctx, endpoint, toolsListMethod, p.toolsBody, ProtocolVersion, extra)
	if err != nil || !needsLegacyFallback(answer) {
		return answer, err
	}
	legacy, err := p.legacyToolsList(ctx, endpoint, extra)
	if err != nil {
		ev.note(legacyProtocolVersion+" fallback", err)
		return answer, nil
	}
	if !speaksMCP(legacy) {
		return answer, nil
	}
	return legacy, nil
}

func (p *prober) noteUnlistedTools(ev *Evidence) {
	if ev.ToolsListed {
		return
	}
	if !isAuthChallenge(ev.ToolsList) {
		ev.note("tools/list", p.noToolsError(ev.ToolsList))
		return
	}
	if len(p.opts.Headers) == 0 {
		ev.note("tools/list", ErrTokenRequired)
	}
}

func (p *prober) noToolsError(ex *Exchange) error {
	if isAuthChallenge(ex) {
		return fmt.Errorf("HTTP %d: %w", ex.Status, ErrTokenRefused)
	}
	message := rpcErrorMessage(ex)
	if message == "" {
		return fmt.Errorf("HTTP %d without a tool list", ex.Status)
	}
	return fmt.Errorf("HTTP %d without a tool list: %q", ex.Status, p.redact(truncate(message, maxMessageBytes)))
}

func noExtraHeaders(*http.Request) {}

func truncate(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return strings.ToValidUTF8(s[:maxBytes], "") + "..."
}

func (ev *Evidence) note(probeName string, err error) {
	if err != nil {
		ev.ProbeErrors = append(ev.ProbeErrors, fmt.Errorf("%s: %w", probeName, err))
	}
}

func (p *prober) send(req *http.Request) (*Exchange, error) {
	req.Header.Set("User-Agent", p.opts.UserAgent)
	return send(p.client, req)
}
