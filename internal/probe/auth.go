// Authenticated mode (FR-013): with --header values, tools/list is sent once more as the user's
// client, so scope and audience rules can see what a token unlocks. The user's headers never
// replace the protocol headers. If the Authorization header carries a JWT, its aud claim is read
// without verifying the signature: only the audience is kept as evidence, never the token
// (FR-022), and a token that is not a JWT simply has no audience.

package probe

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

var ErrTokenRequired = errors.New("the server requires a token, so what a token unlocks and whether a foreign " +
	"Origin is refused were not tested; pass --header \"Authorization: Bearer <token>\" to test them")

var ErrTokenRefused = errors.New("the server refused the --header credentials, so what a token unlocks was not tested")

func (p *prober) addUserHeaders(req *http.Request) {
	for name, values := range p.opts.Headers {
		if req.Header.Get(name) == "" {
			req.Header[name] = values
		}
	}
}

func (p *prober) redact(text string) string {
	for _, values := range p.opts.Headers {
		for _, v := range values {
			if v != "" {
				text = strings.ReplaceAll(text, v, "[redacted]")
			}
		}
	}
	return text
}

func tokenAudience(authorization string) []string {
	scheme, token, found := strings.Cut(authorization, " ")
	if !found || !strings.EqualFold(scheme, "bearer") {
		return nil
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}
	var claims struct {
		Aud json.RawMessage `json:"aud"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return nil
	}
	var one string
	if json.Unmarshal(claims.Aud, &one) == nil && one != "" {
		return []string{one}
	}
	var many []string
	_ = json.Unmarshal(claims.Aud, &many)
	return many
}
