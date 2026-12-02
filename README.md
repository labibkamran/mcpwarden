# mcpwarden
Fast, offline security scanner for MCP servers — checks 2026-07-28 auth conformance (with a fallback for 2025-11-25 servers) and dangerous STDIO configs. Written in Go.

> Scan only servers you own or are authorized to test.

## Status

Release 1.0: `scan` checks remote MCP servers and MCP client config files (Claude Desktop, Cursor, Claude Code, VS Code) against rules [MW001–MW012](docs/rules.md) and reports a grade from A to F as text, JSON or SARIF. Signed binaries for Linux, macOS and Windows ship on every release, and a [GitHub Action](#github-action) runs scans in CI.

## Example

```text
$ mcpwarden scan https://mcp.example.com/mcp
https://mcp.example.com/mcp
  Grade D · 1 finding

  CRITICAL  MW001  No authentication required
            tools/list returned 200 with 7 tools and no token
            Fix:  Require OAuth 2.1 bearer tokens on every request and answer 401 without one.
            Docs: https://github.com/labibkamran/mcpwarden/blob/main/docs/rules.md#mw001

1 target: 1 scanned, 0 unreachable · 1 finding (1 critical)
```

Scan the servers in a client config the same way. Commands in it are read as text and never run; remote entries are probed like URL arguments:

```sh
mcpwarden scan --config ~/Library/Application\ Support/Claude/claude_desktop_config.json
mcpwarden scan --config .vscode/mcp.json https://mcp.example.com/mcp
```

`mcpwarden list-checks` prints every rule; [docs/rules.md](docs/rules.md) explains each one and how to fix it. MW011 and MW012 need a token in `--header` and are opt-in: turn them on with `--enable`.

## What mcpwarden sends

Only read-only requests, at most ten per server (nineteen for a 2025-11-25 server, see below) plus same-host redirects, each with a 10 s timeout and a 1 MB limit on the answer:

- `POST tools/list` without credentials, then again from `Origin: https://evil.example`, carrying any `--header` values
- with `--header` values, `POST tools/list` once more as your client, so scope and audience rules can see what the token unlocks
- an `OPTIONS` CORS preflight from that origin
- `GET` requests for OAuth metadata (RFC 9728, RFC 8414, OpenID Connect) on the server and its authorization server

MCP 2026-07-28 lists tools in one stateless request. A server on 2025-11-25 or older, which includes every server built on an SDK 1.x, answers that with an error, so mcpwarden repeats each `tools/list` the 2025-11-25 way: `initialize`, the `notifications/initialized` notification, then `tools/list` in the session the server opened. The session is left to expire rather than closed, because closing it takes a `DELETE`. When a server still returns no tool list, or needs a token you did not pass, the report says so in a note instead of grading as if the tools had been checked.

Redirects are followed only on the same host, at most three times. Requests identify themselves as `mcpwarden/<version>` with a link to this project.

## Usage

```sh
mcpwarden scan [URL...] [--config PATH]
               [--format text|json|sarif] [--output FILE]
               [--fail-on low|medium|high|critical]   # default high
               [--timeout 10s] [--concurrency 16]
               [--header "Authorization: Bearer $TOKEN"]
               [--enable MW011] [--disable MW003]
mcpwarden list-checks
mcpwarden version
```

Flags and URLs can come in any order; `--header`, `--enable` and `--disable` can repeat. `--config` reads `mcpServers` (Claude Desktop, Cursor, Claude Code) or `servers` (VS Code, comments allowed) from a file up to 1 MB. Only `http` and `https` URLs are accepted, and URLs with embedded credentials are rejected: pass credentials with `--header`, whose values never appear in output.

| Exit code | Meaning |
|---|---|
| 0 | Scan finished; no finding at or above `--fail-on` |
| 1 | Scan finished; at least one finding at or above `--fail-on` |
| 2 | Usage error or scanner failure, including an unreachable target or a URL that is not an MCP endpoint; no reliable result |

Exit code 1 wins when one target has findings and another is unreachable.

## Reports

`--format text` (the default) is for people. The two machine formats are stable:

- **`json`**: `schema_version` (now `1.0`; the major number changes only on a breaking change), `tool` with `name` and `version`, and `results`, one per target in input order. Each result has `target`, `status` (`scanned`, `unreachable` or `not-mcp`), `grade` when scanned, `error` when not, `config` (`path`, `line`, `server`) for config file entries, `findings` (always an array) and `notes` about probes that failed. Each finding has `rule_id`, `severity`, `title`, `evidence`, `remediation`, `owasp` and `docs_url`.
- **`sarif`**: SARIF 2.1.0 for GitHub code scanning and other SARIF viewers. Critical and high findings are errors, medium warnings, low notes, and each rule carries a `security-severity` so GitHub ranks the alerts. Config findings point at the server's line in the file; URL findings point at the URL's host and path. Upload the file with GitHub's `upload-sarif` action.

```sh
mcpwarden scan --config .vscode/mcp.json --format sarif --output mcpwarden.sarif
```

## Install

Download the archive for your platform from the [latest release](https://github.com/labibkamran/mcpwarden/releases/latest) and put `mcpwarden` on your `PATH`. Each release carries build provenance, a cosign-signed `checksums.txt` and an SBOM per archive. Verify an archive with either:

```sh
gh attestation verify mcpwarden_1.0.0_linux_amd64.tar.gz --repo labibkamran/mcpwarden

cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity https://github.com/labibkamran/mcpwarden/.github/workflows/release.yml@refs/tags/v1.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
sha256sum --check --ignore-missing checksums.txt
```

Or build it with Go 1.27 or later (with the default `GOTOOLCHAIN=auto`, older Go downloads it automatically):

```sh
go install github.com/labibkamran/mcpwarden/cmd/mcpwarden@latest
# or from a clone
make build   # writes bin/mcpwarden
```

## GitHub Action

The action installs the release binary for the runner, checks its provenance, scans, uploads the SARIF report to code scanning (alerts appear in the Security tab) and fails the job on findings at or above `fail-on`:

```yaml
permissions:
  contents: read
  security-events: write   # to upload SARIF

jobs:
  mcpwarden:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: labibkamran/mcpwarden@v1.0.0
        with:
          config: .vscode/mcp.json
          targets: https://mcp.example.com/mcp
          header: "Authorization: Bearer ${{ secrets.MCP_TOKEN }}"
```

Inputs: `targets` (URLs, space or newline separated), `config`, `fail-on` (default `high`), `header`, `enable`, `disable`, `upload-sarif` (default `true`; set `false` on pull requests from forks, which cannot upload), `sarif-file` (default `mcpwarden.sarif`) and `version` (defaults to the tag the action is used at). Outputs: `exit-code` and `sarif-file`. Pin the action to a commit SHA if your policy requires it.

## Development

Tools: Go, [golangci-lint v2](https://golangci-lint.run/docs/welcome/install/), make.

```sh
make check   # vet, lint, test (-race), govulncheck, build — same as CI
make test
make fmt
```

Project layout follows the [official Go module layout](https://go.dev/doc/modules/layout): commands in `cmd/`, logic in `internal/` with one package per feature, and integration tests with mock MCP servers in `test/`. See [AGENTS.md](AGENTS.md) for the package map and coding guidelines.

## License

Apache-2.0
