# Contributing to parry

Start with [Developing Parry](docs/DEVELOPING.md) for the repository layout
and build commands. Review the [safety rules](#safety-rules-non-negotiable)
before changing how Parry handles commands.

## Development setup

Parry supports Linux (including WSL2), macOS and native Windows
(`windows/amd64` and `windows/arm64`). Follow the
[platform setup instructions](docs/DEVELOPING.md#prerequisites) for your system.

[Bug report](.github/ISSUE_TEMPLATE/bug_report.yml) ·
[Feature request](.github/ISSUE_TEMPLATE/feature_request.yml) ·
[Pull request template](.github/PULL_REQUEST_TEMPLATE.md) ·
[Private security reports](SECURITY.md#reporting-a-vulnerability)

### Linux / WSL2 (Ubuntu 24.04)

```bash
# Go 1.25+ (the go.mod directive); the project is verified on Go 1.26.x
sudo apt-get install -y bubblewrap tmux
# Ubuntu 24.04 restricts unprivileged user namespaces; bubblewrap needs them
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
go install golang.org/x/vuln/cmd/govulncheck@latest
# golangci-lint v2: https://golangci-lint.run/welcome/install/
```

Build and test on the Linux filesystem (`~/src/parry`), not under `/mnt/c`:
cross-filesystem I/O makes timings meaningless, and PATH lookups through the
Windows mounts are slow.

### macOS

```bash
brew install go golangci-lint
go install golang.org/x/vuln/cmd/govulncheck@latest
# sandbox-exec ships with macOS
```

### Optional

- **Ollama** for live runs: `ollama serve` and `ollama pull qwen2.5-coder:7b`.
- **vhs** to render `docs/demo.tape`; **goreleaser** for local release checks.

## Mandatory gate (before every commit or PR)

All of these must pass:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o parry ./cmd/parry   # < 15 MB
go test -race -count=1 ./...
go run ./eval                                                             # offline 25-prompt eval
go test -run='^$' -fuzz=FuzzAnalyze -fuzztime=30s ./internal/safety
golangci-lint run
govulncheck ./...
```

[CI](.github/workflows/ci.yml) also produces static CLI builds for `linux/amd64`,
`linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64` and
`windows/arm64`. A native Windows job runs `go test -count=1 ./...`,
builds `parry.exe` and checks its version and JSON preview.

Performance budgets are part of correctness: cold start `< 15 ms`, AST analysis
`< 5 ms`, idle RSS `< 20 MB`, stripped binary `< 15 MB`, `CGO_ENABLED=0`.

## Safety rules (non-negotiable)

- **Every executable command goes through `internal/safety`.** No model output,
  rollback, fix or discovery command may reach a process without
  `safety.Analyze` and the approval path in `cmd/parry/approval.go`.
- **Fail closed.** Never default an unknown construct to `READ_ONLY`.
- **`internal/safety` stays pure:** no `internal/llm`, `internal/exec`,
  `net/http`, clocks or randomness.
- **Quote untrusted strings** with `syntax.Quote(v, syntax.LangBash)` and
  re-analyze the assembled command. Never `fmt.Sprintf` targets into shell.
- **Scrub before it leaves the process:** prompts, terminal output and audit
  records go through `internal/redact`.
- **No new dependencies** beyond `mvdan.cc/sh/v3`, Charm Bubble Tea, Lip Gloss,
  Bubbles, `creack/pty` and `gopkg.in/yaml.v3`. No CGo, no SDKs, no runtimes.
- **Repository config may only tighten.** Nothing in `.parry.yaml` may choose
  the model, endpoint or key, enable automation or weaken a tier.

## Red-team test rules

- Every new binary rule, wrapper unwrapper or bug fix in `internal/safety` adds
  **at least two** table cases: one safe positive and one adversarial bypass.
- **Never delete or weaken an existing red-team case** to make CI pass. If a
  case looks wrong, open an issue and explain why; a stricter verdict is fine.
- Prefer floor assertions (`minTier`) for adversarial cases so a future
  stricter rule never breaks them, and exact `READ_ONLY` for positives so false
  positives are caught.
- If the fuzzer finds a failure, keep the input as a regression case.

## Pull requests

- Keep changes scoped to one stage or fix; no drive-by refactors.
- Describe security trade-offs in code comments and in the PR.
- Never commit secrets, personal paths or real API keys, including in tests
  and fixtures.
