# Developing Parry

Run the commands below from the repository root. Building and testing Parry
requires no model, API key or running daemon. To install a release instead,
see [Download](../README.md#download).

## Prerequisites

Use [Go 1.26+](https://go.dev/doc/install) on all platforms to match CI’s
Go 1.26.x toolchain. The [module](../go.mod) declares Go 1.25.0 as its minimum.

Install [golangci-lint v2.16.0](https://golangci-lint.run/welcome/install/) and
`govulncheck`. Make sure your Go bin directory is on `PATH`.

```sh
go version
go install golang.org/x/vuln/cmd/govulncheck@latest
golangci-lint version
govulncheck -version
```

### Linux and WSL2

CI runs on Ubuntu 24.04. Install a C compiler for the race detector and
Bubblewrap for kernel-enforced read-only execution. In WSL2, keep the checkout
on the Linux filesystem for representative timings.

```sh
sudo apt-get update
sudo apt-get install -y build-essential bubblewrap
bwrap --ro-bind / / --dev /dev --proc /proc --die-with-parent --new-session --unshare-pid -- /bin/true
```

A successful probe exits silently. If AppArmor blocks unprivileged user
namespaces, see [Ubuntu sandbox troubleshooting](GETTING_STARTED.md#why-does-bubblewrap-report-operation-not-permitted-on-ubuntu-2404).
CI sets `kernel.apparmor_restrict_unprivileged_userns=0` on its disposable runner.
This relaxes a system-wide restriction. Prefer a targeted profile on a development
machine. If you temporarily change the setting, restore its previous value after testing.

### macOS

Install the Xcode Command Line Tools for the race detector. Parry probes
`sandbox-exec` at startup. Check the probe result in the startup banner before
testing automatic reads.

### Native Windows

Use Go 1.26+ and PowerShell 7 (`pwsh.exe`) on amd64 or arm64. Check that
`Get-Command pwsh.exe` finds it. Parry falls back to Windows PowerShell and
then CMD. Native Windows uses static checks only. Use WSL2 to exercise
Bubblewrap and the Linux race suite.

## Repository layout

| Path | Responsibility |
| --- | --- |
| [`cmd/parry`](../cmd/parry) | Interactive CLI, approvals, `check` and `mcp` |
| [`cmd/parryd`](../cmd/parryd) | Unix JSON-RPC daemon and session management |
| [`internal/audit`](../internal/audit) | Write and verify the local audit trail |
| [`internal/config`](../internal/config) | Load settings, repository policy and provider credentials |
| [`internal/core`](../internal/core) | Share impact previews, approval snapshots and diagnosis across clients |
| [`internal/exec`](../internal/exec) | Run processes, bound output and handle cancellation |
| [`internal/jsonobj`](../internal/jsonobj) | Decode JSON objects and reject duplicate fields |
| [`internal/llm`](../internal/llm) | Connect to model providers and validate structured responses |
| [`internal/redact`](../internal/redact) | Scrub secrets before logging or transmission |
| [`internal/router`](../internal/router) | Route input to the shell, planner, explainer or built-ins |
| [`internal/safety`](../internal/safety) | Apply deterministic AST policy and native Windows checks |
| [`internal/sandbox`](../internal/sandbox) | Probe and apply kernel read-only restrictions |
| [`internal/shell`](../internal/shell) | Select the platform shell |
| [`internal/targets`](../internal/targets) | Validate discovery results and quote selected targets |
| [`internal/tui`](../internal/tui) | Edit input and render pickers, prompts and safety cards |
| [`internal/winprivate`](../internal/winprivate) | Restrict private files to their Windows owner |
| [`contrib/`](../contrib/) | Platform launchers, terminal profiles and icons |
| [`docs/`](./) | User and contributor guides, evaluation results and terminal demo |
| [`eval/`](../eval/) | Offline prompt evaluation and policy fixtures |

See [guarded mode](guard.md) for the command review flow and
[guard evaluation](eval.md) for policy test results and reproduction steps.

## Build

These stripped builds match the [Makefile](../Makefile) and
[CI workflow](../.github/workflows/ci.yml). A local build reports `parry dev`.
The preview check should return `"executed":false`.

### Linux, WSL2 and macOS

```sh
go mod verify
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o parry ./cmd/parry
./parry --version
./parry preview --json 'touch report.txt'
```

`make build` runs the same CLI build. To work on [`parryd`](parryd.md),
run `make daemon` or use the equivalent command below.

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o parryd ./cmd/parryd
```

### Windows PowerShell

```powershell
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags="-s -w" -o parry.exe ./cmd/parry
.\parry.exe --version
.\parry.exe preview --json "rm -rf temp"
```

## Verification

Run the [mandatory gate](../CONTRIBUTING.md#mandatory-gate-before-every-commit-or-pr)
before every commit or PR. CI cross-builds the CLI for six OS and architecture
pairs and the daemon for the four Unix targets.

**Linux, WSL2 and macOS** — Keep `CGO_ENABLED=0` scoped to the builds above.
The race detector needs cgo. The following commands run the uncached tests,
25-prompt offline evaluation, [AST fuzz target](../internal/safety/fuzz_test.go),
linter and vulnerability scan.

```sh
go test -race -count=1 ./...
go run ./eval
go test -run='^$' -fuzz=FuzzAnalyze -fuzztime=30s ./internal/safety
golangci-lint run
govulncheck ./...
```

`make race` enables verbose output. CI uses `-count=1` to bypass cached results.
`make lint` and `make vuln` run the local tools. CI runs the scanner with
`go run golang.org/x/vuln/cmd/govulncheck@latest ./...`.

**Native Windows** — Run the native test job in PowerShell and the race suite
on Linux, WSL2 or macOS.

```powershell
$env:CGO_ENABLED = '0'
go test -count=1 ./...
```

## Engineering invariants

- Keep the implementation **100% pure Go**. The stripped CLI must stay below
  **15 MB** and cold startup below **15 ms**. Keep local routing under 1 ms,
  AST analysis under 5 ms and idle RSS under 20 MB.
- Keep policy deterministic. Classify every command locally, including fixes,
  discovery, selected targets and rollbacks. A model can propose a command
  but cannot authorize it. Require a successful sandbox probe for automatic reads.
- Never weaken or delete an AST red-team test. Add safe and adversarial cases
  for every rule, wrapper or policy fix. Keep failing fuzz inputs as regressions.
- Never commit real API keys or personal paths, including in fixtures. Scrub
  prompts and output before logging or sharing them. Follow the
  [security policy](../SECURITY.md) for private reports.

Before opening a PR, review the [safety rules](../CONTRIBUTING.md#safety-rules-non-negotiable),
[red-team test rules](../CONTRIBUTING.md#red-team-test-rules) and
[pull request requirements](../CONTRIBUTING.md#pull-requests).
