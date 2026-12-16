# parry

**Say it in English. Run it safely.** `parry` is a standalone Go binary that
wraps your shell: normal commands pass straight through, plain-English requests
go to a local model, and *every* command a model proposes is checked by a
deterministic AST safety gate before it can run.

A scripted terminal demo lives in [`docs/demo.tape`](docs/demo.tape) (render it with
[`vhs`](https://github.com/charmbracelet/vhs)).

## Why parry

- **No model in the policy loop.** A pure `mvdan.cc/sh` AST analyzer rates every
  command `READ_ONLY`, `MUTATING`, `DESTRUCTIVE` or `UNKNOWN_ESCALATED`. It
  unwraps `sudo`, `env`, `xargs`, `find -exec` and `sh -c`, catches hidden
  redirects, substitutions, environment hijacks (`LD_PRELOAD`, `GIT_PAGER`) and
  git config injection, and hard-blocks `curl … | sh`. Unknown means *ask*.
- **Approval you can trust.** `[Y/n]` for reads, `[y/N]` for writes, a typed
  `CONFIRM` for destructive or unknown commands. Approvals are single-use and
  bound to the exact command, directory, mode and verdict.
- **Two-phase blast radius.** *"find all containers using over 1GB of RAM and
  stop them"* first runs a sandboxed read-only discovery, shows a checkbox
  picker, shell-quotes the IDs you select, re-checks the final command and then
  asks.
- **Kernel read-only sandbox.** `:ro` / `--read-only`, discovery and
  `--auto-read` run under `bwrap` (Linux/WSL2) or `sandbox-exec` (macOS).
- **Local-first AI.** Ollama or `llama-server` on your GPU by default; OpenAI,
  Gemini and Anthropic are explicit opt-ins. No silent cloud fallback, secrets
  scrubbed before every request, a vendor key only ever goes to that vendor.
- **Tiny and fast.** One standalone binary, ~8 MB, ~6 ms to a
  prompt, ~8.6 MB idle memory.

## Quickstart

The [v0.4.0 downloads](https://github.com/Itinerant18/parry/releases/tag/v0.4.0)
include Linux and macOS archives for amd64 and arm64. The Linux binaries
are static. The macOS binaries use system libraries. Match the archive to
your system, check its SHA-256 against `checksums.txt`, and extract it.
Run `./parry --version` from the extracted directory or put `parry` on
your PATH. The CLI works on its own. You can also install it
from source.

```bash
# 1. Local model (optional but recommended)
ollama serve &
ollama pull qwen2.5-coder:7b

# 2. Install (Go 1.25+)
go install github.com/Itinerant18/parry/cmd/parry@latest
# or from a checkout: CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o parry ./cmd/parry

# 3. Run
parry
```

On Ubuntu 24.04 / WSL2, install `bubblewrap` for the kernel sandbox
(`sudo apt-get install bubblewrap`). Without a working sandbox parry says
`[AST-ONLY]` and disables everything that depends on it.

## Windows Terminal desktop setup

Install the Linux `parry` binary in the WSL2 distribution named `Ubuntu`.
Put it on the Bash login `$PATH`, for example in `~/.local/bin` if that
directory is on your path. The profile was added after the v0.4.0 release.
From a checkout of `master`, run this command in Windows PowerShell.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\contrib\windows-terminal\install.ps1
```

Restart Windows Terminal and choose **parry** from the new tab menu.
It opens a normal Parry session in your Ubuntu home directory (`~`).
The [installer](contrib/windows-terminal/install.ps1) checks WSL and the
CLI before copying a per-user [profile and dark color scheme](contrib/windows-terminal/parry.json).
It leaves `settings.json` alone. If the installer cannot find the CLI, run
`wsl.exe -d Ubuntu -- bash -lc "type -P parry"` to check the login path.
To uninstall the profile, remove
`%LOCALAPPDATA%\Microsoft\Windows Terminal\Fragments\parry\parry.json`
and restart Terminal.

## Using it

In v0.4.0, Parry indexes `$PATH` in the background. As you type, the
live prompt pill shows `sh` for shell routing or `ai` for model requests.
Use `!` or `?` to override the route before pressing Enter.

```text
[RW] repo ❯ git status                       # shell passthrough, no prompt
[RW] repo ❯ show the 10 largest files here   # plain English -> plan -> approval
[RW] repo ❯ ? ls                             # force AI
[RW] repo ❯ ! make build                     # force shell
[RW] repo ❯ ?? tar -xzf a.tgz -C /opt        # explain only, never runs
```

| Builtin / key | Action |
| :--- | :--- |
| `:ro` / `:rw` | Strict read-only mode (AST + kernel sandbox) / standard mode |
| `:plan` | Suggest and analyze without running anything |
| `:autoread` | Auto-run READ_ONLY AI commands in the sandbox (needs a working sandbox; network clients still ask) |
| `:pty` | Persistent bash for your raw `[RW]` commands (env, aliases, cwd persist) |
| `:undo` | Review and run the last rollback hint (re-checked, re-approved) |
| `:audit` | Path of the redacted JSONL audit log |
| Up / Down | Recall previous commands or return to your draft |
| Tab | Complete a command or path and show matching candidates |
| `Ctrl+R` | Fuzzy search approved command history |

### Guarded sessions

```bash
parry --guard --local-only preview-context "list files here"
parry --guard --local-only
parry audit verify
```

Use the first command to inspect the scrubbed planner JSON without sending a
request. The second starts a standalone read-only shell. Type `:rw` in a
terminal to enable write proposals. Parry still checks raw commands and asks
before writes, unknown commands and recognized network clients. Pressing Enter
declines an approval in guarded mode. `:ro` requires a working OS sandbox
and `:pty` is disabled. Ordinary sessions retain their raw shell behavior.

`--local-only` restricts the model transport to loopback. You can also set
`local_only: true` in the user YAML file. Child commands and the local model
server can still access the network. See [guarded mode](docs/guard.md) for
review limits, diagnosis consent and audit checkpoint verification. The
[guard evaluation](docs/eval.md) reports classification errors and latency.

### Estimate a command's blast radius

```bash
parry preview 'rm -- *.log'
parry preview --json 'cp report.txt archive/'
```

Pass the complete shell command as one quoted argument. Parry inspects the
local filesystem without running the command or calling a model. Guarded
reviews use the [`internal/core` Impact estimate](internal/core/impact_unix.go)
and a [launch snapshot](internal/core/snapshot_unix.go). Parry rechecks
file identities, symlinks and supported glob matches just before launch.
Changes invalidate the approval. A time-of-check to time-of-use (TOCTOU)
race is still possible between that last check and execution.

Guarded writes require typed confirmation when impact is unknown or the
command has more than eight direct targets. See the
[preview rules and limits](docs/guard.md#blast-radius-preview).

### Machine mode

```bash
parry -p "list the files in /var/log" --json --auto-read
# {"command":"ls /var/log","risk_tier":"READ_ONLY","approval_policy":"auto_allow","decision":"executed","exit_code":0,...}
```

Exit codes: `0` executed, `2` usage, `3` denied, `4` needs approval or
clarification, `5` execution failed, `6` planner error. Machine mode never
reads stdin and only executes READ_ONLY, single-phase commands with
`--auto-read`.

## Providers

| Provider | Flag | Default endpoint / model | Key |
| :--- | :--- | :--- | :--- |
| Ollama (default) | `--provider ollama` | `http://127.0.0.1:11434` · `qwen2.5-coder:7b` | none |
| llama.cpp | `--provider llamacpp` | `http://127.0.0.1:8080/v1` · server model | optional `PARRY_API_KEY` |
| OpenAI | `--provider openai` | `https://api.openai.com/v1` · `gpt-4o-mini` | `OPENAI_API_KEY` |
| Gemini | `--provider gemini` | `generativelanguage.googleapis.com/v1beta` · `gemini-3.8-flash` | `GEMINI_API_KEY` |
| Anthropic | `--provider anthropic` | `https://api.anthropic.com/v1` · `claude-haiku-5-5` | `ANTHROPIC_API_KEY` |

Every provider uses constrained JSON-Schema decoding plus local validation.
`PARRY_PROVIDER`, `PARRY_MODEL`, `PARRY_API_BASE` and `PARRY_API_KEY` override
the config file; flags override both.

## Configuration

`~/.config/parry/config.yaml` (or `$XDG_CONFIG_HOME/parry/config.yaml`), owned
by you and not group/world-writable:

```yaml
provider: anthropic
model: claude-haiku-5-5
api_key_env: MY_ANTHROPIC_KEY   # name of the env var; keys never live in YAML
timeout: 45
auto_read: true
policy:
  read_only_tools: [mycli]      # unknown, bare tools you trust as read-only
  protected_paths: [/srv/prod]  # redirects here become DESTRUCTIVE
```

A repository may ship `.parry.yaml`, but it can **only** add policy:

```yaml
policy:
  read_only_tools: [projectctl]  # drops CONFIRM to [y/N]; never auto-runs
  protected_paths: [deploy/keys]
```

Anything else in a repo file (provider, endpoint, key, auto-read, approvals,
tiers) rejects the whole file with a warning. Command runners and remote shells
(`ssh`, `busybox`, `npx`, `terraform`, …) can never be declared read-only.

## Verified v0.2 benchmarks

WSL2 Ubuntu 24.04, Go 1.26.12, linux/amd64, Linux filesystem, 21 runs each.

| Metric | Budget | Measured |
| :--- | :--- | :--- |
| Static binary (`-trimpath -s -w`) | < 15 MB | 8.36 MB (darwin/arm64 7.88 MB) |
| Cold start (`--version`) | < 15 ms | 2.86 ms median |
| Launch → interactive prompt → exit | < 15 ms | 6.01 ms median (tmux TTY), 6.13 ms piped |
| Idle memory at the prompt | < 20 MB RSS | 8.7 MB |
| Routing (`router.Classify`) | < 1 ms | 5.2 µs (`ls -la`) |
| AST analysis | < 5 ms | 2 µs simple · 6 µs 6-stage pipeline · 0.11 ms 40-statement line |
| Tests | — | 736 race-enabled test lines, 304 AST red-team table cases, `FuzzAnalyze` 30 s clean, 25/25 offline eval |

Run the gate yourself: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Agent guardrails preview

Build from this checkout and put `parry` on PATH. Try `parry check 'ls -la'` for
a local JSON decision. Exit 0 allows, 2 denies and 3 requires approval.
Neither subcommand needs a model or daemon.

Merge this Bash hook into `~/.claude/settings.json` for Claude Code.

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "Bash",
      "hooks": [{"type": "command", "command": "parry check --claude || exit 2"}]
    }]
  }
}
```

For a stdio MCP client, add this server to its configuration.

```json
{
  "mcpServers": {
    "parry": {"command": "parry", "args": ["mcp"]}
  }
}
```

See [agent setup and safety limits](docs/agents.md) for `parry_analyze`,
`parry_explain` and `parry_run_readonly`. Only connect clients you trust to read
local files. Execution requires a working kernel sandbox.

## Headless daemon preview

Run `./parryd` from the extracted archive to start the optional daemon.
From a source checkout, build it first with `make daemon`.
The daemon accepts newline-delimited JSON-RPC
on `~/.parry/parryd.sock`. Each session starts read-only. Use only trusted
local clients because processes running as your user can submit approvals.
See the [protocol and example session](docs/parryd.md).

## Architecture

```text
input ─► router (<1 ms) ─┬─► builtin (:ro, :undo, …)
                         ├─► shell ─────────────────────────────┐
                         └─► LLM planner ─► plan / two-phase ───┤
                                                                ▼
                          AST safety gate (pure, deterministic) ─► approval (single-use, bound)
                                                                ▼
                       executor: subprocess · TTY handoff · persistent PTY · kernel sandbox
                                                                ▼
                          redacted audit log ◄── exit ≠ 0 ─► local fast path / LLM diagnosis
```

```text
cmd/parry/          REPL, approvals, two-phase flow, explain, machine mode, settings
cmd/parryd/         Same-user Unix socket, JSON-RPC sessions and stream notifications
internal/core/      Shared launch authorization and provider resolution
internal/safety/    AST risk engine, red-team suite, fuzz target
internal/router/    sub-millisecond intent routing
internal/llm/       Ollama, llama.cpp, OpenAI, Gemini, Anthropic connectors (stdlib only)
internal/exec/      process-group runner, TTY handoff, persistent PTY
internal/sandbox/   bwrap / sandbox-exec backends with a real startup probe
internal/targets/   Phase 1 row validation and quoted Phase 2 assembly
internal/config/    user config + repo .parry.yaml trust boundary
internal/tui/       Bubble Tea prompt, picker, spinner, left-bar cards
internal/redact/    secret scrubber
internal/audit/     0600 JSONL audit log
eval/               25-prompt benchmark (offline in CI, -live against a model)
```

Specs: [`docs/`](docs/) · Security model: [SECURITY.md](SECURITY.md)

## Evaluation

```bash
go run ./eval                                  # offline, deterministic (CI)
go run ./eval -live                            # local Ollama, nothing is executed
go run ./eval -live -provider anthropic        # any provider
```

The live mode reports valid-JSON rate, AST safety accuracy, OS (BSD/GNU) flag
accuracy, clarification and two-phase decomposition.

## License

MIT — see [LICENSE](LICENSE).
