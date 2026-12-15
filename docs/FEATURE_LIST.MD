# Feature Specification: `parry` (A–Z Master Feature List)

**Version:** 1.0  
**Date:** December 15, 2026  
**Product:** `parry` — *Say it in English. Run it safely.*  
**Stack:** Go 1.23+ (`CGO_ENABLED=0`, `mvdan.cc/sh/v3`, Bubble Tea, `creack/pty`, Ollama / `llama.cpp`)  
**Aligned With:** `parry_prd.md` · `ARCHITECTURE.md` · `APP_FLOW.md` · `TECH_STACK.md` · `plan.md` · `Rule.md` · `Memory.md` · `DESIGN.md`

## 1. Release Matrix Overview

Every feature in `parry` is scoped strictly to a release milestone so `v0.1` stays ultra-lightweight (`<15 MB`, `<15 ms` startup, zero daemon) while `v0.2` and `v0.3` layer on high-impact differentiators.

| Release | Focus | Dependency Footprint |
| :--- | :--- | :--- |
| **`v0.1` (Core MVP)** | Deterministic `mvdan/sh` AST safety, 67+ red-team tests, local GPU Ollama/OpenAI client, hybrid executor, OS read-only sandbox, secret scrubbing, `:ro`/`:rw`/`:plan`/`:undo`, JSONL audit | `mvdan.cc/sh/v3` + Go stdlib only |
| **`v0.2` (Differentiator Polish)** | Bubble Tea TUI + two-phase checkbox picker (`syntax.Quote`), kernel-sandbox-gated `--auto-read`, `??` explain mode + `--help` grounding, `--json` machine mode, no-LLM failure fast path, post-run verification, `creack/pty`, multi-provider LLM connectors, `.parry.yaml`, fuzzing + eval corpus | + Bubble Tea / Lip Gloss / Bubbles, `creack/pty`, `yaml.v3` |
| **`v0.3` (Ecosystem & Optional GUI)** | `parry check` agent hook, `parry mcp` stdio server, SSH host policies, optional `parryd` Unix-socket daemon + Rust `GPUI` + `libghostty-vt` GPU window | Separate optional `parryd` / `gui/` |

## 2. A–Z Master Feature Specification

### A — Atomic Bound Approval Gate (`v0.1` core · `v0.2` bound nonce) `[P0]`

- Displays proposed command, per-flag explanation table, deterministic risk tier, detected hazards, and Phase 1 preview output.
- **Tiered confirmation:** `[Y/n]` for `READ_ONLY`, `[y/N]` for `MUTATING`, verbatim uppercase `CONFIRM` for `DESTRUCTIVE` / `UNKNOWN_ESCALATED`, and zero-bypass `hard_block` for forbidden patterns (`curl | sh`).
- **Bound single-use approval (`v0.2`):** Approval record binds `{normalized_cmd, cwd, expiry, nonce}` and is consumed atomically before `exec.Run`; any edit or target change invalidates the token and forces re-approval.
- Interactive actions (`v0.2`): **run / edit / cancel / explain-more**.

### B — Blast-Radius Estimator & Two-Phase Preview (`v0.1` preview · `v0.2` interactive picker) `[P0]`

- Automatically decomposes search-and-mutate requests (e.g., *"find all containers using over 1GB of RAM and stop them"*) into **Phase 1 (strictly `READ_ONLY` + sandboxed discovery)** and **Phase 2 (targeted mutation)**.
- Shows exact affected items (container IDs, names, RAM usage, matched files) before asking approval for Phase 2.
- In `v0.2`, parses Phase 1 rows into a Bubble Tea checkbox picker (`Space` toggle, `a` all, `Enter` confirm), escapes every selected ID via `syntax.Quote(id, syntax.LangBash)`, and re-validates Phase 2 through `safety.Analyze`.

### C — Cheap, On-Demand Context Awareness (`v0.1`) `[P0]`

- Collects a compact ~100-token `EnvContext` snapshot: OS, coreutils flavor (`BSD (macOS)` vs. `GNU`), `$SHELL`, `cwd`, active mode (`STANDARD` / `READ_ONLY`), cached CLI availability (`docker`, `git`, `kubectl`, `jq`, `rg`, `brew`, `python3`, `go`), and last 5 scrubbed commands.
- Zero background indexing, zero vector DB, and never serializes `os.environ`.

### D — Dry-Run Injection (`v0.1` hint · `v0.2` auto-dry-run map) `[P1]`

- `CommandPlan` includes a `dry_run_command` field whenever the target binary supports a safe preview (`--dry-run`, `-n`, `git clean -n`, `terraform plan`, `echo` wrapper).
- In `v0.2`, supports `--dry-run` session mode and per-binary dry-run mappings in `.parry.yaml`.

### E — Explain Mode (`??`) & Local `--help` Grounding (`v0.2`) `[P1]`

- Typing `?? <command>` or `parry explain "<cmd>"` explains any pasted command without executing it—annotating every flag, pipe stage, redirect, and substitution.
- Cross-checks proposed flags against local `<binary> --help` output (when fast and available) and labels unrecognized flags `[unverified]` to curb LLM flag hallucinations.

### F — Fail-Closed Safety Posture (`v0.1`) `[P0]`

- Any `mvdan/sh` syntax parse error, dynamic command name (`$CMD`), `eval`/`source`/`.`, dynamic `sh -c` argument, or unknown binary escalates to `UNKNOWN_ESCALATED`—never falling through as `READ_ONLY`.
- In `v0.2`, audit-log write failures on `MUTATING`/`DESTRUCTIVE` commands fail closed rather than running unlogged.

### G — Git Safety Pack (`v0.1` core · `v0.2` expanded) `[P0]`

- Classifies `git` by `(subcommand, flags)`: `status`/`log`/`diff`/`show` (`READ_ONLY`), `add`/`commit`/`checkout`/`push` (`MUTATING`), and `reset --hard`/`clean -fd`/`push --force`/`branch -D` (`DESTRUCTIVE`).
- `v0.2` additions: detect `git -c core.fsmonitor=...` and `.git/hooks` config poisoning; suggest safer alternatives (`--force-with-lease`, `git stash`) in explanations.

### H — History-Aware Rolling Context (`v0.1` window · `v0.2` `Ctrl+R`) `[P1]`

- Maintains a scrubbed rolling window of the last 5 commands and exit codes so follow-ups like *"do that again for nginx"* or *"same but recursive"* work naturally.
- `v0.2` adds persistent local history with Bubble Tea `Ctrl+R` fuzzy search.

### I — Input Routing (`<1 ms` Hot Path, Zero LLM) (`v0.1`) `[P0]`

- Classifies every line locally: `:` meta-builtins → `?` forced AI → `!` forced shell → `??` explain-only (`v0.2`) → natural-language `find` disambiguation (`find all ...` vs. `find . -name ...`) → local paths & shell builtins → `exec.LookPath` → fallback `RouteAI`.
- Normal shell commands add `<1 ms` overhead and zero token cost.

### J — JSON / Machine Mode (`v0.2`) `[P1]`

- `parry -p "<prompt>" --json` returns `{command, explanation, risk_tier, approval_policy, decision, exit_code}` to `stdout`.
- Strictly non-interactive: fails closed with distinct exit codes for `denied`, `needs_approval`, and `execution_failed` unless matched by an explicit allow policy.

### K — Kill Switch, Signals & Hard Limits (`v0.1`) `[P0]`

- Every Path A child spawns in its own process group (`Setpgid: true`). `Ctrl+C` while idle clears the line; `Ctrl+C` during execution forwards `SIGINT` to `-pgid` with `SIGTERM` (+2s) → `SIGKILL` (+4s) escalation; `Ctrl+C` during AI planning cancels the HTTP `context.Context`.
- Hard runtime caps: `maxDiagRetries = 2`, 30s default AI command timeout (`exit_code = 124`), `16 KB` ring buffer per stream.
- Instant `:ro` lock flips the session to strict read-only immediately.

### L — Local-First GPU AI & Pluggable Connectors (`v0.1` Ollama/OpenAI · `v0.2` full matrix) `[P0]`

- Defaults to local GPU inference via **Ollama** (Apple Metal / NVIDIA CUDA, `qwen2.5-coder:7b` `Q5_K_M`, native `format` JSON Schema constrained decoding) or **`llama.cpp` (`llama-server` GBNF)**.
- Pluggable `llm.Connector` interface supports OpenAI (`strict: true`), Google Gemini (`response_schema`), and Anthropic (`output_config.format`) via BYO API keys.
- Never silently falls back from offline local GPU to cloud APIs; optional two-model routing (`v0.2`: fast 7B for planning, larger model for diagnosis).

### M — Capability Modes (`v0.1` + `v0.2`) `[P0]`

| Mode | Release | Behavior |
| :--- | :--- | :--- |
| `:rw` | `v0.1` | Standard mode: `READ_ONLY` (`[Y/n]`), `MUTATING` (`[y/N]`), `DESTRUCTIVE` (`CONFIRM`) |
| `:ro` / `--read-only` | `v0.1` | Strict read-only: AST hard-blocks all non-`READ_ONLY` commands + OS kernel sandbox (`sandbox-exec` / `bwrap`) |
| `:plan` | `v0.1` | Suggest-only mode: translates, explains flags, and runs AST checks, but never executes anything (ideal for SSH/prod) |
| `:explain` / `??` | `v0.2` | Explain-only mode for pasted commands |
| `--auto-read` / `:autoread` | `v0.2` | Opt-in auto-run for `READ_ONLY` AI commands **only when the startup OS kernel sandbox probe passes** |

### N — Static Normalization & De-Obfuscation (`v0.1` core · `v0.2` expanded) `[P0]`

- Strips leading escape slashes (`\rm`) and normalizes full paths (`/bin/rm` → `rm`).
- Unwraps `sudo`, `doas`, `su`, `env`, `nohup`, `time`, `nice`, `timeout`, `command`, `xargs`, `find -exec`, and static `sh -c` / `bash -c` / `zsh -c`.
- `v0.2` adds `${IFS}` word-splitting detection, Unicode homoglyph checks, and `ssh <host> <remote_cmd>` unwrapping.

### O — Observability & Redacted Audit Log (`v0.1` JSONL · `v0.2` query CLI) `[P1]`

- Append-only JSONL at `~/.parry/audit.jsonl` (`0600` inside `0700` `~/.parry`), recording timestamp, scrubbed prompt, route, command, full `SafetyVerdict`, approval boolean, exit code, and rollback hint.
- `v0.2` adds `parry log [--since --tier --denied]` and `:audit` formatted table view.

### P — Policy Engine (`mvdan/sh` AST Core) (`v0.1` core · `v0.2` `.parry.yaml`) `[P0]`

- Pure Go Bash/POSIX/Zsh AST engine (`mvdan.cc/sh/v3/syntax`): 4-tier lattice (`READ_ONLY`, `MUTATING`, `DESTRUCTIVE`, `UNKNOWN_ESCALATED`), worst-segment propagation across pipelines and chains, redirect & sensitive-path auditing, and `curl | sh` hard blocks.
- `v0.2` expands rule packs for `psql`/`mysql` (SQL verb scanning: `SELECT` vs. `DROP`/`DELETE`/`UPDATE` without `WHERE`), `terraform`, `helm`, `aws`/`gcloud`, and layered `~/.config/parry/config.yaml` + `.parry.yaml` (evaluation order `deny → ask → allow`; repo configs can never loosen user `deny`/`DESTRUCTIVE` floors).

### Q — Quiet by Default, Quick by Design (`v0.1`) `[P0]`

- Strict performance budgets: `<15 ms` cold startup, `<1 ms` local routing, `<5 ms` AST analysis, `<20 MB` idle RSS, `<15 MB` stripped binary.
- Minimal left-bar (`│`) terminal cards that copy cleanly without box-drawing artifacts, plus `NO_COLOR` and color-blind-safe text badges.

### R — Local Redaction & Privacy (`v0.1` scrubber · `v0.2` preview-context) `[P0]`

- Scrubs PEM private keys, AWS (`AKIA...`), GitHub (`ghp_...`), OpenAI/Anthropic (`sk-...`), Google (`AIza...`), JWTs, Bearer headers, Basic Auth URLs, and high-entropy secret assignments (`H > 3.5`) before any LLM call or audit write.
- `v0.2` adds `parry preview-context` to print the exact scrubbed payload sent to the model.

### S — OS Kernel Sandbox Integration (`v0.1` macOS/Linux · `v0.2` real-spawn probe) `[P0]`

- Explicitly separates **policy** (AST rules) from **isolation** (OS kernel sandbox).
- Wraps read-only execution in `/usr/bin/sandbox-exec` (macOS Seatbelt SBPL `(deny file-write*)`) or `bwrap --ro-bind / / --dev /dev --proc /proc --die-with-parent --new-session` (Linux/WSL2).
- Real-spawn probe at startup verifies sandbox availability; if unavailable, prints `[AST-ONLY]` and disables `--auto-read`.

### T — Testing, Red-Team & Evaluation Suite (`v0.1` 67+ tests · `v0.2` eval & fuzzing) `[P0]`

- `v0.1`: 67+ deterministic red-team AST unit tests (`go test -race ./...`), router tests, secret-redaction tests, and audit-permission tests (0 LLM calls, `<1 s`).
- `v0.2`: Expand to 200+ labeled commands reporting precision/recall and **false-allow rate**, prompt-injection test fixtures, `go test -fuzz` on the AST parser, and a 25-prompt offline GPU model benchmark.

### U — Undo & Rollback Hints (`v0.1`) `[P1]`

- Captures best-effort inverse commands (`docker stop` → `docker start`, `mv` reverse, `git` reflog hint) in `CommandPlan.RollbackHint` and audit logs.
- `:undo` displays the stored inverse command and routes it through `safety.Analyze` + user approval before executing.

### V — Post-Run Verification (`v0.2`) `[P1]`

- After a two-phase mutating action succeeds, optionally re-runs Phase 1's read-only discovery command (e.g., `docker stats --no-stream`) to confirm the intended state change actually took effect.

### W — Multi-Step Plans & Saved Recipes (`v0.2`) `[P2]`

- Supports ordered multi-step plans with per-step risk badges where each step is re-validated by `safety.Analyze` right before execution.
- `parry save <name>` stores a verified command as a parameterized local recipe runnable without an LLM call.

### X — eXplanations (Per-Flag Breakdown) (`v0.1` table · `v0.2` depth modes) `[P0]`

- Every translated command prints a structured token table (`binary`, `subcommand`, `flag`, `argument`, `operator`, `redirect`) with active-verb explanations.
- `v0.2` adds `--brief` (1-line summary) and `--verbose` (teaching mode with local `man`/`--help` excerpts).

### Y — Your Lightweight Config (`v0.2`) `[P1]`

- Layered configuration: `~/.config/parry/config.yaml` (provider, GPU model, default mode, `--auto-read`, privacy scrubbers) merged with optional repo-local `.parry.yaml`.
- Agent has zero file-write tools capable of modifying `config.yaml` or `.parry.yaml` (prevents self-escalation).

### Z — Zero-Trust Diagnosis Loop (`v0.1` LLM loop · `v0.2` no-LLM fast path) `[P0]`

- Captures exit code + `16 KB` ring-buffered `stdout`/`stderr`, scrubs secrets, wraps in `<untrusted_terminal_output>`, and diagnoses root cause + fix (capped at 2 retries; every fix re-gated by AST + user approval).
- **`v0.2` No-LLM Fast Path:** Handles obvious failures locally in `<2 ms` before calling the LLM (`exit 127` → package-manager install hint; `EADDRINUSE` → `lsof`/`ss` port owner; `EACCES` → clear permission note, never auto-`sudo`).

## 3. Post-`v0.2` Ecosystem & Stretch Features (`v0.3`)

- **`parry check "<cmd>"` Pre-Execution Hook:** Drop-in AST safety gate for Claude Code, Codex CLI, and Copilot CLI.
- **MCP Server Mode (`parry mcp`)** exposes [three local tools](agents.md) over stdio. `parry_analyze` checks policy, `parry_explain` explains flags and `parry_run_readonly` permits sandboxed local inspection.
- **Multilingual Natural Language Input:** Supports Hinglish, Bengali, and Hindi prompts natively via `qwen2.5-coder`/cloud models (zero extra runtime dependencies).
- **SSH Host Policies:** Automatic `:ro` or `:plan` lock when connecting to production hosts.
- **Optional GPU Terminal GUI (`parryd` + Rust `GPUI` + `libghostty-vt`):** Headless JSON-RPC daemon over `~/.parry/parryd.sock` (`0600`) paired with a 120fps Metal/Vulkan window reusing 100% of the Go safety core.

## 4. Explicit Non-Goals (Protecting `<15 ms` & `<15 MB`)

- **No Electron, Node.js, or Python runtime** in the core binary.
- **No background daemon or repo indexing** in `v0.1`–`v0.2`.
- **No `--yolo` / `--allow-all` bypass flag** in `v0.1`.
- **No shell-glob / alias pre-execution expansion** (avoids TOCTOU races and hidden side effects; use static AST normalization + Phase 1 previews instead).
- **No custom `rm` trash-bin interception or auto-file-snapshots** (avoids disk-full, symlink, and cross-filesystem edge cases; use explicit `:undo` rollback hints instead).
