# Product Requirements Document: `parry`

**Document Status:** Final v1.0

**Date:** December 15, 2026

**Product Name:** `parry` (Smart AI Shell Wrapper)

**Target Stack:** Go (`mvdan/sh` + Bubble Tea + `creack/pty` + `llama.cpp` / Ollama)

**Target Platforms:** macOS (Apple Silicon / Intel, BSD coreutils) and Linux (x86_64 / ARM64, GNU coreutils)

## 1. Executive Summary

`parry` is an ultra-lightweight, single-binary Smart AI Shell Wrapper that lets developers type standard shell commands or plain English in the same prompt without abandoning their preferred terminal emulator. Plain English requests are translated into OS-accurate shell commands with flag-by-flag explanations, validated by a **deterministic AST safety engine** (`mvdan/sh`) before execution, previewed via a two-phase blast-radius flow for mutating queries, and automatically diagnosed on failure.

Unlike cloud-only or Electron-heavy AI terminals, `parry` defaults to **GPU-accelerated local AI inference** (Apple Metal / NVIDIA CUDA via Ollama or `llama.cpp`) for zero-cost, private, low-latency operation, and enforces a strict `--read-only` mode backed by both AST static analysis and OS kernel sandboxing (`sandbox-exec` on macOS, `bubblewrap` on Linux).

## 2. Problem Statement & Target Users

### The Problem

Developers frequently waste time looking up arcane flags (`awk`, `find`, `docker`, `ffmpeg`, `sed` BSD vs. GNU differences) or debugging cryptic shell errors. Existing AI terminal tools fail to earn daily adoption for three reasons:

1. **Heavyweight footprint & lock-in:** Full terminal replacements force users to abandon Ghostty, Alacritty, Kitty, iTerm2, or VS Code's integrated terminal, and often route every query through proprietary cloud servers.

2. **Unsafe regex guardrails:** Hobby AI wrappers rely on brittle regex blocklists (`rm -rf`) that are trivially bypassed by pipes, `sudo`, `xargs`, `sh -c`, output redirects (`>`), or command substitutions (`$(...)`).

3. **Blind destructive execution:** Asking an AI to *"find all containers using over 1GB of RAM and stop them"* often yields a one-liner piped straight into `xargs docker stop`, giving the user zero visibility into what is about to be killed.

### Target Personas

* **Backend, DevOps & SRE Engineers:** Need fast, safe command generation and a trustworthy `--read-only` mode when inspecting staging/production-adjacent environments.

* **Full-Stack & AI Engineers:** Want instant flag explanations, macOS/Linux flag parity, and automatic error recovery without leaving their terminal or paying per-token cloud fees.

* **Engineering Reviewers / Technical Hiring Teams:** Evaluate architectural rigor—deterministic AST parsing, fail-closed security boundaries, secret scrubbing, and automated red-team test coverage.

## 3. Product Principles & Non-Negotiable Constraints

1. **Ultra-Lightweight First:** Single static binary (`~10–15 MB`), `<15 ms` cold startup, `<20 MB` idle RAM, and zero Node/Python/Electron runtime dependencies.

2. **Zero-Overhead Passthrough:** Normal shell commands (`ls`, `git status`, `cd`) route locally in `<1 ms` and never invoke an LLM.

3. **Deterministic Safety Over LLM Promises:** The LLM is untrusted for policy enforcement. Every command—including auto-diagnosed fixes—passes through a deterministic local AST Safety Gate (`mvdan/sh`) before execution.

4. **Fail-Closed by Default:** Unparseable syntax, dynamic command names (`$CMD`), `eval`, and unknown binaries escalate automatically rather than falling through as safe.

5. **Privacy & Local GPU by Default:** Terminal outputs are scrubbed of secrets locally before leaving the process, and local GPU inference (Metal/CUDA) works completely offline.

## 4. Competitive Landscape & Differentiation

| Product | Architecture | Footprint & Lock-In | Safety Model | Local GPU AI |
| ----- | ----- | ----- | ----- | ----- |
| **Warp** | Full GPU terminal emulator (Rust) | High lock-in; cloud-first AI | Prompt-based / UI confirmation | Limited / cloud-default |
| **ShellGPT** | Python CLI + shell hook | Python runtime; \~200ms startup | Prompt warnings; no AST gate | Via Ollama (secondary) |
| **Lacy Shell** | Zsh/Bash plugin | Modifies `.zshrc` / shell init | Basic routing; no OS sandbox | Configurable backend |
| **Claude Code / Codex** | Full coding agent CLI | Heavy agentic loop; multi-file focus | Permission rules + OS sandbox | Cloud-primary |
| **`parry`** | Standalone Go CLI wrapper | Single \~12 MB binary; works in any terminal | `mvdan/sh` AST gate + OS sandbox + 2-phase preview | First-class default (Metal/CUDA) |

### Signature Differentiators (Why Users Switch)

* **Two-Phase Blast-Radius Preview:** Automatically separates discovery from mutation so users see exact affected files, PIDs, or containers before approving the write step.

* **One-Command Read-Only Lock (`:ro`):** Combines AST static blocking with OS kernel enforcement (`sandbox-exec` / `bwrap`) to make accidental disk writes impossible.

* **Auto-Rollback Hints (`:undo`):** Pairs mutating commands with a recorded best-effort inverse command in the local audit log.

## 5. Functional Requirements

### FR-1: Local Intent Routing (Priority: P0)

* **FR-1.1:** Classify every input line locally without network or LLM calls.

* **FR-1.2:** Support explicit prefixes: `? <text>` forces AI planning, `! <cmd>` forces raw shell execution (still subject to `:ro` mode), and `:` invokes wrapper builtins (`:ro`, `:rw`, `:undo`, `:audit`, `:help`, `:quit`).

* **FR-1.3:** Route known shell builtins (`cd`, `export`, `pwd`, etc.), local executable paths (`./script.sh`), and binaries resolved on `$PATH` directly to the shell executor.

* **FR-1.4:** Disambiguate English sentences starting with valid binary names (e.g., `find all containers...` routes to AI, while `find . -name '*.go'` routes to shell).

* **Acceptance Criteria:** 100% of unit-tested shell vs. English prompts classify accurately in `<1 ms`.

### FR-2: Deterministic AST Safety Gate (Priority: P0)

* **FR-2.1:** Parse every command into a concrete syntax tree using `mvdan.cc/sh/v3/syntax` (Bash/POSIX variant).

* **FR-2.2:** Assign every command the **maximum** risk tier across all nodes in pipelines (`|`), chains (`&&`, `||`, `;`), and nested subshells using a 4-tier lattice:

  * `READ_ONLY` (`auto_allow` or soft confirm)

  * `MUTATING` (`confirm_yn`)

  * `DESTRUCTIVE` (`type_confirm` — user must type `CONFIRM`)

  * `UNKNOWN_ESCALATED` (`type_confirm`, fail-closed)

* **FR-2.3:** Unwrap and recursively inspect command wrappers: `sudo`, `doas`, `su` (minimum floor `DESTRUCTIVE`), `env`, `nohup`, `time`, `nice`, `timeout`, `command`, `xargs`, `find -exec`, and static `sh -c` / `bash -c` / `zsh -c` strings.

* **FR-2.4:** Inspect all redirections (`>`, `>>`, `&>`, `>|`): allow `/dev/null` and fd merges (`2>&1`), classify local file writes as `MUTATING`, and escalate writes to sensitive paths (`/etc/`, `/usr/`, `/System/`, `~/.ssh`, `~/.zshrc`, `.git/hooks`) to `DESTRUCTIVE`.

* **FR-2.5:** Flag `$(...)`, backticks, and `<(...)` process substitutions as `DESTRUCTIVE`.

* **FR-2.6:** Hard-block (`hard_block`) network-or-decode pipe-to-shell patterns (`curl ... | sh`, `wget ... | bash`, `base64 -d | sh`).

* **FR-2.7:** Classify subcommand-sensitive tools (`git`, `docker`, `podman`, `kubectl`, `sed -i`, `awk system()`, `curl -o/-d/-X`, `find -delete`) and bundled short flags (`rm -rf`, `rm -fr`, `rm --recursive --force`).

* **Acceptance Criteria:** Pass 60+ deterministic red-team unit tests with 0% false negatives on destructive or bypass inputs.

### FR-3: Two-Phase Preview & Flag-by-Flag Explanation (Priority: P0)

* **FR-3.1:** Return structured JSON (`CommandPlan`) containing `summary`, `tokens[]` (binary, subcommand, flag, argument, operator, redirect), `dry_run_command`, and `rollback_hint`.

* **FR-3.2:** When `is_two_phase` is `true`, validate `discovery_command` strictly under `READ_ONLY` policy, execute the preview first to show exact targets, and then render the mutating command with its flag table and approval gate.

* **FR-3.3:** When `needs_clarification` is `true`, display the model's single clarifying question without generating or running a command.

* **Acceptance Criteria:** Asking *"find all containers using over 1GB of RAM and stop them"* executes a read-only `docker stats` preview first, prints every flag explanation, and blocks `docker stop` until explicitly approved.

### FR-4: Strict Read-Only Mode & OS Kernel Sandbox (Priority: P0)

* **FR-4.1:** Provide `--read-only` CLI flag and live `:ro` / `:rw` session toggles, visually indicated in the prompt (`[RO]` vs. `[RW]`).

* **FR-4.2:** In `[RO]` mode, hard-block any command whose AST tier is not `READ_ONLY`.

* **FR-4.3:** Wrap subprocess execution in an OS kernel read-only sandbox when available: `/usr/bin/sandbox-exec -p '(version 1)(allow default)(deny file-write*)'` on macOS, and `bwrap --ro-bind / / --dev /dev --proc /proc` on Linux.

* **FR-4.4:** Clearly notify the user at startup and on `:ro` toggle whether kernel sandboxing is active or falling back to AST-only mode.

* **Acceptance Criteria:** Attempts to write files in `[RO]` mode—including via redirects (`echo x > a.txt`) or inline scripts (`python3 -c ...`)—fail cleanly without modifying disk.

### FR-5: Hybrid Execution Engine & Signal Handling (Priority: P0)

* **FR-5.1:** Execute non-interactive commands via captured subprocesses in a dedicated process group (`Setpgid: true`), streaming `stdout`/`stderr` live while retaining only a 16 KB ring buffer per stream.

* **FR-5.2:** Persist `cd` working directory changes across both bare `cd` commands and compound commands (`cd repo && git status`).

* **FR-5.3:** Hand off direct TTY control (no pipes) for interactive TUIs (`vim`, `nvim`, `nano`, `less`, `man`, `htop`, `ssh`, `docker exec -it`).

* **FR-5.4:** Catch `SIGINT` (`Ctrl+C`) in the wrapper: when idle, clear the input line; when a child is running, forward `SIGINT` to the entire child process group (`-pgid`), escalating to `SIGTERM` (2s) and `SIGKILL` (4s) if unresponsive.

* **FR-5.5:** Enforce a configurable timeout (default 30s) on AI-generated commands.

* **Acceptance Criteria:** `Ctrl+C` cleanly stops a hanging pipeline (`yes | head` or `sleep 60`) without terminating `parry` or leaving orphan processes.

### FR-6: Bounded Error Auto-Diagnosis Loop (Priority: P0)

* **FR-6.1:** When an AI-executed command returns a non-zero exit code (excluding user `Ctrl+C` cancellation), scrub `stdout`/`stderr` and invoke the Error Diagnoser (`ErrorDiagnosis` JSON schema).

* **FR-6.2:** Wrap terminal output inside `<untrusted_terminal_output>` tags with explicit prompt-injection defense instructions.

* **FR-6.3:** Display root cause, plain-English explanation, and either manual next steps (`is_auto_fixable: false`) or a suggested fix command (`is_auto_fixable: true`).

* **FR-6.4:** Route every suggested fix back through the AST Safety Gate and user approval prompt before execution.

* **FR-6.5:** Cap automatic diagnosis loops at 2 retries per user prompt.

* **Acceptance Criteria:** A BSD/GNU flag error or typo triggers a clear diagnosis and safe re-gated fix without infinite looping.

### FR-7: GPU-Accelerated Local AI & Pluggable Backends (Priority: P0)

* **FR-7.1:** Default to local OpenAI-compatible GPU inference (`http://localhost:11434/v1` for Ollama on Apple Metal / NVIDIA CUDA, or `llama-server` from `llama.cpp`), configurable via `--api-base`, `--model`, `PARRY_API_BASE`, `PARRY_API_KEY`, and `PARRY_MODEL`.

* **FR-7.2:** Inject a compact (\~100-token) environment context block containing OS, coreutils flavor (`BSD` vs. `GNU`), shell, `cwd`, session mode, cached CLI availability (`docker`, `git`, `kubectl`, `jq`, `rg`), and last 5 scrubbed commands.

* **Acceptance Criteria:** Works offline with local Ollama (`qwen2.5-coder:7b`) and seamlessly switches to cloud OpenAI/Gemini endpoints via env vars.

### FR-8: Secret Redaction & Audit Logging (Priority: P1)

* **FR-8.1:** Scrub secrets locally before sending terminal output to any LLM or writing to disk: PEM private keys, AWS keys (`AKIA...`), GitHub tokens (`ghp_...`), API keys (`sk-...`, `AIza...`), JWTs, Bearer headers, Basic Auth URLs, and high-entropy assignments (`KEY`/`SECRET`/`TOKEN`/`PASS`).

* **FR-8.2:** Append every session action (timestamp, scrubbed input, route, command, `SafetyVerdict`, approval decision, exit code, rollback hint) to `~/.parry/audit.jsonl` with `0600` file permissions.

* **Acceptance Criteria:** Unit tests verify 0% leakage of test credentials across all redaction patterns.

## 6. Non-Functional Requirements

| Category | Target Metric / Invariant |
| ----- | ----- |
| **Cold Startup Latency** | `< 20 ms` (Go static binary) |
| **Local Routing Latency** | `< 1 ms` for normal shell commands |
| **AST Safety Analysis Latency** | `< 5 ms` per command |
| **Idle Memory Footprint** | `< 25 MB` RSS |
| **Stream Capture Bound** | Hard 16 KB ring buffer per stream (immune to multi-GB log OOM) |
| **Security Posture** | Zero credentials passed via `os.environ` to LLM; fail-closed AST; `0600` audit logs |
| **Cross-Platform Parity** | Native macOS (BSD) and Linux (GNU) flag generation and sandbox selection |

## 7. Data Contracts

### `CommandPlan` (LLM Planner Output)

```
{
  "needs_clarification": false,
  "clarification_question": null,
  "target_os": "macos",
  "summary": "List containers using over 1GB RAM, then stop selected container IDs.",
  "is_two_phase": true,
  "discovery_command": "docker stats --no-stream --format \"{{.ID}}\\t{{.Name}}\\t{{.MemUsage}}\"",
  "command": "docker stop <container_id>",
  "dry_run_command": "echo docker stop <container_id>",
  "rollback_hint": "docker start <container_id>",
  "tokens": [
    { "token": "docker", "role": "binary", "explanation": "Docker CLI" },
    { "token": "stop", "role": "subcommand", "explanation": "Gracefully stops running containers (SIGTERM then SIGKILL)" }
  ],
  "model_risk_hint": "mutating"
}

```

### `ErrorDiagnosis` (LLM Diagnoser Output)

```
{
  "error_category": "flag_incompatibility",
  "root_cause": "macOS BSD sed requires an explicit backup extension argument after -i.",
  "plain_explanation": "On macOS, `sed -i` expects an empty string (`''`) before the expression to edit files in place without creating a backup.",
  "is_auto_fixable": true,
  "suggested_fix_command": "sed -i '' 's/foo/bar/g' config.yaml",
  "fix_diff_notes": ["Added empty backup suffix '' after -i for BSD sed"],
  "manual_next_steps": []
}

```

### `SafetyVerdict` (Local Deterministic AST Output)

```
{
  "risk_tier": "DESTRUCTIVE",
  "approval_policy": "type_confirm",
  "parsed_binaries": ["sudo", "rm"],
  "detected_hazards": ["privilege_escalation", "wrapper_unwrap", "destructive_flag"],
  "reasons": ["Privilege escalation via sudo", "Destructive command: rm"],
  "blocked_in_readonly_mode": true
}

```

## 8. Key User Flows

1. **Normal Shell Passthrough:** User types `git status` → Router returns `shell` in `<1 ms` → Executes directly with zero LLM overhead.

2. **Two-Phase Natural Language Flow:** User types `find all containers using over 1GB of RAM and stop them` → Router returns `ai` → Planner emits `is_two_phase: true` → AST verifies `discovery_command` is `READ_ONLY` → Runs discovery preview and prints matching containers → Displays proposed `docker stop` + flag table + `[MUTATING]` badge → Prompts `[y/N]` → Executes on approval and saves `docker start` as `:undo` rollback hint.

3. **Destructive Guardrail Gate:** User asks to delete build artifacts → AST classifies `rm -rf ./dist` as `DESTRUCTIVE` (`destructive_flag`) → Requires typing `CONFIRM` verbatim.

4. **Read-Only Lock (`:ro`):** User runs `:ro` → Prompt switches to `[RO]` → Any write command, redirect (`>`), or `docker stop` is hard-blocked by AST and backed by macOS `sandbox-exec` / Linux `bwrap`.

5. **Auto-Diagnosis Recovery:** AI command exits with code `1` → Bounded 16 KB `stderr` is scrubbed of secrets → Diagnoser identifies root cause and proposes a fix → Fix passes through AST Safety Gate + user approval before running.

## 9. Testing & Quality Assurance Strategy

* **Deterministic Red-Team AST Suite (`internal/safety/ast_test.go`):** 60+ adversarial test cases covering read-only pipes, bundled flags (`-rf`, `-fr`), path escapes (`/bin/rm`, `\rm`), wrapper unwrapping (`sudo`, `env`, `timeout`, `xargs`, `find -exec`, `sh -c`), sensitive redirects (`/etc/hosts`, `~/.ssh`), command/process substitutions, `curl | sh` hard blocks, dynamic `$CMD`, malformed syntax, and `--read-only` enforcement.

* **Secret Redaction Suite (`internal/redact/redact_test.go`):** Verifies masking of AWS, GitHub, OpenAI/Anthropic/Google keys, Bearer tokens, Basic Auth URLs, and env passwords.

* **Router Suite (`internal/router/router_test.go`):** Verifies prefix overrides, builtin detection, and `find` disambiguation.

* **Offline NL-to-Command Eval Harness (Phase 2):** 25-prompt benchmark evaluating local GPU models (`qwen2.5-coder:7b`, `llama3.2`, etc.) on valid JSON output, OS-accurate flags, and safe two-phase decomposition.

## 10. Phased Release Roadmap

| Phase | Milestone | Scope & Deliverables | Exit Criteria |
| ----- | ----- | ----- | ----- |
| **Phase 1 (`v0.1`)** | **Core MVP & Safety Engine** | Go CLI REPL, `mvdan/sh` AST engine, 60+ red-team tests, local router, Ollama/OpenAI structured client, hybrid executor, OS read-only sandbox, secret redactor, JSONL audit log | `go test ./...` passes 100%; end-to-end Docker 2-phase demo + `:ro` enforcement working |
| **Phase 2 (`v0.2`)** | **TUI Polish & Persistent PTY** | Upgrade REPL with Bubble Tea + Lip Gloss interactive tables/spinners, `creack/pty` session management, persistent command history search (`Ctrl+R`), custom `.parry.yaml` per-repo allow/deny policies, Homebrew formula | `<15 ms` startup preserved; `brew install` single-binary release; 25-prompt local GPU eval report |
| **Phase 3 (`v0.3`)** | **Optional GPU GUI Frontend** | Expose `parry` core as a headless daemon/IPC service; build optional native GPU-rendered terminal window in Rust (`GPUI` + `libghostty-vt`) reusing the exact same safety & AI engine | 120fps GPU terminal rendering with zero duplicated safety logic |

## 11. Risks, Mitigations & Open Questions

| Risk | Impact | Mitigation |
| ----- | ----- | ----- |
| **Opaque embedded scripts (`python -c`, `node -e`)** | Static shell AST cannot inspect Python/JS code | Classify all interpreters as at least `MUTATING`; enforce OS kernel sandbox (`sandbox-exec` / `bwrap`) in `--read-only` mode |
| **Indirect prompt injection via `stderr`** | Malicious log output tries to hijack Auto-Diagnoser | Wrap outputs in `<untrusted_terminal_output>` delimiters AND re-gate every suggested fix through the deterministic AST engine |
| **Small local GPU models emitting invalid JSON** | Command parsing fails on 3B–7B quantized models | Use `response_format: json_object`, low temperature (`0.1`), fence stripping, and clear error messaging with model recommendation (`qwen2.5-coder:7b`) |
| **Windows native support** | `Setpgid` and `sandbox-exec`/`bwrap` are Unix-specific | Target macOS + Linux (including WSL2) for `v0.1–v0.2`; isolate platform syscalls behind build tags (`runner_unix.go` / `runner_windows.go`) when adding Windows ConPTY |

### Locked Decisions for `v0.2`

* **Opt-In `--auto-read` (Kernel-Sandbox Gated):** Keep `[Y/n]` confirmation as the default so users always see the generated command and flag breakdown first. Add an opt-in `--auto-read` flag (and `:autoread` toggle) that auto-executes `READ_ONLY` AI commands **only when the OS kernel sandbox (`sandbox-exec` / `bwrap`) is active**, while still printing the command and flag table above the output.

* **Interactive Two-Phase Target Picker:** Parse Phase 1 discovery output into an interactive Bubble Tea checkbox picker (e.g., `[x] c1a2b3 api-server (1.42 GiB)`), safely shell-quote selected IDs (`syntax.Quote`), inject them into the Phase 2 command, and re-run the AST Safety Gate before final approval.
