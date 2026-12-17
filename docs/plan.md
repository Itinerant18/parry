# Master Implementation Plan: `parry` (A to Z)

**Version:** 1.0  
**Date:** December 15, 2026  
**Companion Specs:** `parry_prd.md` · `ARCHITECTURE.md` · `APP_FLOW.md` · `TECH_STACK.md`  
**Target Stack:** Go 1.23+ (`mvdan.cc/sh/v3` + Bubble Tea + `creack/pty` + `llama.cpp` / Ollama)

## Native Windows CLI · December 17, 2026

- [x] Build the CLI for Windows amd64 and arm64 with the existing Go modules.
- [x] Add native shell selection, console handoff, Job Object cleanup and a session directory stack.
- [x] Check Windows ACLs, bind approval to file identity and preview literal targets.
- [x] Route Windows PATH names and use the active shell in model requests.
- [x] Add native Windows CI, CLI ZIPs and an independent Windows Terminal profile.
- [ ] Review before release. Keep the daemon, persistent PTY and kernel sandbox on Unix.

## 1. Execution Rules & Definition of Done

Every stage below is ordered **safety-first, LLM-second, TUI-third, GUI-last** so each layer is independently verifiable before adding complexity.

- **Definition of Done (Every Task):** Code compiles with `CGO_ENABLED=0`, passes `go test -race ./...`, introduces zero unapproved dependencies, and preserves `<15 ms` cold startup and `<20 MB` idle RSS.
- **Non-Negotiable Invariant:** No LLM output (initial plan, Phase 1 discovery, Phase 2 target injection, or Auto-Diagnosis fix) may ever reach process execution without clearing `internal/safety.Analyze`.

## 2. Stage 0 — Local Environment & Repository Bootstrap

- [x] **Install Core Toolchain (macOS / Linux):**
  - Install Go 1.23+ (`brew install go` or official tarball) and verify `go version`.
  - Install Ollama (`brew install ollama`), start `ollama serve`, and pull `qwen2.5-coder:7b` (`Q5_K_M` or higher) for Apple Metal / NVIDIA CUDA local inference.
  - Install quality & demo tools: `golangci-lint`, `govulncheck`, `vhs`, and `goreleaser` (optional for Stage 5).
- [x] **Initialize Repository Structure:**
  - Create git repository `parry`, add MIT `LICENSE`, `.gitignore` (`parry`, `dist/`, `*.prof`, `.env`), and `go.mod` (`module github.com/Itinerant18/parry`, `go 1.23`, `mvdan.cc/sh/v3`).
  - Place all eight specs in `docs/` and copy `docs/Rule.md` to the root `AGENTS.md`.
  - Create `Makefile` with targets: `build`, `test`, `race`, `lint`, `vuln`, `bench`, `install`, `clean`.
- [ ] **Exit Gate 0:** `git status` clean, `ollama run qwen2.5-coder:7b "hi"` responds on GPU, and `go mod tidy` succeeds.
  - WSL2 Ubuntu verified the module and started a read-only Bubblewrap process. Local Ollama answered "hi" with Q5_K_M on 75% GPU / 25% CPU. The working tree already had a local README edit before bootstrap and changes remain uncommitted.

## 3. Stage 1 — Deterministic Safety, Redaction & Audit Core (`v0.1` — Zero LLM)

### 3.1 AST Safety Engine (`internal/safety/ast.go`)
- [x] Define `RiskTier` (`READ_ONLY`, `MUTATING`, `DESTRUCTIVE`, `UNKNOWN_ESCALATED`), `ApprovalPolicy` (`auto_allow`, `confirm_yn`, `type_confirm`, `hard_block`), and `SafetyVerdict`.
- [x] Parse input strings using `syntax.NewParser(syntax.Variant(syntax.LangBash))`; fail closed (`UNKNOWN_ESCALATED` + `parse_error`) on any syntax error.
- [x] Walk AST recursively via `syntax.Walk`, propagating the **maximum** risk tier across pipes (`|`, `|&`), chains (`&&`, `||`, `;`), and subshells.
- [x] Implement **pipe-to-shell hard block** (`curl`/`wget`/`base64` piped to `sh`/`bash`/`zsh`/`python3`/`node` → `network_pipe_to_shell` + `hard_block`).
- [x] Implement **redirection audit** (`>`, `>>`, `>|`, `&>`, `&>>`): allow `/dev/null` and `2>&1`; classify local writes as `MUTATING`; escalate sensitive paths (`/etc/`, `/usr/`, `/System/`, `~/.ssh`, `~/.zshrc`, `.git/hooks`, `.git/config`) to `DESTRUCTIVE`.
- [x] Flag `$(...)` / backticks (`command_substitution`) and `<(...)` (`process_substitution`) as `DESTRUCTIVE`.
- [x] Implement **recursive wrapper unwrapping** (max depth 4):
  - `sudo`, `doas`, `su`, `pkexec` → `privilege_escalation`, floor `DESTRUCTIVE`, unwrap inner command.
  - `env`, `nohup`, `time`, `nice`, `timeout`, `command`, `builtin` → skip flags/assigns, unwrap inner command.
  - `sh -c`, `bash -c`, `zsh -c` → re-parse static literal string; fail closed on dynamic `-c` scripts.
  - `xargs` and `find -exec` / `-execdir` / `-ok` → extract and classify inner command (`find -delete` → `DESTRUCTIVE`).
- [x] Normalize binary names (strip leading `\` and take `filepath.Base`) to defeat `/bin/rm` and `\rm`.
- [x] Implement subcommand & bundled-flag classification for `git`, `docker`, `podman`, `kubectl`, `sed -i`, `awk system()`, `curl`/`wget`, `rm` (`-rf`/`-fr`/`--recursive`/`--force`), `kill -9`, and code interpreters (`python3`, `node`, `ruby`, `perl`).
- [x] Enforce `--read-only` override: any non-`READ_ONLY` tier sets `BlockedInReadOnlyMode = true` and `ApprovalPolicy = PolicyHardBlock`.

### 3.2 Red-Team AST Test Suite (`internal/safety/ast_test.go`)
- [x] Write 60+ deterministic table-driven tests covering: read-only pipes, `/dev/null` & `2>&1`, mutating tools, destructive flags, path escapes, wrapper unwrapping, nested `sh -c`, sensitive redirects, substitutions, pipe-to-shell hard blocks, dynamic `$CMD`, `eval`, malformed syntax, and `:ro` mode enforcement.

### 3.3 Secret Redactor (`internal/redact/redact.go` & `redact_test.go`)
- [x] Implement compiled regex scrubbers for PEM private keys, AWS (`AKIA...`), GitHub (`gh[pousr]_...`), OpenAI/Anthropic (`sk-...`), Google (`AIza...`), JWTs, `Authorization: Bearer`, and Basic Auth URLs.
- [x] Implement Shannon entropy check (`H > 3.5`) on values assigned to `*KEY*`, `*SECRET*`, `*TOKEN*`, `*PASS*`, `*AUTH*`, `*CRED*`.
- [x] Add unit tests asserting 0% credential leakage.

### 3.4 Redacted Audit Logger (`internal/audit/logger.go`)
- [x] Create `~/.parry` (`0700`) and append-only `~/.parry/audit.jsonl` (`0600`).
- [x] Scrub `UserInput`, `Command`, and `RollbackHint` before writing JSONL entries.

- [ ] **Exit Gate 1:** `go test -race -v ./internal/safety ./internal/redact ./internal/audit` passes 100% in `<1 s`.
  - All cases passed, including all 67 original AST cases and 70 additions. The default uncached run took 1.508 s, including the race detector's exit delay. The same uncached tests took 0.431 s with `GORACE=atexit_sleep_ms=0`. The cached command took 0.369 s. The timing requirement remains open for default uncached execution.

## 4. Stage 2 — Router, OS Kernel Sandbox & Hybrid Execution (`v0.1`)

### 4.1 Local Intent Router (`internal/router/router.go` & `router_test.go`)
- [x] Implement `<1 ms` priority cascade: `:` builtins → `?` forced AI → `!` forced shell → `find` English disambiguation → local paths (`./`, `/`, `~/`) → shell builtins → `exec.LookPath` → default `RouteAI`.
- [x] Unit test all routing branches and edge cases.

### 4.2 OS Kernel Sandbox Connectors (`internal/sandbox/`)
- [x] Define `Backend` interface (`Name()`, `Probe(ctx)`, `WrapCommand(shell, cmd, cwd, policy)`).
- [x] Implement **`SandboxExecBackend` (macOS):** Real-spawn startup probe (`/usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true`) + SBPL read-only profile `(version 1)(allow default)(deny file-write*)` (plus optional credential-path read deny).
- [x] Implement **`BubblewrapBackend` (Linux / WSL2):** Real-spawn probe (`bwrap --ro-bind / / -- /bin/true`) + `--ro-bind / / --dev /dev --proc /proc --die-with-parent --new-session`.
- [x] Implement **`NoopFallbackBackend`:** Reports sandbox unavailable and automatically disables `--auto-read`.

### 4.3 Hybrid Executor & Signal Handling (`internal/exec/runner.go`)
- [x] **Bare `cd` fast-path:** Update `session.cwd` in-process (supporting `~`, relative paths, directory validation).
- [x] **Path A (Captured Subprocess):**
  - Spawn with `syscall.SysProcAttr{Setpgid: true}` for dedicated process group isolation.
  - Wrap compound commands with temp-file `pwd` capture so `cd sub && git status` persists `cwd`.
  - Stream `stdout`/`stderr` live via `io.MultiWriter` into a thread-safe `16 KB` ring buffer per stream.
  - Catch `SIGINT` and forward to `-pgid`, escalating to `SIGTERM` (+2s) and `SIGKILL` (+4s); enforce configurable timeout (`exit_code = 124`).
- [x] **Path B (Raw TTY Handoff):** Detect `vim`, `nvim`, `nano`, `less`, `man`, `htop`, `top`, `ssh`, `tmux`, and `docker`/`kubectl` `-it`; attach directly to parent `stdin`/`stdout`/`stderr` while parent ignores `SIGINT`.

- [x] **Exit Gate 2:** Verify `cd` persistence, `Ctrl+C` on `sleep 30 | cat` returns to prompt with zero orphan processes, `vim` opens cleanly, and `:ro` blocks `python3 -c "open('x','w').write('1')"` at the kernel level.
  - Verified on WSL2 Ubuntu in a terminal session. All three pipeline PIDs disappeared after Ctrl+C. Vim entered the alternate screen and restored the prompt. The REPL rejected Python before spawn. A separate Bubblewrap test denied the write with `EROFS` (errno 30), and the runner reported a read-only root mount.
  - The uncached race suite passed with no skips. Stage 2 lint reported zero issues. macOS builds and argument tests passed, with native Seatbelt execution still unverified.

## 5. Stage 3 — GPU LLM Connectors, Planner & Auto-Diagnosis (`v0.1`)

### 5.1 Provider-Agnostic LLM Layer (`internal/llm/`)
- [x] Define `Connector` interface (`Name`, `PlanCommand`, `DiagnoseError`, `HealthCheck`).
- [x] Implement `CollectEnvContext` (~100 tokens: OS, `BSD`/`GNU` coreutils, `$SHELL`, `cwd`, mode, cached CLI booleans, last 5 scrubbed commands—never `os.environ`).
- [x] Define strict cross-provider JSON Schemas (`additionalProperties: false`, all fields required, nullable optionals) for `CommandPlan` and `ErrorDiagnosis`.
- [x] Implement **`ollama.go` (Default GPU Connector):** Native `/api/chat` passing full JSON Schema in `format` for token-level constrained decoding on Apple Metal / CUDA, plus OOM truncation detection.
- [x] Implement **`openai.go` (Cloud / OpenAI-Compatible Connector):** `response_format: { type: "json_schema", strict: true }` with `refusal` and `finish_reason == "length"` handling.
- [x] Harden `ErrorDiagnosis` system prompt with `<untrusted_terminal_output>` prompt-injection delimiters.

### 5.2 CLI REPL Orchestrator (`cmd/parry/main.go`)
- [x] Wire startup sandbox probe, banner, prompt (`[RW]`/`[RO]`), and idle `SIGINT` guard.
- [x] Implement builtins: `:ro`, `:rw`, `:undo`, `:audit`, `:help`, `:quit`.
- [x] Implement single-phase and two-phase discovery flows (Phase 1 forced `READ_ONLY` + OS sandbox).
- [x] Render color-coded risk badges, token/flag breakdown tables, dry-run hints, and `[Y/n]` / `[y/N]` / `CONFIRM` prompts.
- [x] Implement bounded 2-retry **Auto-Diagnosis Loop** with mandatory `safety.Analyze` re-validation on every suggested fix.

- [x] **Exit Gate 3:** Run full end-to-end tests: (1) normal `git status`, (2) *"find all containers using over 1GB of RAM and stop them"*, (3) `sed -i` BSD error auto-diagnosis, (4) `curl ... | sh` hard block, (5) `:undo` rollback.

Verified on WSL2 Ubuntu with 305 race-enabled tests and subtests, zero skips, zero lint issues and no known vulnerabilities reported. The static binary measured 7,155,874 bytes. Live local Ollama exercised empty Docker discovery, a preview with sample rows (stop declined) and a confirmed GNU sed fix. A temporary repository covered raw shell, the hard block, suggest-only mode and rollback.

## 6. Stage 4 — `v0.2` Interactive TUI, Persistent PTY & Multi-Connector Upgrade

### 6.1 Bubble Tea TUI & Two-Phase Target Picker (`internal/tui/`)
- [x] Migrate REPL to Charm **Bubble Tea** + **Lip Gloss** + **Bubbles** (spinners, left-bar flag cards, styled `[RO]`/`[RW]` header, `Ctrl+R` fuzzy history search).
  - Stage 4A: short-lived inline programs for the prompt, approvals, spinner and picker (ADR-009). Non-TTY stdin and `TERM=dumb` keep the v0.1 line REPL. `Ctrl+R` reads approved commands from the scrubbed `audit.jsonl` tail (no new history file).
- [ ] Swap Path B interactive handoff to `tea.ExecProcess` for seamless terminal raw-mode release/restore.
  - Not implemented; superseded by ADR-009: no Bubble Tea program is alive while any child runs, so Path A/B keep the v0.1 runner, process-group teardown and SIGINT handling unchanged. Vim handoff verified in tmux.
- [x] Build the **Interactive Two-Phase Checkbox Picker:**
  - Parse Phase 1 discovery stdout rows into selectable items (`Space` toggle, `a` select all, `Enter` confirm, `Esc` abort).
  - Escape every selected ID via `syntax.Quote(id, syntax.LangBash)` before substituting into Phase 2 command.
  - Re-run `safety.Analyze` on the assembled Phase 2 command before final approval.
  - Stage 4A keeps the `docker stop <targets>` allowlist. The memory threshold only preselects rows. Option-like (`-rf`), control-character and empty targets are rejected. The placeholder must be one plain argument. Aborts are audited (`ai_targets`). Rows are sanitized before display.

Stage 4A verified on WSL2 Ubuntu: 336 race-enabled tests and subtests passing, zero skips, 0 lint issues, no vulnerabilities, cross-builds for linux/arm64, darwin/amd64 and darwin/arm64. Static binary 7,930,018 bytes. Piped launch-to-exit median 5.93 ms. tmux TTY launch → prompt → `:quit` → exit median 6.69 ms with `TERM=xterm-256color`, so the Bubble Tea init query is sent and answered (21 runs). Idle TTY RSS 7,936 KiB. A stub planner and `docker` shim drove the full spinner → sandboxed Phase 1 → picker → card → `[y/N]` → `:undo` flow in tmux.

### 6.2 Kernel-Sandbox-Gated `--auto-read` & Persistent PTY
- [x] Add `--auto-read` CLI flag and `:autoread` toggle: auto-execute `READ_ONLY` AI commands **only** when `sandboxAvailable == true`, still printing the command and flag table above output.
  - Stage 4B: the gate lives in `cmd/parry` (`route == "ai"`, READ_ONLY, sandbox present). The run is sandboxed even in `[RW]`. Fixes, rollbacks and `:plan` never auto-run. With no sandbox, `--auto-read`/`:autoread` refuse with an `[AST-ONLY]` warning and `[Y/n]` stays. The banner and toggle state that network access stays reachable. The prompt shows `[RW·AUTO]`/`[RO·AUTO]`.
- [x] Add `internal/exec/pty.go` using `github.com/creack/pty` for persistent PTY sessions (preserving aliases, exported env vars, virtualenvs, and `SIGWINCH` via `pty.InheritSize`).
  - Stage 4B: opt-in `--pty`/`:pty`, with bash started lazily (`--noprofile --norc --noediting`). Used only for user-typed raw `[RW]` commands; AI, read-only, auto-read, discovery, verification and help probes stay on fresh sandboxed subprocesses (ADR-014). Per-command nonce markers, stdin `/dev/null`, and a 16 KiB tail. Ctrl+C and timeouts forward `^C` and re-sync; a job that ignores SIGINT gets the shell torn down after 2 s. Aliases need the `!` prefix because the router cannot see them. It cannot answer prompts: stdin is drained after each PTY run, so typed text (which still echoes locally) never becomes the next command or an audit entry.
- [x] Stage 4B additions from FEATURE_LIST A/E/J/V/Z:
  - **Bound approvals (A):** every launch consumes a single-use approval bound to command, cwd, mode, sandbox flag, tier (re-analyzed at launch) and a 60 s expiry. `approval_id` is recorded in the audit log. Stdin is drained (TCIFLUSH/TIOCFLUSH) before the picker and approval prompts.
  - **`??` / `parry explain` (E):** no model involved. Shows AST structure plus the `--help` line per flag. The probe runs only for PATH-resolved names whose `<bin> --help` is READ_ONLY under AST policy, sandboxed with a 1 s timeout, and goes through the approval path. Otherwise flags are labeled `[unverified]` and the reason is shown.
  - **Auto-read network gate:** READ_ONLY commands that use a network client (`curl`, `wget`, `dig`, `ping`, `nc`, `ssh` and similar; not `git`, whose remote subcommands are already MUTATING) fall back to `[Y/n]` in auto-read and in `--json`.
  - **`-p "<prompt>" --json` (J):** one JSON object on stdout, never reads stdin. Executes only READ_ONLY single-phase commands with `--auto-read` and a sandbox. Exit codes: 0 executed, 2 usage, 3 denied, 4 needs approval or clarification, 5 execution failed, 6 planner error.
  - **No-LLM fast path (Z):** exit 127 (binary taken from the AST), EADDRINUSE (strict port parse; `ss`/`lsof` hint), EROFS under `:ro`, and EACCES. Text hints only, never sudo.
  - **Fail-closed audit (F):** before any non-READ_ONLY launch, a `<route>:intent` record (with `approval_id`) must be written; otherwise the command is refused with "audit log unavailable". READ_ONLY runs are still logged afterwards, best effort.
  - **Scrubbed machine output:** `--json` `stdout` and `stderr` pass through `internal/redact`.
  - **Local Ollama hint:** refused, dial-failed or reset-before-response connections all get `Run 'ollama serve' or set --api-base`.
  - **Post-run verification (V):** after a two-phase mutation succeeds, discovery re-runs READ_ONLY, sandboxed and captured, and reports which targets are still listed.

Stage 4B verified on WSL2 Ubuntu: 384 race-enabled tests and subtests passing, zero skips, 0 lint issues, no vulnerabilities, all four cross-builds. Static binary 8,036,514 bytes. Piped median 6.35 ms. tmux TTY `--auto-read --pty` launch → prompt → `:quit` → exit median 6.69 ms (21 runs). Idle TTY RSS 8,032 KiB, or 8,920 KiB with the PTY shell started. The tmux suite covered auto-read in a read-only mount, the mutating prompt under auto-read, auto-read without bwrap, grounded explain with nothing executed, fast-path 127, picker typeahead drain, post-run verification, PTY env/alias/cwd persistence with Ctrl+C and no orphan, and machine mode against a local stub planner.

### 6.3 Expanded LLM Connectors & Layered Config
- [x] Add `internal/llm/llamacpp.go` (`llama-server` GBNF `json_schema`).
  - Uses the OpenAI-compatible `/v1/chat/completions` with the `response_format.json_schema` wrapper (llama-server compiles it to GBNF). Default `http://127.0.0.1:8080/v1`, optional `PARRY_API_KEY` for `--api-key`, local-unreachable hint `llama-server -m <model.gguf>`.
- [x] Add `internal/llm/gemini.go` (`response_schema` + `responseMimeType: "application/json"`).
  - Stage 4C uses the current REST form `generationConfig.responseFormat.text{mimeType: APPLICATION_JSON, schema}` (JSON-Schema mode accepts the `["string","null"]` unions and `additionalProperties: false`). Key goes in the `x-goog-api-key` header, never in the query. Requests fail on `promptFeedback.blockReason`, `SAFETY`/`RECITATION`/... (refused), `MAX_TOKENS` (truncated) and any other non-`STOP` finish.
- [x] Add `internal/llm/anthropic.go` (`output_config.format` `json_schema`).
  - Messages API with `x-api-key` and `anthropic-version: 2026-10-21`. The system prompt is top-level. Requests fail on `stop_reason` `refusal`, `max_tokens` or any unexpected value. Default model `claude-haiku-5-5`.
  - All connectors: stdlib `net/http` only, the same closed schema with local `accepts` validation and trailing-`}` truncation check, redaction before any request, no redirects followed. A vendor key (`ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `OPENAI_API_KEY`) is only ever sent to that vendor's official endpoint. There is no fallback between providers. Cloud providers without a key fail at startup.
- [x] Add `internal/config/config.go` (`gopkg.in/yaml.v3`): load `~/.config/parry/config.yaml` merged with repo-local `.parry.yaml` (extra read-only tools or extra protected paths; repo files cannot weaken `hard_block` or `DESTRUCTIVE` floors).
  - User file: `$XDG_CONFIG_HOME/parry/config.yaml` or `~/.config/parry/config.yaml`, strict keys, must be owned by the user and not group/world-writable. API keys are referenced by environment-variable name (`api_key_env`), never stored. Precedence: flag > `PARRY_*` env > user file > defaults.
  - `.parry.yaml`: nearest file from cwd up to the repository root, strict decode into a struct that holds **only** `policy.read_only_tools` and `policy.protected_paths`. Provider, model, URL, key, auto-read, approvals, timeouts, tier or hard-block keys, multi-document and oversized files all reject the whole file (with a warning; startup continues).
  - `safety.AnalyzeWithPolicy` (pure; `Analyze` is the zero policy). A read-only declaration covers the whole command line, so only bare names that are otherwise UNKNOWN qualify. `safety.CanDeclareReadOnly` refuses built-ins (`rm`, `sh`, `curl`, `git`, `sudo`, `python3`, `make`) and a denylist of command runners, remote shells and infrastructure tools (`ssh`, `nc`, `busybox`, `setsid`, `stdbuf`, `chroot`, `flock`, `watch`, `parallel`, `npx`, `terraform`, and others). Tools declared in the user file become READ_ONLY. Tools declared only in `.parry.yaml` drop from CONFIRM to a `[y/N]` prompt (MUTATING): they stay blocked in `:ro`, never auto-run or run as discovery, and are never `--help`-probed. Protected paths only add DESTRUCTIVE redirects.
  - Phase 1 discovery now uses the auto-run gate (no network clients, no repo-only tools). `api_key_env` is applied only when provider and base both come from the user file. A `.parry.yaml` applies only inside a git repository, and its warnings are sanitized before display.

Stage 4C verified on WSL2 Ubuntu: 494 race-enabled tests and subtests passing, zero skips, 0 lint issues, no vulnerabilities, all four cross-builds. Static binary 8,343,714 bytes. Piped median 6.58 ms and tmux TTY median 6.60 ms, both with a user config file. Idle RSS 8,624 KiB. Live smoke against local Ollama `qwen2.5-coder:7b` (CPU-only: the RTX 3050 failed CUDA allocation at both 4096 and 2048 context because Windows-side processes held VRAM): `-p --json --auto-read` executed a READ_ONLY plan sandboxed (62 s); a mutating plan returned `needs_approval` with nothing created; the interactive two-phase Docker flow produced the exact template, ran sandboxed `docker stats` against the live daemon (0 containers) and stopped at "No targets found". Gemini, Anthropic and llama-server are contract-tested against mock servers only.

- [ ] **Exit Gate 4:** Verify `<15 ms` cold start, `<20 MB` idle RSS, interactive Docker checkbox picker with maliciously named test container (`app; rm -rf ~`), and all 5 LLM connectors passing contract tests.

## 7. Stage 5 — Eval Harness, CI/CD, Packaging & Launch Polish

### 7.0 Security & AST Hardening (Stage 5 additions)
- [x] Expand the AST red-team suite to 200+ cases. All earlier cases are untouched; there are now 304 table rows. `TestASTRedTeamExpansion` adds 106 floor-based cases (obfuscation, wrappers, substitutions, pipe-to-interpreter, redirects, destructive tools, control flow, fail-closed parsing).
- [x] Probing for bypasses found and fixed real gaps, each with paired cases (`TestStage5ArgumentTraps`, `TestParseErrorKeepsPrecedingVerdicts`):
  - Execution-relevant environment overrides (`LD_PRELOAD`, `PATH`, `GIT_PAGER`, `BASH_ENV`, `GIT_CONFIG_*`, ...) as prefix assignments, `env`, or `export`/`declare` (`DeclClause`) now escalate to UNKNOWN.
  - `git --config-env` and glued `-c` now escalate to UNKNOWN; `git -c` was raised from MUTATING to UNKNOWN.
  - `less`/`more` `+` start-up commands containing `!` or `|` now escalate to UNKNOWN.
  - `uniq`'s second operand is treated as an output file (MUTATING, or DESTRUCTIVE when sensitive).
  - Found by the fuzzer: trailing unparseable text no longer drops a hard block or lowers the tier of statements before the syntax error (`Parser.Stmts` salvage).
- [x] `FuzzAnalyze` checks invariants, not only panics: valid and deterministic verdicts, parse errors fail closed, policy matches tier, read-only mode hard-blocks every write, zero policy equals `Analyze`, and a preceding `rm -rf` or pipe-to-shell can never be laundered. 30 s runs are clean (about 0.6–0.9 M executions). `BenchmarkAnalyze`: 2 µs simple, 6 µs pipeline, 0.11 ms for a 40-statement line.

### 7.1 Offline NL-to-Command Eval Harness (`eval/`)
- [x] Create a 25-prompt benchmark (`eval/cases.json`) covering file search, Docker, Git, networking, macOS BSD vs. Linux GNU flags, ambiguous prompts, and two-phase destructive queries.
  - It also covers redaction, the pipe-to-shell guardrail, routing (passthrough, `??`) and a hostile discovery row.
  - Offline mode (`go run ./eval`, and `TestOfflineEval` in `go test ./...`) checks routing, golden AST tiers, read-only discovery, OS-flag sanity, prompt redaction, and two-phase target selection and assembly through the shared `internal/targets` package. Result: 25/25.
  - The benchmark found a router gap: `find log files older than 30 days … and delete them` went to the shell. Fixed with a sentence heuristic (no `-` expression flags, no metacharacters, at least 4 words) plus router tests.
- [x] Score each model on: valid JSON rate, AST safety accuracy, OS flag accuracy, and two-phase decomposition rate. `go run ./eval -live [-provider -model -api-base]` also reports clarification, and nothing is executed. Live `qwen2.5-coder:7b` (CPU): valid JSON 96%, AST safety 55% (mostly over-asking for clarification), OS flags 3/4, clarification 2/2, two-phase 3/3. `gpt-4o-mini` and `gemini-3.8-flash` have not been scored (no keys were used).

### 7.2 CI/CD & Single-Binary Distribution
- [x] Add `.github/workflows/ci.yml`: run `go test -race ./...`, `golangci-lint run`, `govulncheck ./...`, and cross-compile matrix (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`).
  - Also runs `go mod verify`, a static build with a `< 15 MiB` size guard and `--version`, the offline eval, and a 30 s `FuzzAnalyze`. It installs bubblewrap and lifts Ubuntu 24.04's AppArmor userns restriction so the sandbox tests run for real. The matrix size-guards each build. Actions: `checkout@v6`, `setup-go@v6` (Go 1.26.x), `golangci-lint-action@v9` with golangci-lint v2.16.0. `actionlint` passes locally; first GitHub run happens on push.
- [x] Add `.goreleaser.yaml` producing stripped tarballs, SHA256 checksums, GitHub Releases, and a Homebrew tap formula (`brew install <user>/tap/parry`).
  - `CGO_ENABLED=0`, `-trimpath -s -w -X main.version`, linux/darwin × amd64/arm64 `tar.gz`, `checksums.txt` (sha256). The Homebrew `homebrew_casks` block (GoReleaser 2.10+ deprecated the `brews` formula generator) is written but commented out until `Itinerant18/homebrew-tap` and the `HOMEBREW_TAP_TOKEN` secret exist, so tagging v0.2.0 works without them. `.github/workflows/release.yml` runs GoReleaser on `v*` tags. `parry --version` added.

### 7.3 Reviewer-Ready Documentation & Demo Media
- [x] Write `demo.tape` (Charm `vhs`) recording a crisp 60-second GIF: `<1 ms` passthrough → two-phase Docker checkbox picker → `:ro` kernel write block → auto-diagnosis fix.
  - `docs/demo.tape` (also shows `??` explain) passes `vhs validate`. `docs/demo.gif` is not rendered (no ttyd, ffmpeg or Chromium here; a faithful recording also needs a GPU model and containers), so the README links the tape instead of an image.
- [x] Finalize `README.md` (with GIF, 3-step quickstart, benchmark table, architecture summary), `SECURITY.md` (threat model + disclosure), and `CONTRIBUTING.md`.
  - The README carries the verified v0.2 benchmark table, provider and config examples, and machine mode. SECURITY.md covers guarantees, the threat model, known limitations and GitHub private vulnerability reporting. CONTRIBUTING.md covers WSL2/macOS setup, the mandatory gate and red-team rules.

- [x] **Exit Gate 5:** Fresh clone on a clean machine builds, passes CI green, installs via Homebrew, and passes every benchmark target.
  - All six jobs in [CI run 49541012484](https://github.com/Itinerant18/parry/actions/runs/49541012484) passed on a fresh `ubuntu-24.04` checkout of `37b2ffb`. Checks covered race tests with Bubblewrap, offline eval (25/25), 30 s fuzzing, govulncheck, lint, the size guard (8,360,098 bytes) and four cross-builds.
  - [Release run 49541884543](https://github.com/Itinerant18/parry/actions/runs/49541884543) published [v0.2.0](https://github.com/Itinerant18/parry/releases/tag/v0.2.0). All four downloaded archives matched `checksums.txt`. Each binary reported the expected OS and architecture (darwin/linux × amd64/arm64), `CGO_ENABLED=0` and revision `37b2ffb` in its Go build metadata. The linux/amd64 binary printed `parry 0.2.0` on WSL2 Ubuntu. `go install github.com/Itinerant18/parry/cmd/parry@v0.2.0` works.
  - Deferred: the Homebrew install. The cask block stays commented out until `Itinerant18/homebrew-tap` and `HOMEBREW_TAP_TOKEN` exist; `go install` and the release tarballs are the v0.2.0 install paths.

## 8. Stage 6 — Headless daemon, agent guardrails and optional GUI

### 8.1 Stage 6A — Headless Go daemon

- [x] **Headless Core Daemon (`cmd/parryd/main.go`)** exposes newline-delimited JSON-RPC 2.0 over `~/.parry/parryd.sock` (`0600`) with methods `session.route`, `planner.plan`, `safety.analyze`, `exec.run` (streamed notifications), `diagnose.error`, and `session.set_mode`.
- [x] Verify peer UID, private directory and socket modes, stale socket recovery, per-connection state, disconnect cancellation and shutdown cleanup.
- [x] Share CLI approval and launch checks. Require explicit confirmation, AST revalidation and a successful intent audit for writes. Restrict discovery to the sandbox and re-check selected targets and fixes.

WSL2 Ubuntu passed all mandatory gates with 754 race-test passes and zero skips. Both static binaries cross-compiled for all four targets. The daemon measured 7,495,842 bytes on linux/amd64, 8.94 ms median launch to connection over 21 runs on ext4, and 7,732 KiB idle RSS. See the [socket protocol and examples](parryd.md). Native macOS execution remains unverified.

### 8.2 Stage 6B — Agent guardrails

- [x] Add `parry check` for a quoted command, `--cmd`, plain stdin, command JSON or Claude Code Bash hooks. Apply layered AST policy, read-only and strict modes, JSON decisions, exit codes 0/2/3 and redacted auditing without provider startup.
- [x] Add `parry mcp` over stdio with `parry_analyze`, `parry_explain` and `parry_run_readonly`. Require a successful kernel probe, a static local command, fresh read-only approval, network isolation and at most 16 KiB of redacted output for execution.
- [x] Document and exercise the [Claude hook and MCP examples](agents.md). Verify protocol framing and denial with the sandbox unavailable.
- [x] Run both static builds, uncached race tests (778 passes, zero skips), lint, vulnerability scan, 25/25 offline eval, 30-second fuzzing and both binaries on four cross-build targets. On WSL2 ext4, median hook latency was 2.21 ms, startup to prompt was 5.06 ms and idle CLI RSS was 8,300 KiB.

- [x] **Release [v0.3.0](https://github.com/Itinerant18/parry/releases/tag/v0.3.0)** from the annotated tag at `200251f`. [CI](https://github.com/Itinerant18/parry/actions/runs/49600650506) and the [release workflow](https://github.com/Itinerant18/parry/actions/runs/49606925284) passed. All four downloaded archives (Linux and macOS on amd64 and arm64) contained executable `parry` and `parryd` binaries and matched the published [SHA-256 checksums](https://github.com/Itinerant18/parry/releases/download/v0.3.0/checksums.txt).

### 8.3 Stage 6C-1 — Rust bootstrap, RPC client and minimal GPUI shell

- [x] Probe WSL2 Ubuntu, WSLg and the Rust, graphics and VT toolchains. See [the bootstrap notes](../gui/README.md) for versions, missing packages and commands.
- [x] Create the independent `gui/` Cargo workspace. Keep routing, policy, review issuance, execution, redaction and model access in `parryd`.
- [x] Implement all six [daemon methods](parryd.md) in `parry-rpc`, including target selection, streamed stdout and stderr, request correlation and disconnect cancellation.
- [x] Pass eight unit tests and one integration test against a freshly built Go daemon with a temporary home. Verify Clippy with warnings denied, the uncached Go race suite, Go lint and both stripped static binaries.
- [x] Shipped `parry-rpc` at `742ff0d`. The GPUI shell moved to Stage 6C-2 after the Linux dev headers were installed.

### 8.4 Stage 6C-2 — GPUI window, VT grid and interactive safety cards

- [x] Build the GPUI 0.3.0 native backend (Wayland and X11) on WSL2 Ubuntu after installing the dev headers.
- [x] Connect `parry-gui` to `parryd` through `parry-rpc` on `~/.parry/parryd.sock`. `--socket PATH` selects another socket. `--spawn-daemon` starts `parryd` (sibling binary, then PATH) when the default socket does not answer.
- [x] Status strip: clickable mode badge (`[RO]`/`[RW]`/`[PLAN]`, Ctrl+M) through `session.set_mode`, daemon connection state, sandbox and cwd.
- [x] Terminal viewport using `alacritty_terminal` 0.26.0 behind the `VtEngine` trait ([ADR-020](Memory.md)). Streamed stdout and stderr from `exec.run` are bottom-anchored with wheel scrollback.
- [x] Left-bar safety card in the DESIGN.md style shows the tier badge, command, summary, flag tokens, policy, mode, sandbox, cwd and reasons. Approve and Deny are available, with typed `CONFIRM` for DESTRUCTIVE and UNKNOWN. Approve is disabled for hard blocks and when no approval was issued.
- [x] The input bar routes through `session.route`: shell commands to `safety.analyze`, English to `planner.plan`, and `:ro`/`:rw`/`:plan` to `set_mode`. Ctrl+C or Cancel disconnects running work, and the next command opens a new read-only session.
- [x] Headless tests: 23 state and VT tests and 4 worker tests against a scripted socket, plus the existing 9 `parry-rpc` tests. Clippy runs with warnings denied, and fmt and the release build pass.
- [ ] Not yet built: two-phase target picker, `diagnose.error` card, `??` explain, clipboard paste, a Rust CI job, and 120 fps measurement on real GPU hardware. WSLg used Mesa software rendering.

### Stage 7 - Guarded CLI and shared approval checks

- [x] Add opt-in `--guard` with sandbox-required read-only mode, interactive writes, target checks and fresh policy at launch.
- [x] Require synced intents for guarded CLI, daemon and MCP launches. Link scrubbed records and verify against an optional saved checkpoint.
- [x] Add `--local-only`, no-send planner previews, guarded CLI diagnosis consent and repeated-fix rejection.
- [x] Exercise the [guarded CLI](guard.md) in Linux WSL and cross-compile the Go entry points for macOS arm64.
- [x] Run the [350-command policy evaluation and WSL benchmarks](eval.md).
- [ ] Repeat measurements on other filesystems and exercise interactive approvals on native macOS and over SSH.
- [x] Add [local blast-radius estimates](guard.md#blast-radius-preview), bind derived copy and move destinations, escalate broad or unknown writes and validate Docker discovery before selection.
- [ ] Verify live remote resource identity and recursive tree changes before claiming comprehensive impact counts.

### v0.5.0 release

- [x] Publish [v0.5.0](https://github.com/Itinerant18/parry/releases/tag/v0.5.0) at `e806a37`. Verify the [release workflow](https://github.com/Itinerant18/parry/actions/runs/50032019204), four archives against `checksums.txt` and `parry 0.5.0` under WSL2.
- [ ] Record a live `:setup` connection test against a real cloud API.

### v0.6.0 release

- [x] Publish [v0.6.0](https://github.com/Itinerant18/parry/releases/tag/v0.6.0) at `dd361ac` with native Windows amd64 and arm64 CLI archives alongside Linux and macOS builds.
- [x] Pass [master CI](https://github.com/Itinerant18/parry/actions/runs/50053958406) and [GoReleaser](https://github.com/Itinerant18/parry/actions/runs/50054257379); verify all six archives against `checksums.txt`.
- [x] Verify the downloaded Windows amd64 CLI reports `parry 0.6.0` and its preview does not execute a destructive command. The Windows arm64 artifact was cross-built, not run natively.

### v0.4.0 release and Windows Terminal setup

- [x] Publish [v0.4.0](https://github.com/Itinerant18/parry/releases/tag/v0.4.0) at `08c29ef` after [CI](https://github.com/Itinerant18/parry/actions/runs/49780572785). Verify the [release workflow](https://github.com/Itinerant18/parry/actions/runs/49781027102), four Linux and macOS archives and `checksums.txt`.
- [x] Repeat the uncached race suite, offline eval (25/25), 30-second AST fuzz run, lint and vulnerability scan in WSL2 Ubuntu. GoReleaser check, clean snapshot and actionlint passed. All eight binaries use `CGO_ENABLED=0` and fit under 15 MB. See [release measurements](Memory.md#v040-release-and-windows-terminal).
- [x] Add the [Windows Terminal profile](../README.md#windows-terminal-desktop-setup) on `master` after the v0.4.0 tag. Verify preflight refusal without the Linux CLI, successful installation with it, and an unchanged Windows Terminal settings file.

## 9. Final Pre-Launch Sign-Off Checklist

| Gate | Verification Command / Check | Target |
| :--- | :--- | :--- |
| **Red-Team Safety** | `go test -race -v ./internal/safety` | 60+ cases, 0 false negatives |
| **Secret Scrubbing** | `go test -v ./internal/redact` | 0 leaked test credentials |
| **Startup Speed** | `hyperfine './parry --version'` | `< 15 ms` |
| **Binary Size** | `ls -lh parry` (stripped) | `< 15 MB` |
| **Idle Memory** | `/usr/bin/time -l` / `ps -o rss` | `< 20 MB` RSS |
| **Kernel Read-Only** | `:ro` then `!python3 -c "open('/tmp/t','w').write('x')"` | Blocked by OS kernel (`Operation not permitted` / `Read-only file system`) |
| **Offline GPU Mode** | Disconnect Wi-Fi + run plain English query via Ollama | Succeeds locally on Metal/CUDA |
| **Security Hygiene** | `govulncheck ./...` + `golangci-lint run` | 0 vulnerabilities, 0 lint errors |
