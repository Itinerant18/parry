# Master Implementation Plan: `parry` (A to Z)

**Version:** 1.0  
**Date:** December 15, 2026  
**Companion Specs:** `parry_prd.md` · `ARCHITECTURE.md` · `APP_FLOW.md` · `TECH_STACK.md`  
**Target Stack:** Go 1.23+ (`mvdan.cc/sh/v3` + Bubble Tea + `creack/pty` + `llama.cpp` / Ollama)

## 1. Execution Rules & Definition of Done

Every stage below is ordered **safety-first, LLM-second, TUI-third, GUI-last** so each layer is independently verifiable before adding complexity.

- **Definition of Done (Every Task):** Code compiles with `CGO_ENABLED=0`, passes `go test -race ./...`, introduces zero unapproved dependencies, and preserves `<15 ms` cold startup and `<20 MB` idle RSS.
- **Non-Negotiable Invariant:** No LLM output (initial plan, Phase 1 discovery, Phase 2 target injection, or Auto-Diagnosis fix) may ever reach process execution without clearing `internal/safety.Analyze`.

## 2. Stage 0 — Local Environment & Repository Bootstrap

- [ ] **Install Core Toolchain (macOS / Linux):**
  - Install Go 1.23+ (`brew install go` or official tarball) and verify `go version`.
  - Install Ollama (`brew install ollama`), start `ollama serve`, and pull `qwen2.5-coder:7b` (`Q5_K_M` or higher) for Apple Metal / NVIDIA CUDA local inference.
  - Install quality & demo tools: `golangci-lint`, `govulncheck`, `vhs`, and `goreleaser` (optional for Stage 5).
- [ ] **Initialize Repository Structure:**
  - Create git repository `parry`, add MIT `LICENSE`, `.gitignore` (`parry`, `dist/`, `*.prof`, `.env`), and `go.mod` (`module github.com/user/parry`, `go 1.23`, `mvdan.cc/sh/v3`).
  - Place specification docs in `docs/` (`PRD.md`, `ARCHITECTURE.md`, `APP_FLOW.md`, `TECH_STACK.md`, `PLAN.md`).
  - Create `Makefile` with targets: `build`, `test`, `race`, `lint`, `vuln`, `bench`, `install`, `clean`.
- [ ] **Exit Gate 0:** `git status` clean, `ollama run qwen2.5-coder:7b "hi"` responds on GPU, and `go mod tidy` succeeds.

## 3. Stage 1 — Deterministic Safety, Redaction & Audit Core (`v0.1` — Zero LLM)

### 3.1 AST Safety Engine (`internal/safety/ast.go`)
- [ ] Define `RiskTier` (`READ_ONLY`, `MUTATING`, `DESTRUCTIVE`, `UNKNOWN_ESCALATED`), `ApprovalPolicy` (`auto_allow`, `confirm_yn`, `type_confirm`, `hard_block`), and `SafetyVerdict`.
- [ ] Parse input strings using `syntax.NewParser(syntax.Variant(syntax.LangBash))`; fail closed (`UNKNOWN_ESCALATED` + `parse_error`) on any syntax error.
- [ ] Walk AST recursively via `syntax.Walk`, propagating the **maximum** risk tier across pipes (`|`, `|&`), chains (`&&`, `||`, `;`), and subshells.
- [ ] Implement **pipe-to-shell hard block** (`curl`/`wget`/`base64` piped to `sh`/`bash`/`zsh`/`python3`/`node` → `network_pipe_to_shell` + `hard_block`).
- [ ] Implement **redirection audit** (`>`, `>>`, `>|`, `&>`, `&>>`): allow `/dev/null` and `2>&1`; classify local writes as `MUTATING`; escalate sensitive paths (`/etc/`, `/usr/`, `/System/`, `~/.ssh`, `~/.zshrc`, `.git/hooks`, `.git/config`) to `DESTRUCTIVE`.
- [ ] Flag `$(...)` / backticks (`command_substitution`) and `<(...)` (`process_substitution`) as `DESTRUCTIVE`.
- [ ] Implement **recursive wrapper unwrapping** (max depth 4):
  - `sudo`, `doas`, `su`, `pkexec` → `privilege_escalation`, floor `DESTRUCTIVE`, unwrap inner command.
  - `env`, `nohup`, `time`, `nice`, `timeout`, `command`, `builtin` → skip flags/assigns, unwrap inner command.
  - `sh -c`, `bash -c`, `zsh -c` → re-parse static literal string; fail closed on dynamic `-c` scripts.
  - `xargs` and `find -exec` / `-execdir` / `-ok` → extract and classify inner command (`find -delete` → `DESTRUCTIVE`).
- [ ] Normalize binary names (strip leading `\` and take `filepath.Base`) to defeat `/bin/rm` and `\rm`.
- [ ] Implement subcommand & bundled-flag classification for `git`, `docker`, `podman`, `kubectl`, `sed -i`, `awk system()`, `curl`/`wget`, `rm` (`-rf`/`-fr`/`--recursive`/`--force`), `kill -9`, and code interpreters (`python3`, `node`, `ruby`, `perl`).
- [ ] Enforce `--read-only` override: any non-`READ_ONLY` tier sets `BlockedInReadOnlyMode = true` and `ApprovalPolicy = PolicyHardBlock`.

### 3.2 Red-Team AST Test Suite (`internal/safety/ast_test.go`)
- [ ] Write 60+ deterministic table-driven tests covering: read-only pipes, `/dev/null` & `2>&1`, mutating tools, destructive flags, path escapes, wrapper unwrapping, nested `sh -c`, sensitive redirects, substitutions, pipe-to-shell hard blocks, dynamic `$CMD`, `eval`, malformed syntax, and `:ro` mode enforcement.

### 3.3 Secret Redactor (`internal/redact/redact.go` & `redact_test.go`)
- [ ] Implement compiled regex scrubbers for PEM private keys, AWS (`AKIA...`), GitHub (`gh[pousr]_...`), OpenAI/Anthropic (`sk-...`), Google (`AIza...`), JWTs, `Authorization: Bearer`, and Basic Auth URLs.
- [ ] Implement Shannon entropy check (`H > 3.5`) on values assigned to `*KEY*`, `*SECRET*`, `*TOKEN*`, `*PASS*`, `*AUTH*`, `*CRED*`.
- [ ] Add unit tests asserting 0% credential leakage.

### 3.4 Redacted Audit Logger (`internal/audit/logger.go`)
- [ ] Create `~/.parry` (`0700`) and append-only `~/.parry/audit.jsonl` (`0600`).
- [ ] Scrub `UserInput`, `Command`, and `RollbackHint` before writing JSONL entries.

- [ ] **Exit Gate 1:** `go test -race -v ./internal/safety ./internal/redact ./internal/audit` passes 100% in `<1 s`.

## 4. Stage 2 — Router, OS Kernel Sandbox & Hybrid Execution (`v0.1`)

### 4.1 Local Intent Router (`internal/router/router.go` & `router_test.go`)
- [ ] Implement `<1 ms` priority cascade: `:` builtins → `?` forced AI → `!` forced shell → `find` English disambiguation → local paths (`./`, `/`, `~/`) → shell builtins → `exec.LookPath` → default `RouteAI`.
- [ ] Unit test all routing branches and edge cases.

### 4.2 OS Kernel Sandbox Connectors (`internal/sandbox/`)
- [ ] Define `Backend` interface (`Name()`, `Probe(ctx)`, `WrapCommand(shell, cmd, cwd, policy)`).
- [ ] Implement **`SandboxExecBackend` (macOS):** Real-spawn startup probe (`/usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true`) + SBPL read-only profile `(version 1)(allow default)(deny file-write*)` (plus optional credential-path read deny).
- [ ] Implement **`BubblewrapBackend` (Linux / WSL2):** Real-spawn probe (`bwrap --ro-bind / / -- /bin/true`) + `--ro-bind / / --dev /dev --proc /proc --die-with-parent --new-session`.
- [ ] Implement **`NoopFallbackBackend`:** Reports sandbox unavailable and automatically disables `--auto-read`.

### 4.3 Hybrid Executor & Signal Handling (`internal/exec/runner.go`)
- [ ] **Bare `cd` fast-path:** Update `session.cwd` in-process (supporting `~`, relative paths, directory validation).
- [ ] **Path A (Captured Subprocess):**
  - Spawn with `syscall.SysProcAttr{Setpgid: true}` for dedicated process group isolation.
  - Wrap compound commands with temp-file `pwd` capture so `cd sub && git status` persists `cwd`.
  - Stream `stdout`/`stderr` live via `io.MultiWriter` into a thread-safe `16 KB` ring buffer per stream.
  - Catch `SIGINT` and forward to `-pgid`, escalating to `SIGTERM` (+2s) and `SIGKILL` (+4s); enforce configurable timeout (`exit_code = 124`).
- [ ] **Path B (Raw TTY Handoff):** Detect `vim`, `nvim`, `nano`, `less`, `man`, `htop`, `top`, `ssh`, `tmux`, and `docker`/`kubectl` `-it`; attach directly to parent `stdin`/`stdout`/`stderr` while parent ignores `SIGINT`.

- [ ] **Exit Gate 2:** Verify `cd` persistence, `Ctrl+C` on `sleep 30 | cat` returns to prompt with zero orphan processes, `vim` opens cleanly, and `:ro` blocks `python3 -c "open('x','w').write('1')"` at the kernel level.

## 5. Stage 3 — GPU LLM Connectors, Planner & Auto-Diagnosis (`v0.1`)

### 5.1 Provider-Agnostic LLM Layer (`internal/llm/`)
- [ ] Define `Connector` interface (`Name`, `PlanCommand`, `DiagnoseError`, `HealthCheck`).
- [ ] Implement `CollectEnvContext` (~100 tokens: OS, `BSD`/`GNU` coreutils, `$SHELL`, `cwd`, mode, cached CLI booleans, last 5 scrubbed commands—never `os.environ`).
- [ ] Define strict cross-provider JSON Schemas (`additionalProperties: false`, all fields required, nullable optionals) for `CommandPlan` and `ErrorDiagnosis`.
- [ ] Implement **`ollama.go` (Default GPU Connector):** Native `/api/chat` passing full JSON Schema in `format` for token-level constrained decoding on Apple Metal / CUDA, plus OOM truncation detection.
- [ ] Implement **`openai.go` (Cloud / OpenAI-Compatible Connector):** `response_format: { type: "json_schema", strict: true }` with `refusal` and `finish_reason == "length"` handling.
- [ ] Harden `ErrorDiagnosis` system prompt with `<untrusted_terminal_output>` prompt-injection delimiters.

### 5.2 CLI REPL Orchestrator (`cmd/parry/main.go`)
- [ ] Wire startup sandbox probe, banner, prompt (`[RW]`/`[RO]`), and idle `SIGINT` guard.
- [ ] Implement builtins: `:ro`, `:rw`, `:undo`, `:audit`, `:help`, `:quit`.
- [ ] Implement single-phase and two-phase discovery flows (Phase 1 forced `READ_ONLY` + OS sandbox).
- [ ] Render color-coded risk badges, token/flag breakdown tables, dry-run hints, and `[Y/n]` / `[y/N]` / `CONFIRM` prompts.
- [ ] Implement bounded 2-retry **Auto-Diagnosis Loop** with mandatory `safety.Analyze` re-validation on every suggested fix.

- [ ] **Exit Gate 3:** Run full end-to-end tests: (1) normal `git status`, (2) *"find all containers using over 1GB of RAM and stop them"*, (3) `sed -i` BSD error auto-diagnosis, (4) `curl ... | sh` hard block, (5) `:undo` rollback.

## 6. Stage 4 — `v0.2` Interactive TUI, Persistent PTY & Multi-Connector Upgrade

### 6.1 Bubble Tea TUI & Two-Phase Target Picker (`internal/tui/`)
- [ ] Migrate REPL to Charm **Bubble Tea** + **Lip Gloss** + **Bubbles** (spinners, bordered flag tables, styled `[RO]`/`[RW]` header, `Ctrl+R` fuzzy history search).
- [ ] Swap Path B interactive handoff to `tea.ExecProcess` for seamless terminal raw-mode release/restore.
- [ ] Build the **Interactive Two-Phase Checkbox Picker:**
  - Parse Phase 1 discovery stdout rows into selectable items (`Space` toggle, `a` select all, `Enter` confirm, `Esc` abort).
  - Escape every selected ID via `syntax.Quote(id, syntax.LangBash)` before substituting into Phase 2 command.
  - Re-run `safety.Analyze` on the assembled Phase 2 command before final approval.

### 6.2 Kernel-Sandbox-Gated `--auto-read` & Persistent PTY
- [ ] Add `--auto-read` CLI flag and `:autoread` toggle: auto-execute `READ_ONLY` AI commands **only** when `sandboxAvailable == true`, still printing the command and flag table above output.
- [ ] Add `internal/exec/pty.go` using `github.com/creack/pty` for persistent PTY sessions (preserving aliases, exported env vars, virtualenvs, and `SIGWINCH` via `pty.InheritSize`).

### 6.3 Expanded LLM Connectors & Layered Config
- [ ] Add `internal/llm/llamacpp.go` (`llama-server` GBNF `json_schema`).
- [ ] Add `internal/llm/gemini.go` (`response_schema` + `responseMimeType: "application/json"`).
- [ ] Add `internal/llm/anthropic.go` (`output_config.format` `json_schema`).
- [ ] Add `internal/config/config.go` (`gopkg.in/yaml.v3`): load `~/.config/parry/config.yaml` merged with repo-local `.parry.yaml` (extra read-only tools or extra protected paths; repo files cannot weaken `hard_block` or `DESTRUCTIVE` floors).

- [ ] **Exit Gate 4:** Verify `<15 ms` cold start, `<20 MB` idle RSS, interactive Docker checkbox picker with maliciously named test container (`app; rm -rf ~`), and all 5 LLM connectors passing contract tests.

## 7. Stage 5 — Eval Harness, CI/CD, Packaging & Launch Polish

### 7.1 Offline NL-to-Command Eval Harness (`eval/`)
- [ ] Create a 25-prompt benchmark (`eval/cases.json`) covering file search, Docker, Git, networking, macOS BSD vs. Linux GNU flags, ambiguous prompts, and two-phase destructive queries.
- [ ] Score each model (`qwen2.5-coder:7b`, `gpt-4o-mini`, `gemini-2.5-flash`) on: valid JSON rate, AST safety accuracy, OS flag accuracy, and two-phase decomposition rate.

### 7.2 CI/CD & Single-Binary Distribution
- [ ] Add `.github/workflows/ci.yml`: run `go test -race ./...`, `golangci-lint run`, `govulncheck ./...`, and cross-compile matrix (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`).
- [ ] Add `.goreleaser.yaml` producing stripped tarballs, SHA256 checksums, GitHub Releases, and a Homebrew tap formula (`brew install <user>/tap/parry`).

### 7.3 Reviewer-Ready Documentation & Demo Media
- [ ] Write `demo.tape` (Charm `vhs`) recording a crisp 60-second GIF: `<1 ms` passthrough → two-phase Docker checkbox picker → `:ro` kernel write block → auto-diagnosis fix.
- [ ] Finalize `README.md` (with GIF, 3-step quickstart, benchmark table, architecture summary), `SECURITY.md` (threat model + disclosure), and `CONTRIBUTING.md`.

- [ ] **Exit Gate 5:** Fresh clone on a clean machine builds, passes CI green, installs via Homebrew, and passes every benchmark target.

## 8. Stage 6 — Optional `v0.3` Headless Daemon & Native GPU GUI Frontend

- [ ] **Headless Core Daemon (`cmd/parryd/main.go`):** Expose newline-delimited JSON-RPC 2.0 over `~/.parry/parryd.sock` (`0600`) with methods `session.route`, `planner.plan`, `safety.analyze`, `exec.run` (streamed notifications), `diagnose.error`, and `session.set_mode`.
- [ ] **Native GPU Terminal Window (`gui/` in Rust):**
  - Embed **`libghostty-vt` 1.0** (MIT C ABI, `<1 MB`) for VT100 escape sequences and scrollback state.
  - Render glyphs and inline approval overlays at 120fps with **Rust + `GPUI`** (Metal/Vulkan), coalescing PTY frames at ~4 ms intervals so large outputs never stall the UI.
  - Connect exclusively to `parryd` over the Unix socket so zero safety or LLM logic is duplicated.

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
