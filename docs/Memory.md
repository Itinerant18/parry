# Project Memory & Decision Log: `parry`

**Last Updated:** December 15, 2026  
**Product:** `parry` — Ultra-Lightweight Smart AI Shell Wrapper  
**Active Phase:** Stages 4A and 4B committed. Stage 4C (connectors and layered config) in progress. Earlier Git cleanliness and default uncached Stage 1 timing checks remain open.

**Canonical Docs:** `parry_prd.md` · `ARCHITECTURE.md` · `APP_FLOW.md` · `TECH_STACK.md` · `plan.md` · `Rule.md`

## 1. Locked Architectural Decisions (Do Not Re-Litigate)

| ID | Decision | Rationale |
| :--- | :--- | :--- |
| **ADR-001** | **Go (`CGO_ENABLED=0`)** for `v0.1`–`v0.2` core; `go.mod` requires **1.25.0** since Stage 4A (keeps `govulncheck` clean via `golang.org/x/sys` v0.44.0) | Single ~12 MB static binary, `<15 ms` cold startup, `<20 MB` idle RSS, zero runtime dependencies. |
| **ADR-002** | **`mvdan.cc/sh/v3`** for AST safety & shell quoting | Pure Go, BSD-3-Clause, full Bash/POSIX/Zsh syntax tree (`syntax.Walk`) + safe `syntax.Quote`; avoids GPL-3.0 `bashlex` and CGo `tree-sitter`. |
| **ADR-003** | **Standalone CLI wrapper first; optional Rust GUI in `v0.3`** | Works inside Ghostty/Alacritty/Kitty/iTerm2/VS Code immediately; `v0.3` exposes `parryd` over `~/.parry/parryd.sock` for an optional Rust `GPUI` + `libghostty-vt` 1.0 frontend. |
| **ADR-004** | **GPU-accelerated local AI by default** | Ollama `v0.5+` (Apple Metal / NVIDIA CUDA) with `qwen2.5-coder:7b` (`Q5_K_M` min) or `llama-server` GBNF; zero API cost, offline privacy, cloud fallback via `llm.Connector`. |
| **ADR-005** | **Dual-layer `--read-only` (`:ro`) enforcement** | Deterministic AST hard-block **plus** OS kernel sandbox (`sandbox-exec` on macOS, `bwrap` on Linux/WSL2). |
| **ADR-006** | **Kernel-sandbox-gated `--auto-read` (`v0.2`)** | `[Y/n]` remains default; opt-in `--auto-read` auto-runs `READ_ONLY` AI commands **only** when the startup real-spawn kernel sandbox probe succeeds. |
| **ADR-007** | **Two-phase blast-radius preview + Bubble Tea picker (`v0.2`)** | Phase 1 runs strictly `READ_ONLY` + sandboxed; Phase 2 escapes selected targets with `syntax.Quote(id, syntax.LangBash)` and re-validates through `safety.Analyze`. |
| **ADR-008** | **Strict dependency minimalism** | `v0.1`: `mvdan.cc/sh/v3` + stdlib only. `v0.2`: add only Bubble Tea/Lip Gloss/Bubbles, `creack/pty`, and `yaml.v3`. No `langchaingo`, Electron, or Python runtime. |
| **ADR-009** | **Short-lived inline Bubble Tea programs (Stage 4A)** | One program per prompt, approval, spinner or picker. Each releases raw mode before anything runs, so the v0.1 runner keeps process-group teardown, SIGINT and direct TTY handoff unchanged. `tea.ExecProcess` would only matter with a long-lived program, which would push Path A output through the renderer and turn Ctrl+C into a key event. |
| **ADR-010** | **No `bubbles/textinput`; own rune-buffer line editor** | `textinput` imports `atotto/clipboard`, whose package init probes PATH for clipboard tools. That took 576 ms per launch on WSL (Windows PATH entries on 9p). Clipboard yank is deferred. |
| **ADR-011** | **Skip `tea.ExecProcess` (approved after Stage 4A)** | Follows from ADR-009: children always own a released TTY. Verified with Vim. |
| **ADR-012** | **Single-use bound approvals (Stage 4B)** | `cmd/parry/approval.go` `execute` is the only path to a child process. It consumes an approval bound to the command, cwd, session mode and sandbox flag, re-runs `safety.Analyze` at launch (the tier must match and must not be `hard_block`), and enforces a 60 s TTL. It stays out of `internal/safety`, which must remain pure (no clock or nonce). |
| **ADR-013** | **Model-free `??` explain, grounded in sandboxed `--help`** | No hallucinated flag meanings. A probe runs only when `Analyze("<bin> --help", ro)` is READ_ONLY, so `rm`, `kill`, `mkdir`, `python3`, `tar` and unknown binaries are never probed (their flags stay `[unverified]`). No rule exemption was needed. |
| **ADR-014** | **PTY scope: raw `[RW]` user commands only** | Aliases and functions in a persistent shell change what a name means while the AST sees only text. Every automatic, AI or sandboxed run stays on fresh Path A subprocesses. Opt-in, started lazily, and the trade-off is shown in the banner and on toggle. |

## 2. Current Implementation Inventory

| Component / File | Status | Notes |
| :--- | :--- | :--- |
| `docs/`, `AGENTS.md` | **Complete** | Eight specs under `docs/`. Keep the root agent instructions identical to `docs/Rule.md`. |
| `go.mod`, `go.sum`, `Makefile`, `LICENSE`, `.gitignore` | **Verified** | Module tidy and verification succeeded. Only `mvdan.cc/sh/v3 v3.10.0` is required beyond the standard library. |
| `internal/safety/ast.go` + `ast_test.go` | **Verified** | 137 table cases passed, including the original 67 unchanged. Decoder and interpreter detection now follows wrapped commands. |
| `internal/redact/redact.go` + `redact_test.go` | **Verified** | Regex and Shannon entropy tests passed, including quoted credentials, tokens and multiline keys. |
| `internal/router/` | **Verified** | Prefix and payload tests include `:plan`, `find` collisions, explicit paths, builtins and PATH resolution. |
| `internal/llm/` | **Verified** | Native Ollama `/api/chat` by default. Explicit OpenAI-compatible mode. Both use strict schemas, bounded responses, scrubbed context and delimited terminal data. No automatic cloud fallback. |
| `internal/exec/` | **Verified** | Compound cwd capture via an immediately unlinked file, two 16 KiB rings, group interruption, timeout and escalation, and direct TTY handoff. Both execution paths share the startup sandbox selection. |
| `internal/sandbox/` | **Verified on Linux** | A real startup probe selects Bubblewrap, Seatbelt or an explicit `[AST-ONLY]` fallback. Failure disables automatic execution. Native macOS execution still needs a Mac. |
| `internal/audit/logger.go`, `file_unix.go`, `logger_test.go` | **Verified** | Tests cover private permissions, append order, link rejection and scrubbing verdicts without changing caller data. |
| `cmd/parry/` | **Verified** | `:plan` prevents execution until `:ro` or `:rw`. Discovery requires both READ_ONLY and a working kernel sandbox. Rollbacks and up to two suggested fixes each require fresh AST review and approval. |
| `internal/tui/` | **Verified (Stage 4A)** | Left-bar cards and badges, line editor with `Ctrl+R` fuzzy search, checkbox picker, spinner. Renders and returns raw selections only. Quoting and assembly live in `cmd/parry/targets.go`. |
| `cmd/parry/targets.go` | **Verified (Stage 4A)** | Replaces `docker.go`. Validated Docker rows, placeholder-position check, option-like and control-character target rejection, `syntax.Quote`, then `safety.Analyze` via the normal approval gate. |
| `cmd/parry/approval.go`, `explain.go`, `machine.go`, `fastpath.go`, `ptymode.go` | **Verified (Stage 4B)** | Bound approvals, `??` explain, `-p --json`, no-LLM fast path, PTY gating. Post-run verification lives in `targets.go`. |
| `internal/exec/pty.go` | **Verified (Stage 4B)** | Path C persistent bash on a `creack/pty` PTY with per-command nonce markers. `RunTo` writer seam and exported `IsInteractive` in `runner.go`. |
| `internal/config/` | **Planned (`v0.2`, Stage 4C)** | `.parry.yaml` and connectors. |
| `cmd/parryd/`, `gui/` (Rust `GPUI` + `libghostty-vt`) | **Planned (`v0.3`)** | Headless Unix-socket daemon + optional 120fps native GPU GUI window. |

## 3. Verified Technical Gotchas & Pitfalls

- **WSL2 baseline:** The local `qwen2.5-coder:7b` tag points to `7b-instruct-q5_K_M`. Ollama 0.40.22 answered "hi" on an RTX 3050 with a 75% GPU / 25% CPU split and 2,048 context. The first request took about 70 s. The loopback-only Ollama server is a transient user service. After a WSL restart, start it with `OLLAMA_NO_CLOUD=1 OLLAMA_CONTEXT_LENGTH=2048 ollama serve`.

- **Ollama Structured Outputs:** Passing bare `format: "json"` in Ollama is only a prompt nudge and can still drop or hallucinate fields on 7B models. Use Ollama `v0.5+` native `/api/chat` with the **full JSON Schema object** in `format` for token-level constrained decoding, and recommend `Q5_K_M` quantization minimum.
- **macOS BSD vs. Linux GNU Coreutils:** Always pass `target_os` and `coreutils` (`BSD (macOS)` vs. `GNU`) in `EnvContext`—common failure points are `sed -i ''` vs. `sed -i`, `ps`, `stat`, and `xargs -r`.
- **macOS `sandbox-exec` Residuals:** SBPL `(deny file-write*)` reliably blocks filesystem writes at the kernel level with `0 ms` overhead, but SBPL has no rlimit primitive and leaves `mach-lookup` broad. Document this transparently; never overclaim full VM isolation.
- **Linux `bwrap` Flags:** Always include `--die-with-parent` and `--new-session` so backgrounded child processes cannot survive session teardown, and run a real-spawn probe at startup since restricted Docker containers without `CLONE_NEWUSER` will fail `bwrap`.
- **`find` Routing Collision:** `find` is on `$PATH` yet starts natural-language prompts (`find all containers...`). Keep the `isNaturalFindArg` heuristic in `internal/router`.
- **Subcommand-Sensitive Tools:** Base-binary allowlists are unsafe for `git`, `docker`, `kubectl`, `sed`, `awk`, and `curl`. Always inspect `(binary, subcommand, flags)` tuples and bundled short flags (`-rf`, `-fr`).
- **Bubble Tea v1 terminal query:** `bubbletea`'s own `init()` calls `lipgloss.HasDarkBackground`, which sends OSC 11 + DSR on a TTY before any parry code runs. Real terminals answer DSR immediately. termenv skips the query under `TERM=screen*`/`tmux*`/`dumb`. A terminal that answers neither waits `termenv.OSCTimeout` (5 s). Bubble Tea v2 (`charm.land/...`) removes it. The `github.com/charmbracelet` v1 modules now print deprecation notices.
- **Cooked typeahead:** Keys typed before a prompt program enters raw mode pass through ICRNL, so Enter arrives as `\n` (`ctrl+j`). The line editor and picker treat `ctrl+j` as Enter.
- **TTY benchmark harness:** Plain `timeout` runs its child in a background process group, and a tty read then stops on SIGTTIN, which looks like a hang. Use `timeout --foreground`. `script(1)` without a real terminal never answers the Bubble Tea query, so measure in tmux.
- **Go directive:** Adding the Charm modules raised `go` to 1.24.2. Upgrading `golang.org/x/sys` to v0.44.0 (GO-2026-5024, Windows-only and not called) raised it to 1.25.0.
- **Interactive bash and SIGINT:** When a job dies of SIGINT, interactive bash aborts the rest of that input line, and `^C` makes the line discipline flush queued input. The PTY therefore writes its end marker on a separate line and, after an interrupt or timeout, re-sends one with a fresh nonce, accepting either. Leftover markers are stripped before the next command.
- **`syscall.TCFLSH`** is not exported on every architecture. `drain_linux.go` uses the asm-generic value `0x540B` (amd64/arm64 only); macOS uses `TIOCFLUSH` with `FREAD`.
- **Router vs PTY aliases:** The router does not know aliases or functions defined in the PTY shell (`pit` routes to AI). Users type `!pit`.
- **Explain path qualification:** Resolving `filepath.Base("./deploy.sh")` on PATH would have probed a different binary. Explain looks up the literal word; path-qualified names are never probed (regression test added).
- **Machine mode:** `-p` and `--json` must be used together. It never reads stdin, and its warnings go to stderr so stdout is exactly one JSON line.
- **Memory & Prompt-Injection Safety:** Never `io.ReadAll` unbounded command output (stay on `16 KB` `boundedBuffer`). Always wrap `stderr`/`stdout` in `<untrusted_terminal_output>` and re-run `safety.Analyze` on every Auto-Diagnosis fix.

## 4. Immediate Resume Queue (Next Actions)

1. Stage 0 baseline on Ubuntu 24.04 WSL2, linux/amd64, Go 1.26.12. Static build 7,016,610 bytes. First prompt 2.20 ms, median 1.75 ms over 21 process launches on the Linux filesystem, idle RSS 6,272 KiB. Bubblewrap 0.9.0 started successfully. `govulncheck ./...` was clean after upgrading Go from 1.26.8.
2. Stage 1 corrected the baseline `base64` classification failure. The full uncached race suite passed. Static binary 7,041,186 bytes. First prompt 1.76 ms, median 1.38 ms over 21 process launches on the Linux filesystem. Idle RSS 6,456 KiB. Linux arm64 and both macOS targets also cross-compiled. Only linux/amd64 was run.
3. The focused race suite took 1.508 s uncached at default settings, 0.431 s uncached with only the race detector's exit delay disabled (`GORACE=atexit_sleep_ms=0`), and 0.369 s cached. Keep timing results distinct. The original README edit and uncommitted changes keep the tree dirty.
4. Stage 2 passed the static build, uncached race suite (236 tests and subtests, zero skips) and scoped lint. Static linux/amd64 binary 7,065,762 bytes. WSL Linux filesystem, 21 launches with real probe, first prompt 4.36 ms, median 3.71 ms, idle RSS 6,820 KiB. Router benchmark for `ls -la` measured 5,321 ns/op. Cross-builds passed for linux/arm64, darwin/amd64 and darwin/arm64.
5. Terminal verification covered compound `cd`, pipeline Ctrl+C with no surviving PIDs, Vim handoff and return, and missing Bubblewrap warnings. A separate direct kernel test returned errno 30 on Python file creation. The execution test deliberately waits four seconds to verify signal escalation. The probe uses `--unshare-pid` alongside the required Bubblewrap flags. The filesystem sandbox leaves network access available.
6. Stage 3 passed the static build, uncached race suite (305 tests and subtests, zero skips), repository-wide lint (0 issues) and `govulncheck ./...` (no vulnerabilities found). The HTTP transport checks `resp.Body.Close`. No module changes. Static linux/amd64 binary 7,155,874 bytes. On WSL ext4, 21 launches to prompt measured 5.63 ms first, 4.54 ms median and 6,804 KiB idle RSS. Cross-builds passed for linux/arm64, darwin/amd64 and darwin/arm64.
7. Live local Ollama with `qwen2.5-coder:7b` and 4,096 context ran sandboxed Docker discovery. The daemon returned no containers. With sample rows the CLI proposed stopping just the 1.42 GiB container and the operator declined. A BSD-style `sed -i ''` failed on GNU sed (exit 2). The operator approved the re-checked GNU fix and the temporary sample changed from `foo` to `bar` (exit 0).
8. The compiled CLI also passed `git status`, the network-to-shell hard block, suggest-only mode and confirmed rollback in a temporary repository. OpenAI-compatible tests used local HTTP fixtures. Stop here pending approval for Stage 4.
9. Stage 4A passed the static build, uncached race suite (336 `--- PASS` lines, zero failures or skips), repository-wide lint (0 issues), `govulncheck ./...` (no vulnerabilities) and cross-builds for linux/arm64, darwin/amd64 and darwin/arm64. Static linux/amd64 binary 7,930,018 bytes. On WSL ext4, 21 piped launches measured 5.93 ms median. 21 tmux TTY launches to prompt, `:quit` and exit under `TERM=xterm-256color` (Bubble Tea init query sent and answered) measured 6.79 ms first and 6.69 ms median. `--help` measured 2.68 ms median. Idle TTY RSS was 7,936 KiB. A local OpenAI-compatible stub and a `docker` shim drove spinner, sandboxed Phase 1, picker, card, `[y/N]` and `:undo` in tmux. A stray Enter during Phase 1 did not confirm the picker. Also checked: Ctrl+C line clear, Ctrl+R recall, `sleep 30 | cat` interrupt with no orphan, Vim handoff, Ctrl+D exit, sanitized hostile rows, Ctrl+C denial at `[Y/n]`, long-line wrapping, the `NO_COLOR` cursor and `</dev/null` falling back to line mode. Open: keys typed during Phase 1 can move or toggle picker rows before it draws (a live Enter is still required, and the card shows the final IDs). No live Ollama or Docker run yet. Baseline before 4A counted 304 `--- PASS` lines; Memory previously recorded 305.

10. Stage 4B passed the static build, uncached race suite (378 `--- PASS` lines, zero failures or skips), lint (0 issues), `govulncheck` (no vulnerabilities) and cross-builds for darwin/arm64, darwin/amd64, linux/arm64 and linux/amd64. Static binary 8,036,514 bytes. Piped median 6.35 ms. tmux TTY `--auto-read --pty` startup median 6.69 ms. Idle RSS 8,032 KiB (8,920 KiB once the PTY shell starts). `creack/pty` v1.1.24 is now direct; the `go 1.25.0` directive is unchanged. Auto-read refuses network clients (`curl`, `dig`, `ping` and similar; READ_ONLY static GETs and DNS lookups were otherwise auto-runnable) and drains stdin after each PTY run. One mid-session gate run failed `TestConnectionAndCancellation` identically on HEAD: under WSL `networkingMode=mirrored`, closed loopback ports briefly accepted connections through a Windows-side listener. A rerun passed with no code change. Decisions for review: a no-network sandbox for auto-runs, whether AI commands may ever use the PTY, and whether `--help` probes for non-READ_ONLY binaries should get an exemption. Not yet done: live Ollama/Docker runs, fail-closed audit writes (FEATURE F), and a PTY on macOS (cross-build only).

11. Stage 4B review decisions: keep the network-client fallback; AI commands never use the PTY; no `--help` probe exemptions (unsafe binaries stay `[unverified]`); live Ollama and Docker smoke tests deferred until after 4C. Before the commit, added fail-closed audit (FEATURE F, `:intent` records), scrubbing of `--json` output, and the Ollama hint for reset or dial failures (WSL mirrored networking resets closed loopback ports instead of refusing them; a deterministic RST test now covers it). Gate: 384 `--- PASS` lines, 0 lint issues, no vulnerabilities, 4/4 cross-builds, 8,036,514-byte binary.

## 4a. Post-`v0.2` Backlog

- **Bubble Tea v2 migration:** Stay on the deprecated `github.com/charmbracelet` v1 modules for `v0.2` (approved after Stage 4A). After `v0.2`, move to `charm.land/bubbletea/v2`, `lipgloss/v2` and `bubbles/v2`. This removes the init-time OSC 11 + DSR terminal query. Update TECH_STACK first, then re-measure startup.
- **Network-namespace isolation for auto-runs:** Stage 4B keeps the network-client list (auto-read falls back to `[Y/n]`; approved). An optional hardening step is running auto-read, discovery and help probes with `bwrap --unshare-net` (Linux) or an SBPL network deny (macOS), so even READ_ONLY commands cannot reach the network.

## 5. Memory Maintenance Protocol

- **Update after every completed stage** in `plan.md`: move completed items from Planned to Complete and record new benchmark numbers (binary size, startup ms, RSS, eval pass rate).
- **Log new ADRs and gotchas immediately** when a design trade-off or OS edge case is discovered.
- **Zero secrets:** Never write API keys, tokens, personal emails, or machine-specific credentials into `Memory.md`.
