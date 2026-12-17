# Project Memory & Decision Log: `parry`

**Last Updated:** December 17, 2026
**Product:** `parry` — Ultra-Lightweight Smart AI Shell Wrapper  
**Active phase** — [v0.6.0](https://github.com/Itinerant18/parry/releases/tag/v0.6.0) shipped native Windows CLI archives for amd64 and arm64 alongside Linux and macOS. The Rust GUI remains paused at Stage 6C-2. The Homebrew tap and earlier Stage 1 timing check remain open.

**Canonical Docs:** `parry_prd.md` · `ARCHITECTURE.md` · `APP_FLOW.md` · `TECH_STACK.md` · `plan.md` · `Rule.md`

## December 17, 2026 · Native Windows CLI released

- The checkout builds `parry.exe` for Windows amd64 and arm64 with CGO disabled. The existing `x/sys` module is now a direct dependency. The v0.5.0 release remains unchanged.
- Parry selects a usable `pwsh.exe`, Windows PowerShell, then CMD. The session owns directory history and the stack. Console apps inherit the terminal. Fresh processes start suspended, join a kill-on-close Job Object, then resume. Console interrupt delivery is restored even when a launcher disabled it.
- Windows loads settings and credentials from `%APPDATA%\parry` unless an absolute `XDG_CONFIG_HOME` overrides the base. Audit records live in `%USERPROFILE%\.parry\audit.jsonl`. Handle checks cover ownership, ACLs, reparse points and link counts. Setup keeps keys in a separate plaintext credentials file.
- The Windows shell gate checks native aliases and escalates ambiguous expressions. Preview and approval bind literal filesystem targets, directory and file identity, shell, environment and user. Recursive or dynamic effects may be unknown. Ordinary `:ro` is AST-only. Guarded read-only execution, automatic reads and discovery require a kernel sandbox and remain disabled on Windows. Persistent PTY and `parryd` remain Unix-only.
- The independent Windows Terminal profile uses `install.ps1 -Native`. The default installer still selects Ubuntu in WSL2. A local GoReleaser snapshot produced two Windows ZIPs with the CLI and four Unix tarballs with both binaries.
- Native amd64 checks covered the Go suite, stripped build (9,114,112 bytes), version, JSON preview, approval before directory creation, CMD handoff, Ctrl+C with a live descendant, and timeout cleanup. The console tests used isolated temporary profiles. No profile was installed for the user.
- The first hosted Windows test run exposed a mismatch between the process account and the default file owner. Creation now supplies the account SID and protected ACL for private directories, temporary settings and credential files, and the audit log. Existing files still have to pass the same ownership checks.
- WSL2 Ubuntu passed the race suite, 25/25 offline cases, lint, vulnerability scan, GoReleaser validation, actionlint and six stripped CLI builds (8,192,162–9,145,344 bytes). Windows arm64 and macOS were cross-built only.
- In a 30-launch Windows sample with an existing console, median time to the piped prompt was 11.1 ms normally and 12.2 ms guarded. Median idle working set was about 14.6 MiB. Some launches exceeded 15 ms. Creating a separate hidden console was slower. Windows routing for five common commands measured 62–91 ns per call.
- Published [v0.6.0](https://github.com/Itinerant18/parry/releases/tag/v0.6.0) at `dd361ac`; [release workflow](https://github.com/Itinerant18/parry/actions/runs/50054257379) and master CI passed. Downloaded all six archives and verified each against `checksums.txt`. Extracted the Windows amd64 archive reported `parry 0.6.0`; its JSON preview did not execute the command. Windows arm64 and Linux/macOS artifacts were cross-built, not run natively.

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
| **ADR-015** | **Repo config trust boundary (Stage 4C)** | `.parry.yaml` decodes strictly into a struct with only `policy.read_only_tools` and `policy.protected_paths`, so a malicious repository cannot redirect prompts or keys (no provider, URL, model or key fields exist for it) or enable automation. A violation rejects the whole file with a warning. |
| **ADR-016** | **Config tool declarations are tiered** | A declaration re-rates the whole command line, so `safety.CanDeclareReadOnly` admits only unknown bare names outside a denylist of command runners and remote shells. User-file tools become READ_ONLY. Repo-file tools become MUTATING (`[y/N]`, blocked in `:ro`, never auto-run, run as discovery or probed). Protected paths only add DESTRUCTIVE redirects. Found in review: `ssh prod 'rm -rf /'` and `busybox rm -rf ~` had been rated READ_ONLY once listed. |
| **Note** | **Protected paths and raw typed commands** | As in v0.1 Flow 2, raw commands typed in `[RW]` run without a prompt unless `hard_block`, so a protected path only escalates AI-proposed commands (to CONFIRM) and blocks writes in `:ro`. Verified live in a repository with a `.parry.yaml`. |
| **ADR-017** | **Parse errors keep what precedes them (Stage 5)** | On a syntax error the analyzer still escalates to UNKNOWN (`parse_error`). It also walks every statement `Parser.Stmts` parsed before the error, because a shell runs those first. Trailing junk cannot lift a hard block or lower a preceding `rm -rf`. Found by `FuzzAnalyze`. |
| **ADR-018** | **Per-connection daemon sessions (Stage 6A)** | The local socket checks the peer UID. Each connection starts in read-only mode with an independent cwd, bounded history, approval, discovery and diagnosis state. RPC requires explicit confirmation even for reads. A trusted same-user client collects consent. |
| **ADR-020** | **GUI VT engine: `alacritty_terminal` 0.26.0 behind `VtEngine` (Stage 6C-2)** | `libghostty-vt` needs Zig 0.17.x, which would be a third toolchain next to Go and Rust. `alacritty_terminal` (Apache-2.0, pure Rust, default features off) builds with Cargo alone. All grid access goes through the `parry-gui` `VtEngine` trait (`feed`, `resize`, `scroll`, `rows`), so moving to Ghostty later touches one file. Terminal replies (DA, OSC 52, title) go to `VoidListener` and are never written back. |
| **ADR-021** | **Shell-first routing (Go terminal polish)** | English requests that never reach the shell are cheap. A shell command sent to the model hangs for minutes or gets rewritten. Without `?`, these route to shell: one word (typos, aliases, `cd..`), a leading `VAR=val`, a bash keyword or compound starter, or `\|`, `&&`, `;`, `$(`, backticks, `$VAR` or `-flag` after any first word. A bare `>`/`<` counts only when the command resolves, because raw shell runs unprompted in `[RW]` and `save the summary > notes.txt` would truncate the file before failing with 127. Natural `find …` sentences still go to AI. |
| **ADR-019** | **Shared launch gate** | Both frontends use `internal/core.Gate` to consume an exact, single-use 60-second approval, re-check AST policy and require a successful pre-launch audit for non-read-only commands. The daemon refuses read-only runs when the kernel sandbox is unavailable. |

## 2. Current Implementation Inventory

| Component / File | Status | Notes |
| :--- | :--- | :--- |
| `docs/`, `AGENTS.md` | **Complete** | Eight specs under `docs/`. Keep the root agent instructions identical to `docs/Rule.md`. |
| `go.mod`, `go.sum`, `Makefile`, `LICENSE`, `.gitignore` | **Verified** | Module tidy and verification succeeded. Only `mvdan.cc/sh/v3 v3.10.0` is required beyond the standard library. |
| `internal/safety/ast.go` + `ast_test.go` | **Verified** | 137 table cases passed, including the original 67 unchanged. Decoder and interpreter detection now follows wrapped commands. |
| `internal/redact/redact.go` + `redact_test.go` | **Verified** | Regex and Shannon entropy tests passed, including quoted credentials, tokens and multiline keys. |
| `internal/router/` | **Verified (Go terminal polish)** | ADR-021 shell-first rules. A `$PATH` name index (`path.go`) is built once in the background, so `Classify` stays at about 50–190 ns. `Preview` never calls `exec.LookPath`, for the live tag. `Executables` serves Tab. |
| `internal/llm/` | **Verified** | Native Ollama `/api/chat` by default. Explicit OpenAI-compatible mode. Both use strict schemas, bounded responses, scrubbed context and delimited terminal data. No automatic cloud fallback. |
| `internal/exec/` | **Verified** | Compound cwd capture via an immediately unlinked file, two 16 KiB rings, group interruption, timeout and escalation, and direct TTY handoff. Both execution paths share the startup sandbox selection. |
| `internal/sandbox/` | **Verified on Linux** | A real startup probe selects Bubblewrap, Seatbelt or an explicit `[AST-ONLY]` fallback. Failure disables automatic execution. Native macOS execution still needs a Mac. |
| `internal/audit/logger.go`, `file_unix.go`, `logger_test.go` | **Verified** | Tests cover private permissions, append order, link rejection and scrubbing verdicts without changing caller data. |
| `cmd/parry/` | **Verified** | `:plan` prevents execution until `:ro` or `:rw`. Discovery requires both READ_ONLY and a working kernel sandbox. Rollbacks and up to two suggested fixes each require fresh AST review and approval. |
| `internal/tui/` | **Verified (Stage 4A)** | Left-bar cards and badges, line editor with `Ctrl+R` fuzzy search, checkbox picker, spinner. Renders and returns raw selections only. Quoting and assembly live in `cmd/parry/targets.go`. |
| `internal/tui/` additions | **Verified (Go terminal polish)** | `ReadPrompt`: Up/Down and Ctrl+P/N history recall with the draft kept, Tab completion (`complete.go`: paths, `/` on dirs, escaped spaces or the opened quote, `$PATH` commands in command position), and a live `sh`/`ai`/`??`/`:` route tag. Approval prompts have no history and never recall into an answer. |
| `cmd/parry/targets.go` | **Verified (Stage 4A)** | Replaces `docker.go`. Validated Docker rows, placeholder-position check, option-like and control-character target rejection, `syntax.Quote`, then `safety.Analyze` via the normal approval gate. |
| `cmd/parry/approval.go`, `explain.go`, `machine.go`, `fastpath.go`, `ptymode.go` | **Verified (Stage 4B)** | Bound approvals, `??` explain, `-p --json`, no-LLM fast path, PTY gating. Post-run verification lives in `targets.go`. |
| `internal/exec/pty.go` | **Verified (Stage 4B)** | Path C persistent bash on a `creack/pty` PTY with per-command nonce markers. `RunTo` writer seam and exported `IsInteractive` in `runner.go`. |
| `internal/config/`, `internal/llm/{llamacpp,gemini,anthropic}.go` | **Verified (Stage 4C)** | Layered YAML config with the repo trust boundary; three new stdlib-only connectors behind `Connector`. |
| `internal/targets/`, `eval/`, `internal/safety/fuzz_test.go` | **Verified (Stage 5)** | Pure target parsing and assembly shared by the REPL and the 25-prompt eval (offline in `go test`, `-live` for models). Fuzz target with invariants, plus `BenchmarkAnalyze`. |
| `.github/workflows/{ci,release}.yml`, `.goreleaser.yaml`, `SECURITY.md`, `CONTRIBUTING.md`, `README.md`, `docs/demo.tape` | **Verified (v0.3.0)** | GitHub Actions published both binaries in each archive. Local checks passed for GoReleaser config and snapshot builds, actionlint v1.7.12 and `vhs validate`. The README links the tape because `docs/demo.gif` has not been rendered. |
| `cmd/parryd/`, `internal/core/` | **Verified on Linux (Stage 6A)** | [Six JSON-RPC methods](parryd.md), same-user Unix socket, redacted stream notifications, shared approval checks and provider resolution. Build with `make daemon`. |
| `cmd/parry/check.go`, `agents.go`, `mcp.go` | **Verified on Linux (Stage 6B)** | [Agent hooks and MCP](agents.md) share policy, audit and sandboxed capture without starting providers. |
| [`gui/crates/parry-rpc`](../gui/README.md) | **Verified on Linux (Stage 6C-1)** | Standalone Cargo workspace, typed Unix socket client, six methods and disconnect cancellation. |
| [`gui/crates/parry-gui`](../gui/README.md) | **Verified on WSLg (Stage 6C-2)** | GPUI 0.3.0 window (Wayland and X11), status strip, `alacritty_terminal` viewport, safety cards and input bar over `parry-rpc`. 23 unit and 4 worker tests run headless. WSLg smoke: window opened, keyboard approvals reached parryd. Pixel capture was not possible. |

## 3. Verified Technical Gotchas & Pitfalls

- **`exec.LookPath` on WSL:** With about 93 PATH entries, most on `/mnt/c`, a miss costs 140–280 ms. Every English prompt paid this before ADR-021. Scanning the whole PATH takes about 215 ms and the Linux dirs alone 2.4 ms. Index once in the background and never call `LookPath` per keystroke.
- **9p startup I/O:** Reading `.git/HEAD` on `/mnt/c` added about 7 ms to the first prompt in tmux, even from a goroutine during config loading (9p calls contend). The lookup starts just before the first prompt and never blocks it, so the branch can appear from the second prompt. Compare startup against HEAD with interleaved runs, because 9p medians drift by 3–5 ms between batches.
- **Python on Windows writes CRLF:** `open(p,'w')` translates `\n`. Use `newline=''` or run `gofmt -w` afterwards, because `gofmt -l` flags every touched file.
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
- **Gemini REST shape:** current docs use `generationConfig.responseFormat.text{mimeType, schema}`. The older `responseMimeType` + `responseSchema` (OpenAPI subset) cannot express `additionalProperties: false` or `["string","null"]`. The user confirmed after Stage 4C that this field and the defaults `gemini-3.8-flash` and `claude-haiku-5-5` are current; TECH_STACK has been synced. Not yet exercised against the live API.
- **Shell splice hazard:** when rewriting files with `head`/`tail`, an empty `grep` match silently produced a duplicated `main.go`. Always assert match counts before splicing.
- **Module path:** renamed from the `github.com/user/parry` placeholder to `github.com/Itinerant18/parry` before v0.2.0 (go.mod, all imports, docs), so `go install github.com/Itinerant18/parry/cmd/parry@latest` resolves.
- **WSL PATH lookups:** `router.Classify` uses `exec.LookPath`. With Windows PATH entries appended (`/mnt/c/...`), each lookup of an unknown first word walks slow 9p mounts (the offline eval takes about 7 s on WSL; on native Linux the benchmark is 5 µs). Consider `appendWindowsPath=false` in `/etc/wsl.conf` for development.
- **`vhs validate`** exits 0 even when it reports errors; check its output, not the exit code.
- **GoReleaser 2.10+** deprecated `brews` (formulae); casks via `homebrew_casks` are the supported Homebrew path, installed with `brew install --cask`.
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

12. Stage 4C passed the static build, uncached race suite (494 `--- PASS` lines, zero failures or skips), lint (0 issues), `govulncheck` (no vulnerabilities) and cross-builds for darwin/arm64, darwin/amd64, linux/arm64 and linux/amd64. Static binary 8,343,714 bytes. Piped median 6.58 ms. tmux TTY median 6.60 ms. Idle RSS 8,624 KiB. `gopkg.in/yaml.v3` v3.0.1 is now direct; the `go 1.25.0` directive is unchanged. Live Ollama smoke passed CPU-only. GPU loading failed with CUDA out-of-memory at 4096 and 2048 context while WSL reported 372 MiB in use (Windows-side processes held VRAM); retry on the GPU once that VRAM is free. Docker 29.1.3 had no containers or images (nothing was pulled), so the live run exercised discovery with an empty result. Gemini, Anthropic and llama-server have mock-server contract tests only. `?? docker stats --no-stream` labels `--no-stream` `[unverified]` because only top-level `--help` is probed.

13. Stage 4C review decisions: repository-declared `read_only_tools` stay at the `[y/N]` level (blocked in `:ro`, never auto-run, run as discovery or probed). Defaults (`gemini-3.8-flash`, `claude-haiku-5-5`) and the Gemini `responseFormat` field were confirmed current; TECH_STACK was synced (cloud providers are listed as explicit opt-in, with no fallback chain). Stage 4C is committed, and Stages 4B–4C are pushed with 4A before Stage 5 (GitHub Actions CI).

14. Stage 5: expanded the AST suite to 304 table rows with all earlier cases intact. Fixed four bypass classes found by probing (environment overrides including `DeclClause`, `git --config-env`/glued `-c`, pager `+!`, the `uniq` output operand) and one found by the fuzzer (parse-error salvage, ADR-017). `FuzzAnalyze` 30 s runs are clean. The 25-prompt offline eval passes 25/25 and found a router gap (`find log files ...`, fixed). Live `go run ./eval -live` against `qwen2.5-coder:7b` on CPU (the GPU VRAM issue persists): valid JSON 22/23 (96%), AST safety accuracy 11/20 (55%), OS flag accuracy 3/4 (GNU `stat -c` given for macOS), clarification 2/2, two-phase 3/3. The low safety score is mostly over-asking for clarification on clear prompts; no proposal was rated below its expected tier. CI, release workflow, `.goreleaser.yaml` (casks), SECURITY/CONTRIBUTING/README and `docs/demo.tape` were written; `goreleaser check` and `vhs validate` pass. Open: CI has not run on GitHub; `demo.gif` is not rendered; a GoReleaser snapshot build and actionlint were not run (the tool call was blocked in this session); the module path is still a placeholder; Gemini and Anthropic are not live-verified.

15. Pre-v0.2.0 fixes, then Stage 5 committed and pushed:
    - The module was renamed to `github.com/Itinerant18/parry` (go.mod, all imports, docs; gofmt re-sorted two import groups).
    - The README `demo.gif` link was replaced with a pointer to `docs/demo.tape`, because `vhs` cannot render here without ttyd, ffmpeg and Chromium. The README now leads with `go install github.com/Itinerant18/parry/cmd/parry@latest`.
    - The `homebrew_casks` block is commented out until `Itinerant18/homebrew-tap` and `HOMEBREW_TAP_TOKEN` exist.
    - Ran directly in WSL2: `goreleaser check`, `goreleaser release --snapshot --clean` (darwin/linux × amd64/arm64 archives of 3.2–3.5 MB plus `checksums.txt`; the static binary reports `0.0.1-next`), and `actionlint` v1.7.12 with no issues.
    - Gate: 736 race-enabled `--- PASS` lines (0 failures or skips), 0 lint issues, no vulnerabilities, offline eval 25/25, 30 s fuzz clean, static binary 8,360,098 bytes.
    - Next: confirm CI is green on `origin/master`, then tag `v0.2.0`. Exit Gate 5 stays open until CI passes on a fresh clone and a Homebrew install works.

16. v0.2.0 shipped:
    - CI run 49541012484 was green across all 6 jobs. The `v0.2.0` annotated tag points at `37b2ffb`.
    - [Release run 49541884543](https://github.com/Itinerant18/parry/actions/runs/49541884543) published four archives and `checksums.txt`. All four SHA-256 checks passed. Go build metadata confirmed each OS and architecture, `CGO_ENABLED=0` and revision `37b2ffb`. The downloaded linux/amd64 binary reports `parry 0.2.0`. `go install …@v0.2.0` works (that build reports `dev` because it lacks the release linker flags).
    - Exit Gate 5 is ticked, with Homebrew deferred until the tap exists.

17. Stage 6A local review checkpoint.
    - Both binaries built with `CGO_ENABLED=0` and stripped symbols. On linux/amd64 the CLI measured 8,360,098 bytes and the daemon 7,495,842 bytes. Both cross-built for linux/arm64 and darwin/amd64 and arm64. No Go module changes. Updated the CI cross-build matrix for the daemon and verified the workflow with actionlint v1.7.12.
    - Go 1.26.12 on WSL2 Ubuntu passed 754 uncached race tests and subtests, zero skips, zero lint issues, no known vulnerabilities reported, offline eval 25/25 and 30 seconds of AST fuzzing. The compiled daemon started and accepted a connection in 7.94 ms first, 8.94 ms median and 10.02 ms maximum over 21 launches on ext4. Idle RSS measured 7,732 KiB. All 21 SIGTERM shutdowns removed the socket.
    - Tests used a real Unix socket and Bubblewrap with an Ollama-compatible local HTTP fixture. The Docker preview used sample rows. Native macOS peer credentials and sandbox behavior, live model inference through the daemon and hosted CI for these changes remain unverified. The release workflow still packages only the CLI.

18. Stage 6B local review checkpoint.
    - Default `check` returns allow/deny/ask with exit 0/2/3. `--strict` denies every ask. The dedicated `--claude` adapter uses exit 0 for the hook envelope and preserves native permissions for safe commands. The user's read-only lock blocks even repository-declared tools that would normally ask.
    - MCP has no write or approval API. Help probes and static local reads use a minimal environment, a real kernel sandbox and network isolation. The 16 KiB combined output budget applies after redaction. Read access extends beyond the repository, so connect trusted clients only.
    - WSL2 Ubuntu with Go 1.26.12 passed 778 uncached race tests and subtests with zero skips. Lint reported zero issues and govulncheck found no vulnerabilities. Offline eval passed 25/25. The 30-second AST fuzz run passed with 166,523 executions. Both stripped static binaries cross-built for Linux and Darwin on amd64 and arm64. Linux amd64 sizes were 8,425,634 bytes for `parry` and 7,495,842 bytes for `parryd`. Module manifests and the AST red-team suite were unchanged.
    - On WSL ext4 the median of 31 runs was 2.21 ms for `check 'git status --short'` including audit and 2.35 ms for `--version`. Median launch to prompt was 5.06 ms and daemon connection was 8.95 ms over 21 runs each. Idle RSS was 8,300 KiB for the CLI, 7,908 KiB for MCP and 7,884 KiB for the daemon.
    - The compiled hook and stdio protocol were exercised with local fixtures. Bubblewrap allowed sandboxed reads and unavailable-sandbox tests refused execution. Native macOS and live Claude Code remain unverified.
19. [v0.3.0](https://github.com/Itinerant18/parry/releases/tag/v0.3.0) shipped on December 15, 2026.
    - [CI](https://github.com/Itinerant18/parry/actions/runs/49600650506) passed at `200251f`. The annotated tag points to that commit. [Release run 49606925284](https://github.com/Itinerant18/parry/actions/runs/49606925284) published four archives and a separate `checksums.txt`.
    - All four downloads matched the published SHA-256 values. Each contained executable `parry` and `parryd` files. Go metadata for all eight binaries confirmed the expected OS and architecture, `CGO_ENABLED=0`, `-trimpath` and revision `200251f`. The downloaded linux/amd64 CLI printed `parry 0.3.0` on WSL2 Ubuntu.

20. Stage 6C-1 bootstrap checkpoint on WSL2 Ubuntu 24.04.
    - Installed user-local stable Rust and Cargo 1.100.1, Clippy and rustfmt without changing shell profiles. Source `$HOME/.cargo/env`. System packages were left unchanged.
    - WSLg exposes `:0`, `wayland-0` and `/dev/dxg`. Both OpenGL and Vulkan reported CPU rendering through Mesa llvmpipe. The GPUI 0.3.0 core and default platform probe built, but enabling `gpui_platform` features `wayland` and `x11` failed in Fontconfig and FreeType. Check the [native prerequisites](../gui/README.md) before resuming.
    - `ghostty-vt-sys` 0.9.0 for libghostty-vt 1.0.1 resolved but could not find Zig 0.17.x. `alacritty_terminal` 0.26.0 compiled in isolation. Superseded by ADR-020 in Stage 6C-2.
    - Rust verification passed eight unit tests, one real-daemon integration test, formatting and Clippy with warnings denied. The test used Bubblewrap and a temporary HOME and verified separate sessions, stale approval refusal, both output streams and process termination on drop. Planner and diagnosis response shapes were tested with local fixtures.
    - The uncached Go race suite and lint passed. Static linux/amd64 builds measured 8,425,634 bytes for `parry` and 7,495,842 bytes for `parryd`. No Go changes or protocol fixes were needed.

21. Stage 6C-2 `parry-gui` checkpoint on WSL2 Ubuntu 24.04.
    - With the dev headers installed, `gpui_platform` 0.3.0 with `wayland` and `x11` builds. `open_window` returns a `Task`. Await it and exit on error, because no logger is installed and `detach_and_log_err` stays silent.
    - All logic lives in headless modules. `state` covers routing, mode toggle, card gating and keyboard grammar. `vt` wraps `alacritty_terminal`. `worker` owns the blocking client on a thread. A test against a scripted socket covers stream, server error, cancel with a fresh session, and stale reviews. `cargo test` passes with `DISPLAY` and `WAYLAND_DISPLAY` unset.
    - Card gating: no `approval_id` or `hard_block` disables Approve. DESTRUCTIVE, UNKNOWN_ESCALATED or `type_confirm` needs exactly `CONFIRM`. Others send `yes`. Read-only cards default to Enter = yes and mutating cards to Enter = no. Cards ignore keys for 400 ms after display, and auto-repeat never answers them. Keys typed while parryd is busy are dropped. This is the GUI equivalent of the CLI stdin drain. Control and bidi characters in commands display as escapes.
    - The daemon streams `\n` without a PTY. `feed_output` adds the CR, or the VT staircases.
    - Release binary: 40.6 MB, or 29.8 MB stripped. It is outside the Go 15 MB budget. Under WSLg the renderer is Mesa software (`ZINK: failed to choose pdev`) and RSS was about 175 MB with the window open. Measure again on real GPU hardware.
    - The WSLg window appears as an `msrdc` window titled `[WARN:COPY MODE] parry (Ubuntu)`. GDI capture (`CopyFromScreen`, `PrintWindow`) returned other windows or black, even for `glxgears`, so no screenshot exists. Windows `SendKeys` reached the app. The audit showed `pwd` approved with exit 0 and `curl … | sh` hard-blocked and not executed. GUI cancel was not confirmed from the audit.
    - A user screenshot showed the window rendering correctly. `cd..` routes to the planner. Ollama hung on `localhost:11434`, so the request waited for the 3-minute provider timeout. The GUI now explains planner waits and offers Ctrl+C or the `!` prefix.
    - Not built: target picker, `diagnose.error`, `??` explain, paste, Rust CI job.

22. Go terminal polish (router + prompt) on WSL2 Ubuntu.
    - **Router (ADR-021):** One-word lines such as `nonexistent` now route to shell (one existing router row updated as requested). New tests cover env prefixes, every listed keyword, operators without spaces, one-word typos and aliases, flags, pipes, and English that stays AI (bare redirects, negative numbers, a lone `&`, `$5`). The offline eval passed 25/25.
    - **Prompt:** `RW ~/w/s/parry (master) sh ❯`. It shows a bold colored mode label without brackets, a fish-style short cwd, and the branch from `.git/HEAD` with no subprocess (worktree `gitdir:` and detached short hash supported). After it come the live route tag and the exit code when nonzero. DESIGN.md §4 still shows `[RW] parry ❯`, so update it if this is accepted.
    - **Banner and cards:** The banner is one line with version, mode, guard, provider/model and `:help`. Sandbox-off, auto-read, repo policy and PTY each add a warning line only when they apply. Approval prompts gained a dim key-hint line. The picker already had hints.
    - **Gate:** 787 `--- PASS`, 0 FAIL/SKIP. Static binary 8,462,498 bytes. Lint 0 and `govulncheck` clean. No `internal/safety` changes.
    - **tmux (temp HOME, seeded audit):** Tags showed `sh` for `git st`, `CGO_ENABLED=0 go build` and `cd..`, `ai` for English and `??` for explain. Up recalled audit entries newest first, and Down restored the draft. Tab produced `internal/router/`, listed `machine.go  main.go  main_test.go` and completed `tmu` to `tmux`. After `pwd`, Up recalled the session line.
    - **Review fixes:**
      - Tab never offers names containing control or format characters. A `a\nmake` file would otherwise split into two unprompted `[RW]` commands.
      - Recall resets after Ctrl+C and after a Ctrl+R accept.
      - A `cd` before the startup git lookup finishes no longer shows the old branch.
      - The prompt repaints once when the PATH index is ready (`router.Ready`).
      - The pill keeps brackets under `NO_COLOR`.
      - `:help` lists Up/Down and Tab, and diagnosis cards gained footer hints.
      - `GOOS=darwin` builds.
    - **One-word typos:** In `[RW]`, `gti` and `cd..` exit 127 at once with no planner call. In `:ro` and `:plan`, `gti` shows an `UNKNOWN_ESCALATED` `[BLOCKED]` card. Two-word typos (`gti status`) still go to AI as specified, and wait on the planner.
    - **Performance:** Startup is at parity with HEAD. tmux first prompt was 26.5 ms vs 28.8 ms, and interleaved piped medians were 9.5 vs 8.9 ms on `/mnt/c`. On ext4 they were 21.1 vs 21.1 ms. `--version` takes 2.0 ms and idle RSS is 12.9 MB. Both tmux figures include tmux polling overhead.

### v0.5.0 release

On December 17, 2026, the annotated [v0.5.0 tag](https://github.com/Itinerant18/parry/releases/tag/v0.5.0) at `e806a37` triggered [GoReleaser](https://github.com/Itinerant18/parry/actions/runs/50032019204). All four downloaded archives matched [checksums.txt](https://github.com/Itinerant18/parry/releases/download/v0.5.0/checksums.txt) and the Linux amd64 CLI printed `parry 0.5.0` under WSL2. The release adds `parry init` and `:setup`. A live `:setup` against a real cloud API has not been recorded yet.

### v0.4.0 release and Windows Terminal

On December 16, 2026, [CI](https://github.com/Itinerant18/parry/actions/runs/49780572785) passed for `08c29ef`. The annotated [v0.4.0 tag](https://github.com/Itinerant18/parry/releases/tag/v0.4.0) triggered [GoReleaser](https://github.com/Itinerant18/parry/actions/runs/49781027102). All four downloaded archives matched [checksums.txt](https://github.com/Itinerant18/parry/releases/download/v0.4.0/checksums.txt). The eight executables reported the expected revision, OS, CPU and `CGO_ENABLED=0`. The Linux amd64 CLI printed `parry 0.4.0` under WSL2.

| Target | `parry` bytes | `parryd` bytes |
| --- | ---: | ---: |
| Linux amd64 | 8,573,090 | 7,577,762 |
| Linux arm64 | 7,930,018 | 7,012,514 |
| macOS amd64 | 8,739,696 | 7,721,952 |
| macOS arm64 | 8,114,114 | 7,137,954 |

All eight stayed under 15 MB. Linux ELF binaries are static. The macOS Mach-O binaries link libSystem, libresolv, CoreFoundation and Security. Native macOS execution remains unverified.

The desktop readiness run used WSL2 Ubuntu 24.04 and Go 1.26.12. Uncached race tests passed, the offline eval passed 25/25 and `FuzzAnalyze` passed 262,996 executions in the 30-second run. Lint reported zero issues and govulncheck reported no known vulnerabilities. GoReleaser 2.20.6 validated the configuration and built four `0.4.1-next` snapshot archives in an isolated checkout. All four snapshot checksums passed. Actionlint 1.7.12 passed.

The [Windows Terminal fragment](../contrib/windows-terminal/parry.json) was added after the tag. Its [installer](../contrib/windows-terminal/install.ps1) uses the first WSL executable on PATH, since Windows can expose both System32 and an app alias. With no CLI on Ubuntu's login PATH, installation stopped before copying. With the released CLI installed, the fragment matched the source byte for byte and the settings file hash stayed unchanged. The [Microsoft fragment format](https://learn.microsoft.com/en-us/windows/terminal/json-fragment-extensions) uses a separate profile and scheme. [Current Windows Terminal versions support `~` for WSL home](https://learn.microsoft.com/en-us/windows/terminal/troubleshooting).

### File and folder commands, December 17, 2026

- Each non-PTY CLI session and daemon connection owns its previous directory and directory stack. Standalone literal `cd -`, `pushd`, `popd` and `dirs` share that state. Child processes receive `OLDPWD`. Compound commands still use the shell and the existing final-directory capture. Stack changes inside a compound command stay in that child shell.
- The [guard corpus](../eval/guard.tsv) denies `cd /tmp` in read-only mode. Keep `cd`, `pushd` and `popd` at `MUTATING` and allow `dirs` for inspection. The existing red-team cases and corpus labels are unchanged.
- The file tool rules include checksum utilities, pagers, compression and ACL tools. `rsync --delete` and its deletion variants carry `destructive_flag`. `setfacl` is destructive. Explicit output files, cache writes and custom pagers raise the risk. Use `ncdu -rr` for inspection with deletion and shell access disabled.
- Previews cover links, groups, truncation, shredding, tee output, installs, in-place substitutions, rsync, tar, unzip and gzip or gunzip. The review binds derived filenames, including backups. Archive extraction and sync show a destination with an unknown count and elevated review. No archive, directory tree or remote host is scanned for a count.
- CMD and PowerShell file commands route locally. Exit 127 hints are platform-specific text. A matching name skips a second PATH search on WSL. There is no automatic translation or execution of the suggestion. Native commands with overlapping names still run normally.
- The shared checkout included concurrent shell-option and inspection-policy edits. The corresponding helpers live in `internal/safety/options.go`. Dynamic `-c` arguments retain the `dynamic_command_name` hazard. No new Go modules were added.

Verification ran on WSL2 Ubuntu with Go 1.26.12 and Bubblewrap. The uncached race suite passed, the offline eval passed 25/25, and the 30-second `FuzzAnalyze` run passed 251,342 executions. Lint reported zero issues and govulncheck reported no known vulnerabilities. The unchanged 350-command policy evaluation recorded 0/178 false allows and 12/172 false denials.

| Measurement | Result |
| --- | ---: |
| Stripped static Linux amd64 CLI, `CGO_ENABLED=0` | 8,663,202 bytes |
| Stripped macOS arm64 CLI, cross-build only | 8,182,386 bytes |
| Ordinary startup to prompt, median / p99 of 30 | 5.925 / 8.137 ms |
| Ordinary idle RSS, median / p99 of 30 | 9.762 / 9.969 MiB |
| Local hints for `md`, `xcopy`, `Get-FileHash` | 2.308 / 2.901 / 2.529 µs per call |

The live tmux run used Bash and a temporary home. `cd -`, nested pushes, `dirs`, two pops and `pwd` returned to the starting directory. The three Windows commands exited 127 and displayed `mkdir -p`, `cp -r` and `sha256sum` hints. All eleven commands had shell routes in the audit. Hint timings exclude process launch and terminal rendering. Native macOS and Git Bash were not exercised.

### First-run setup, December 17, 2026

Start with **`parry init`** from a shell or **`:setup`** in an open session.
The two-line first-run welcome leaves the shell ready for input. It appears
only without a user config or provider overrides. **0** saves `provider: none`
and keeps commands, safety reviews and `??` available offline.

- The [nine presets](../internal/llm/presets.go) reuse the existing connectors.
  Choices 1–8 use vendor APIs. Choice 9 uses local Ollama. Local-only mode
  limits setup to 9 and 0. Changing connectors drops the old provider's saved
  model and URL. There is no automatic provider fallback.
- Setup offers a clickable signup link and opens it only on explicit `o`.
  Secret input is masked and bypasses history, completion and auditing.
  Each test sends one fixed planning request with a 10-second deadline and
  no real shell context. The proposal is discarded. Retry or replace the
  key without reselecting the service. Successful setup reloads the CLI immediately.
- Setup saves user settings in `config.yaml` and pasted keys in a separate
  plaintext `credentials` file. Both use `0600` under the user's `0700` Parry
  config directory. `base_url` is the spelling written by setup. Older
  `api_base` settings still load. User policy stays separate from repository
  policy. The CLI and daemon check each preset key's official HTTPS base
  before retrieving a stored credential. Exported keys take priority.
- OpenAI-compatible hosts other than `api.openai.com` get one
  `json_object` retry after HTTP 400 on strict `json_schema`, with the
  schema appended to the system prompt. Decoding is then unconstrained.
  Replies still pass the local closed-schema check. llama-server never
  falls back. Which real hosts need it is unverified (mock tests only).

WSL2 Ubuntu verification used Go 1.26.12 and an isolated copy of the working
Go sources. `go test -race -count=1 ./...` passed all 14 packages with tests.
`go run ./eval` reported `offline: 25/25 cases passed`. Lint reported
`0 issues.` and govulncheck reported `No vulnerabilities found.`

| Check | Result |
| --- | --- |
| Static stripped Linux amd64 CLI | 8,831,138 bytes |
| macOS arm64 CLI, cross-build only | 8,350,146 bytes |
| Startup to first prompt with welcome, median / max of 30 | 5.602 / 8.269 ms |
| Idle RSS, median / max of 30 | 9.668 / 9.852 MiB |

The tmux checks used temporary homes. They covered masking and cancellation,
an explicit browser request through a fake Windows opener, No AI across
restart, local explanation and shell use, and switching from No AI to a
loopback Ollama stub followed by a separate plan. Mock HTTP tests covered
authentication failure, retry, credential reuse and session reload. No real
cloud account, browser or native macOS session was used.

## 4a. Post-`v0.2` Backlog

- **Bubble Tea v2 migration:** Stay on the deprecated `github.com/charmbracelet` v1 modules for `v0.2` (approved after Stage 4A). After `v0.2`, move to `charm.land/bubbletea/v2`, `lipgloss/v2` and `bubbles/v2`. This removes the init-time OSC 11 + DSR terminal query. Update TECH_STACK first, then re-measure startup.
- **Network-namespace isolation for auto-runs:** Stage 4B keeps the network-client list (auto-read falls back to `[Y/n]`; approved). An optional hardening step is running auto-read, discovery and help probes with `bwrap --unshare-net` (Linux) or an SBPL network deny (macOS), so even READ_ONLY commands cannot reach the network.

## 5. Memory Maintenance Protocol

- **Update after every completed stage** in `plan.md`: move completed items from Planned to Complete and record new benchmark numbers (binary size, startup ms, RSS, eval pass rate).
- **Log new ADRs and gotchas immediately** when a design trade-off or OS edge case is discovered.
- **Zero secrets:** Never write API keys, tokens, personal emails, or machine-specific credentials into `Memory.md`.
