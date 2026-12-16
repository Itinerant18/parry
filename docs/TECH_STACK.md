# Technology Stack Specification: `parry`

**Version:** 1.0  
**Date:** December 15, 2026  
**Stack Philosophy:** Minimum dependencies, single static binary (`~12 MB`), `<15 ms` startup, zero runtime bloat, and first-class GPU-accelerated local AI.

## 1. Core Language & Build Target

| Choice | Specification | Why It Wins for `parry` |
| :--- | :--- | :--- |
| **Language** | **Go 1.25.0+** (`go.mod` directive since Stage 4A; `v0.1` shipped on 1.23) | Compiles to a single static binary (`CGO_ENABLED=0`) with `<15 ms` startup, `<20 MB` idle RSS, and first-class goroutines for concurrent `stdout`/`stderr` streaming, ring buffering, and `SIGINT` cancellation. |
| **Primary Targets** | `darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64` | Native cross-compilation without Docker or C toolchains; covers Apple Silicon, Intel Macs, Linux servers, and WSL2. |
| **Build Flags** | `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w"` | Strips debug symbols for a ~10–14 MB zero-dependency executable. |

## 2. Go Dependency Budget (Strict Minimalism)

`parry` intentionally avoids sprawling agent frameworks (`langchaingo`, heavyweight SDKs) to preserve instant startup and clean auditability.

| Phase | Package | License | Purpose | Why Chosen Over Alternatives |
| :--- | :--- | :--- | :--- | :--- |
| **`v0.1`** | `mvdan.cc/sh/v3` | BSD-3-Clause | Bash/POSIX/Zsh AST parser (`syntax.Walk`) & safe escaping (`syntax.Quote`) | Pure Go (no CGo); strongest shell AST parser in any language; avoids GPL-3.0 `bashlex` and C-binding friction of `tree-sitter-bash`. |
| **`v0.1`** | Go Standard Library (`net/http`, `os/exec`, `syscall`, `encoding/json`, `regexp`) | BSD-3-Clause | LLM HTTP client, process-group runner, secret redactor, JSONL audit log | Zero external dependency bloat; full control over timeouts, context cancellation, and strict JSON parsing. |
| **`v0.2`** | `github.com/charmbracelet/bubbletea` (v1.3.11; v1 line kept for `v0.2`, v2 moves to `charm.land`) | MIT | Elm-style MVU interactive TUI loop, spinners, `tea.ExecProcess` TTY handoff | Battle-tested Go TUI framework with clean raw-mode release for `vim`/`ssh` and low memory overhead. |
| **`v0.2`** | `github.com/charmbracelet/lipgloss` + `bubbles` | MIT | Styled risk badges, flag tables, `Ctrl+R` history search, 2-phase checkbox picker | Native companion to Bubble Tea; declarative layout without Electron or ncurses C bindings. |
| **`v0.2`** | `github.com/creack/pty` | MIT | Persistent PTY master/slave allocation & `SIGWINCH` resize forwarding | De facto lightweight Go PTY package for Unix platforms. |
| **`v0.2`** | `gopkg.in/yaml.v3` | MIT / Apache-2.0 | Parsing `~/.config/parry/config.yaml` and repo-local `.parry.yaml` | Minimal, standard YAML parser for custom safety rules and provider defaults. |

## 3. GPU-Accelerated Local AI & Model Connector Stack

`parry` runs **offline on the user's GPU by default** and supports cloud APIs via the same provider-agnostic `llm.Connector` interface.

| Layer | Technology | GPU / Hardware | Structured Output Mechanism | Recommended Model |
| :--- | :--- | :--- | :--- | :--- |
| **Default Local Runtime** | **Ollama (`v0.5+`)** | Apple Silicon **Metal** & NVIDIA **CUDA** | Native `/api/chat` with full JSON Schema in `format` (token-level constrained decoding) | `qwen2.5-coder:7b` (`Q5_K_M` min; ~5.5 GB VRAM, 40–80 tok/s on M-series) |
| **Minimal Local Runtime** | **`llama.cpp` (`llama-server`)** | **Metal**, **CUDA**, **Vulkan**, **ROCm** | OpenAI-compatible `/v1/chat/completions` with `response_format: { type: "json_schema", json_schema: { schema } }`, compiled to a **GBNF grammar** (`--provider llamacpp`, default `http://127.0.0.1:8080/v1`) | `Qwen2.5-Coder-7B-Instruct-Q5_K_M.gguf` |
| **Cloud Option — OpenAI** (explicit opt-in) | OpenAI / Azure Chat Completions API | Cloud | `response_format: { type: "json_schema", strict: true }` (`llguidance`); checks `refusal` and `finish_reason` | `gpt-4o-mini` (default) |
| **Cloud Option — Gemini** (explicit opt-in) | Gemini REST `generateContent` (`v1beta`, `x-goog-api-key` header) | Cloud | `generationConfig.responseFormat.text: { mimeType: "APPLICATION_JSON", schema }` (JSON-Schema mode: `["string","null"]` unions, `additionalProperties: false`); checks `promptFeedback.blockReason` and `finishReason` | `gemini-3.8-flash` (default) |
| **Cloud Option — Anthropic** (explicit opt-in) | Anthropic Messages API (`x-api-key`, `anthropic-version: 2026-10-21`) | Cloud | `output_config.format` (`type: "json_schema"`, GA, no beta header); checks `stop_reason` `refusal` and `max_tokens` | `claude-haiku-5-5` (default) |

Providers are chosen explicitly (`--provider`, `PARRY_PROVIDER` or the user config file; never from a repo `.parry.yaml`). There is no fallback chain: an unreachable local endpoint fails with a recovery hint, and a vendor key is only ever sent to that vendor's official endpoint.

## 4. OS Kernel Sandboxing & Security Stack

| Platform | Sandbox Engine | Invocation | Overhead | Role in `parry` |
| :--- | :--- | :--- | :--- | :--- |
| **macOS** | **`sandbox-exec` (Seatbelt SBPL)** | `/usr/bin/sandbox-exec -p '(version 1)(allow default)(deny file-write*)'` | `0 ms` (built-in) | Kernel-level read-only enforcement for `:ro` mode, Phase 1 discovery, and `--auto-read` |
| **Linux / WSL2** | **`bubblewrap` (`bwrap`)** | `bwrap --ro-bind / / --dev /dev --proc /proc --die-with-parent --new-session` | `~5 ms` | Unprivileged mount + PID namespace isolation; prevents writes and orphan daemons |
| **Fallback** | **AST-Only (`mvdan/sh`)** | Plain subprocess | `<2 ms` | Active when no kernel sandbox passes startup probe; automatically disables `--auto-read` |

## 5. Optional `v0.3` Native GPU Terminal Frontend Stack

If `parry` expands into a standalone 120fps GPU-rendered terminal window without touching the Go core:

| Layer | Technology | License | Role |
| :--- | :--- | :--- | :--- |
| **IPC Daemon** | Go `parryd` over `~/.parry/parryd.sock` (`0600`) | MIT | Newline-delimited JSON-RPC 2.0 exposing routing, AST safety, sandboxing, and LLM planning |
| **VT100 State Engine** | **`alacritty_terminal` 0.26.0** (default features off) behind the `parry-gui` `VtEngine` trait | Apache-2.0 | Pure-Rust escape-sequence, grid and scrollback state. Builds with Cargo alone. `libghostty-vt` 1.0 (MIT C ABI) remains the preferred engine once its Zig 0.17.x build is not a third toolchain. See ADR-020 in `Memory.md`. |
| **GPU UI Renderer** | **Rust + `GPUI` 0.3.0** (`gpui_platform` features `wayland`, `x11`) | Apache-2.0 / MIT | Native Metal/Vulkan 120fps glyph rendering, split panes, and inline approval overlays |

## 6. Testing, Quality, CI & Distribution Stack

| Category | Tooling | Purpose |
| :--- | :--- | :--- |
| **Unit & Red-Team Tests** | Go `testing` (`go test -race -v ./...`) | 60+ deterministic AST adversarial bypass tests, router tests, and secret-redaction tests (zero LLM calls, `<1 s` runtime) |
| **Static Analysis & Security** | `golangci-lint`, `govulncheck` | Enforces Go idioms, catches race/error-handling bugs, and scans dependencies for CVEs |
| **Release Automation** | **GoReleaser** + GitHub Actions | Builds stripped cross-platform binaries, checksums, and updates a Homebrew tap (`brew install parry`) |
| **Terminal Demo Media** | **Charm `vhs`** | Reproducible declarative `.tape` scripts generating crisp terminal demo GIFs for `README.md` |

## 7. Explicitly Rejected Technologies

| Rejected Option | Why We Passed on It |
| :--- | :--- |
| **Python (as core runtime)** | ~150–250 ms cold startup, requires `uv`/`pipx` or a Python runtime on the user's machine, and `tree-sitter-bash` requires C bindings; Go gives a single static binary and `mvdan/sh`. |
| **Electron / Node.js / Bun** | Heavy memory footprint (`100+ MB` RSS for Electron, `node-pty` native C++ rebuild fragility), violating the ultra-lightweight core constraint. |
| **Rust (for `v0.1` core)** | 3x slower iteration on prompts, TUI flows, and JSON schemas; better reserved strictly for the optional `v0.3` GPU GUI frontend (`GPUI` + `alacritty_terminal`). |
| **Zig toolchain for `libghostty-vt` (Stage 6C-2)** | Deferred. `ghostty-vt-sys` needs Zig 0.17.x, a third build toolchain next to Go and Rust. `alacritty_terminal` covers the grid behind a swappable trait (ADR-020). |
| **`bashlex` (shell parser)** | GPL-3.0 license restriction and incomplete modern Bash grammar coverage. |
| **`langchaingo` / heavy AI SDKs** | Unnecessary abstraction layers and binary bloat when direct stdlib `net/http` calls handle OpenAI/Ollama/Gemini/Anthropic JSON schemas in ~150 lines. |
