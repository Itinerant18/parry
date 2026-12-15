# Project Memory & Decision Log: `parry`

**Last Updated:** December 15, 2026  
**Product:** `parry` — Ultra-Lightweight Smart AI Shell Wrapper  
**Active Phase:** `v0.1` Core Scaffolded (Ready for Local `go mod tidy` + `go test -race ./...`)  
**Canonical Docs:** `parry_prd.md` · `ARCHITECTURE.md` · `APP_FLOW.md` · `TECH_STACK.md` · `plan.md` · `Rule.md`

## 1. Locked Architectural Decisions (Do Not Re-Litigate)

| ID | Decision | Rationale |
| :--- | :--- | :--- |
| **ADR-001** | **Go 1.23+ (`CGO_ENABLED=0`)** for `v0.1`–`v0.2` core | Single ~12 MB static binary, `<15 ms` cold startup, `<20 MB` idle RSS, zero runtime dependencies. |
| **ADR-002** | **`mvdan.cc/sh/v3`** for AST safety & shell quoting | Pure Go, BSD-3-Clause, full Bash/POSIX/Zsh syntax tree (`syntax.Walk`) + safe `syntax.Quote`; avoids GPL-3.0 `bashlex` and CGo `tree-sitter`. |
| **ADR-003** | **Standalone CLI wrapper first; optional Rust GUI in `v0.3`** | Works inside Ghostty/Alacritty/Kitty/iTerm2/VS Code immediately; `v0.3` exposes `parryd` over `~/.parry/parryd.sock` for an optional Rust `GPUI` + `libghostty-vt` 1.0 frontend. |
| **ADR-004** | **GPU-accelerated local AI by default** | Ollama `v0.5+` (Apple Metal / NVIDIA CUDA) with `qwen2.5-coder:7b` (`Q5_K_M` min) or `llama-server` GBNF; zero API cost, offline privacy, cloud fallback via `llm.Connector`. |
| **ADR-005** | **Dual-layer `--read-only` (`:ro`) enforcement** | Deterministic AST hard-block **plus** OS kernel sandbox (`sandbox-exec` on macOS, `bwrap` on Linux/WSL2). |
| **ADR-006** | **Kernel-sandbox-gated `--auto-read` (`v0.2`)** | `[Y/n]` remains default; opt-in `--auto-read` auto-runs `READ_ONLY` AI commands **only** when the startup real-spawn kernel sandbox probe succeeds. |
| **ADR-007** | **Two-phase blast-radius preview + Bubble Tea picker (`v0.2`)** | Phase 1 runs strictly `READ_ONLY` + sandboxed; Phase 2 escapes selected targets with `syntax.Quote(id, syntax.LangBash)` and re-validates through `safety.Analyze`. |
| **ADR-008** | **Strict dependency minimalism** | `v0.1`: `mvdan.cc/sh/v3` + stdlib only. `v0.2`: add only Bubble Tea/Lip Gloss/Bubbles, `creack/pty`, and `yaml.v3`. No `langchaingo`, Electron, or Python runtime. |

## 2. Current Implementation Inventory

| Component / File | Status | Notes |
| :--- | :--- | :--- |
| `docs/` (`parry_prd.md`, `ARCHITECTURE.md`, `APP_FLOW.md`, `TECH_STACK.md`, `plan.md`, `Rule.md`, `Memory.md`) | **Complete** | All 7 foundational specs finalized and aligned. |
| `go.mod`, `README.md` | **Scaffolded (`v0.1`)** | Needs local `go mod tidy` on dev machine (Go not installed in cloud sandbox). |
| `internal/safety/ast.go` + `ast_test.go` | **Scaffolded (`v0.1`)** | 4-tier lattice, wrapper unwrapping, redirect audit, `curl \| sh` hard-block, 60+ red-team unit tests. |
| `internal/redact/redact.go` + `redact_test.go` | **Scaffolded (`v0.1`)** | Regex + Shannon entropy secret scrubbing + unit tests. |
| `internal/router/router.go` + `router_test.go` | **Scaffolded (`v0.1`)** | `<1 ms` local router, `find` disambiguation, `:`, `?`, `!` prefixes + unit tests. |
| `internal/llm/client.go` | **Scaffolded (`v0.1`)** | OpenAI-compatible client (Ollama/OpenAI) with `CommandPlan` & `ErrorDiagnosis`. Upgrade in `v0.2` to native Ollama `format` schema + `llamacpp`/`gemini`/`anthropic`. |
| `internal/exec/runner.go` | **Scaffolded (`v0.1`)** | Hybrid Path A (`Setpgid: true`, 16 KB ring buffer, compound `cd`, `-pgid` `SIGINT`) + Path B raw TTY handoff + macOS/Linux read-only sandbox. |
| `internal/audit/logger.go` | **Scaffolded (`v0.1`)** | Redacted `0600` JSONL audit log at `~/.parry/audit.jsonl`. |
| `cmd/parry/main.go` | **Scaffolded (`v0.1`)** | CLI REPL, risk badges, flag table, 2-phase preview, `:ro`/`:rw`/`:undo`/`:audit`, 2-retry auto-diagnosis. |
| `internal/tui/`, `internal/sandbox/`, `internal/exec/pty.go`, `internal/config/` | **Planned (`v0.2`)** | Bubble Tea target picker, real-spawn sandbox probe, `--auto-read`, `creack/pty`, `.parry.yaml`. |
| `cmd/parryd/`, `gui/` (Rust `GPUI` + `libghostty-vt`) | **Planned (`v0.3`)** | Headless Unix-socket daemon + optional 120fps native GPU GUI window. |

## 3. Verified Technical Gotchas & Pitfalls

- **Ollama Structured Outputs:** Passing bare `format: "json"` in Ollama is only a prompt nudge and can still drop or hallucinate fields on 7B models. Use Ollama `v0.5+` native `/api/chat` with the **full JSON Schema object** in `format` for token-level constrained decoding, and recommend `Q5_K_M` quantization minimum.
- **macOS BSD vs. Linux GNU Coreutils:** Always pass `target_os` and `coreutils` (`BSD (macOS)` vs. `GNU`) in `EnvContext`—common failure points are `sed -i ''` vs. `sed -i`, `ps`, `stat`, and `xargs -r`.
- **macOS `sandbox-exec` Residuals:** SBPL `(deny file-write*)` reliably blocks filesystem writes at the kernel level with `0 ms` overhead, but SBPL has no rlimit primitive and leaves `mach-lookup` broad. Document this transparently; never overclaim full VM isolation.
- **Linux `bwrap` Flags:** Always include `--die-with-parent` and `--new-session` so backgrounded child processes cannot survive session teardown, and run a real-spawn probe at startup since restricted Docker containers without `CLONE_NEWUSER` will fail `bwrap`.
- **`find` Routing Collision:** `find` is on `$PATH` yet starts natural-language prompts (`find all containers...`). Keep the `isNaturalFindArg` heuristic in `internal/router`.
- **Subcommand-Sensitive Tools:** Base-binary allowlists are unsafe for `git`, `docker`, `kubectl`, `sed`, `awk`, and `curl`. Always inspect `(binary, subcommand, flags)` tuples and bundled short flags (`-rf`, `-fr`).
- **Memory & Prompt-Injection Safety:** Never `io.ReadAll` unbounded command output (stay on `16 KB` `boundedBuffer`). Always wrap `stderr`/`stdout` in `<untrusted_terminal_output>` and re-run `safety.Analyze` on every Auto-Diagnosis fix.

## 4. Immediate Resume Queue (Next Actions)

1. Unzip `parry.zip` locally and run `go mod tidy && go test -race -v ./... && go build -trimpath -ldflags="-s -w" -o parry ./cmd/parry`.
2. Verify all 60+ red-team AST tests pass and test live `./parry` against local Ollama (`ollama pull qwen2.5-coder:7b`) with the Docker 1GB RAM scenario and `:ro` mode.
3. Begin **Stage 4 (`v0.2`)**: extract `internal/sandbox` with real-spawn probes, upgrade `internal/llm/ollama.go` to native `format` JSON Schema constrained decoding, and build the Bubble Tea interactive two-phase checkbox picker (`syntax.Quote`).
4. Add GitHub Actions CI (`go test -race`, `golangci-lint`, `govulncheck`) and `.goreleaser.yaml`.

## 5. Memory Maintenance Protocol

- **Update after every completed stage** in `plan.md`: move completed items from Planned to Complete and record new benchmark numbers (binary size, startup ms, RSS, eval pass rate).
- **Log new ADRs and gotchas immediately** when a design trade-off or OS edge case is discovered.
- **Zero secrets:** Never write API keys, tokens, personal emails, or machine-specific credentials into `Memory.md`.
