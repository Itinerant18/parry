# Project Memory & Decision Log: `parry`

**Last Updated:** December 15, 2026  
**Product:** `parry` — Ultra-Lightweight Smart AI Shell Wrapper  
**Active Phase:** Stage 3 (v0.1) complete on WSL2 Ubuntu. Stopped before Stage 4. Earlier Git cleanliness and default uncached Stage 1 timing checks remain open.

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
| `internal/tui/`, `internal/exec/pty.go`, `internal/config/` | **Planned (`v0.2`)** | Bubble Tea target picker, `--auto-read` CLI and toggle, `creack/pty`, `.parry.yaml`. |
| `cmd/parryd/`, `gui/` (Rust `GPUI` + `libghostty-vt`) | **Planned (`v0.3`)** | Headless Unix-socket daemon + optional 120fps native GPU GUI window. |

## 3. Verified Technical Gotchas & Pitfalls

- **WSL2 baseline:** The local `qwen2.5-coder:7b` tag points to `7b-instruct-q5_K_M`. Ollama 0.40.22 answered "hi" on an RTX 3050 with a 75% GPU / 25% CPU split and 2,048 context. The first request took about 70 s. The loopback-only Ollama server is a transient user service. After a WSL restart, start it with `OLLAMA_NO_CLOUD=1 OLLAMA_CONTEXT_LENGTH=2048 ollama serve`.

- **Ollama Structured Outputs:** Passing bare `format: "json"` in Ollama is only a prompt nudge and can still drop or hallucinate fields on 7B models. Use Ollama `v0.5+` native `/api/chat` with the **full JSON Schema object** in `format` for token-level constrained decoding, and recommend `Q5_K_M` quantization minimum.
- **macOS BSD vs. Linux GNU Coreutils:** Always pass `target_os` and `coreutils` (`BSD (macOS)` vs. `GNU`) in `EnvContext`—common failure points are `sed -i ''` vs. `sed -i`, `ps`, `stat`, and `xargs -r`.
- **macOS `sandbox-exec` Residuals:** SBPL `(deny file-write*)` reliably blocks filesystem writes at the kernel level with `0 ms` overhead, but SBPL has no rlimit primitive and leaves `mach-lookup` broad. Document this transparently; never overclaim full VM isolation.
- **Linux `bwrap` Flags:** Always include `--die-with-parent` and `--new-session` so backgrounded child processes cannot survive session teardown, and run a real-spawn probe at startup since restricted Docker containers without `CLONE_NEWUSER` will fail `bwrap`.
- **`find` Routing Collision:** `find` is on `$PATH` yet starts natural-language prompts (`find all containers...`). Keep the `isNaturalFindArg` heuristic in `internal/router`.
- **Subcommand-Sensitive Tools:** Base-binary allowlists are unsafe for `git`, `docker`, `kubectl`, `sed`, `awk`, and `curl`. Always inspect `(binary, subcommand, flags)` tuples and bundled short flags (`-rf`, `-fr`).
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

## 5. Memory Maintenance Protocol

- **Update after every completed stage** in `plan.md`: move completed items from Planned to Complete and record new benchmark numbers (binary size, startup ms, RSS, eval pass rate).
- **Log new ADRs and gotchas immediately** when a design trade-off or OS edge case is discovered.
- **Zero secrets:** Never write API keys, tokens, personal emails, or machine-specific credentials into `Memory.md`.
