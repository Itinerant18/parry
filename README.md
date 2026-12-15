# parry

**Ultra-lightweight Smart AI Shell Wrapper in Go** with deterministic AST read-only vs. write guardrails (`mvdan/sh`), two-phase blast-radius previews, GPU-accelerated local AI (Apple Metal / NVIDIA CUDA via Ollama or `llama.cpp`), and automatic error diagnosis.

## Why `parry`

- **Single tiny binary, `<15ms` startup:** Only one external dependency (`mvdan.cc/sh/v3`). Zero Node/Electron/Python runtime overhead.
- **Deterministic AST Safety Gate (zero LLM in the policy loop):** Parses Bash/POSIX syntax trees to unwrap `sudo`, `env`, `xargs`, `find -exec`, and `sh -c`, catch hidden file redirects (`>`/`>>`), flag `$(...)` command substitutions, and hard-block `curl | sh`.
- **Two-Phase Blast-Radius Preview:** Translates requests like *"find all containers using over 1GB of RAM and stop them"* into a read-only discovery step first, then asks approval for the mutating command with a flag-by-flag explanation.
- **Strict `--read-only` Mode (`:ro`):** Enforces read-only boundaries via both the AST gate and kernel-level OS sandboxing (`sandbox-exec` on macOS, `bwrap` on Linux).
- **Local AI by default.** Parry sends structured requests to Ollama at `http://127.0.0.1:11434/api/chat`. If Ollama is unavailable, Parry reports the error and keeps requests local. Select an OpenAI-compatible endpoint explicitly with `--provider openai`.
- **Suggest-only mode.** Enter `:plan` to inspect commands, flag explanations and AST verdicts without executing anything. Use `:ro` or `:rw` to resume execution.

## Quickstart

### 1. Install Go 1.23+ & Local GPU Model (Optional)

```bash
# macOS (Apple Silicon Metal GPU acceleration out of the box)
brew install go ollama
ollama serve &
ollama pull qwen2.5-coder:7b
```

### 2. Build & Run the 60+ Red-Team Safety Tests

```bash
go mod tidy
go test -v ./...
go build -o parry ./cmd/parry
```

### 3. Launch `parry`

```bash
# Default (local GPU Ollama + standard RW mode with approvals)
./parry

# Strict Read-Only mode (AST + macOS sandbox-exec / Linux bwrap)
./parry --read-only

# With PARRY_API_KEY already set in the environment
./parry --provider openai --api-base https://api.openai.com/v1 --model gpt-4o-mini
```

## Project Layout

```text
parry/
├── cmd/parry/main.go              # Interactive REPL, approval gates, two-phase UX, auto-diagnosis
├── internal/
│   ├── safety/ast.go              # Deterministic mvdan/sh AST risk engine (4 tiers + wrapper unwrap)
│   ├── safety/ast_test.go         # 60+ adversarial red-team unit tests
│   ├── router/router.go           # Sub-millisecond local intent router (shell vs. plain English)
│   ├── llm/                       # Shared schemas and native Ollama / OpenAI-compatible connectors
│   ├── exec/runner.go             # Captured subprocess + TTY handoff + SIGINT pgid + OS sandbox
│   ├── redact/redact.go           # Local secret scrubber (keys, tokens, JWTs, high-entropy values)
│   └── audit/logger.go            # Redacted local JSONL audit log (~/.parry/audit.jsonl)
└── go.mod
```
