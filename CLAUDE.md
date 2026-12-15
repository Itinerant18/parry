# Engineering & Safety Rules: `parry`

**Version:** 1.0  
**Date:** December 15, 2026  
**Scope:** Mandatory rules for all human contributors and AI coding agents building `parry`. If any change conflicts with these rules, **stop and revise the design**—never bypass a rule to make a feature or test pass.

## 1. Non-Negotiable Safety & Security Rules (Hard Stops)

1. **Zero LLM in the Policy Loop:** Never trust `model_risk_hint` or LLM explanations to authorize execution. Every command—initial `CommandPlan`, Phase 1 `discovery_command`, Phase 2 target-injected command, `:undo` rollback, and `ErrorDiagnosis` fix—must pass through `internal/safety.Analyze`.
2. **Fail-Closed AST Evaluation:** Any syntax parse error (`parse_error`), dynamic command name (`$CMD`), `eval`/`source`/`.`, dynamic `sh -c` argument, or unknown binary must escalate to `UNKNOWN_ESCALATED`. Never default unrecognized constructs to `READ_ONLY`.
3. **Mandatory Shell Quoting (`syntax.Quote`):** Never interpolate untrusted strings (such as container names, filenames, or Phase 1 stdout tokens) into shell commands with raw `fmt.Sprintf`. Always escape every target with `syntax.Quote(val, syntax.LangBash)` and re-run `safety.Analyze` on the final assembled command.
4. **Kernel-Sandbox Gate for `--auto-read`:** `--auto-read` may auto-execute `READ_ONLY` AI commands **only** when the real-spawn OS kernel sandbox probe (`sandbox-exec` on macOS or `bwrap` on Linux) succeeded at startup. If no kernel sandbox is available, `--auto-read` must be disabled automatically with an explicit warning.
5. **Zero Secret Leakage:** Never serialize `os.environ` into LLM prompts or logs. Always pass `stdout`, `stderr`, user prompts, and rollback hints through `internal/redact.Scrub` before any HTTP request or disk write. Enforce `0700` permissions on `~/.parry` and `0600` on `~/.parry/audit.jsonl` and `~/.parry/parryd.sock`.
6. **Prompt-Injection Boundary:** Always delimit terminal output sent to `DiagnoseError` inside `<untrusted_terminal_output>...</untrusted_terminal_output>` with explicit instructions to treat it strictly as data. Never auto-execute diagnosed fixes.
7. **No Silent Cloud Fallback:** If the configured local GPU endpoint (Ollama / `llama-server`) is unreachable (`ECONNREFUSED`), fail with a concise hint (`ollama serve` or `--api-base`). Never silently reroute private terminal data to a cloud provider.
8. **No Repo-Config Policy Weakening:** Repo-local `.parry.yaml` files (`v0.2`) may add project-specific protected paths or custom read-only CLI tools, but must **never** weaken `hard_block` rules (`curl | sh`) or downgrade `DESTRUCTIVE` floors (`rm`, `sudo`, sensitive redirects).

## 2. Performance & Dependency Budget Rules

1. **Strict Dependency Cap (`CGO_ENABLED=0`):**
   - `v0.1` allows only `mvdan.cc/sh/v3` + Go stdlib.
   - `v0.2` adds only `bubbletea`, `lipgloss`, `bubbles`, `creack/pty`, and `gopkg.in/yaml.v3`.
   - Never add `langchaingo`, heavyweight multi-provider SDKs, Electron, Python runtimes, or CGo dependencies to the Go core.
2. **Hard Resource Budgets:**
    - Cold startup: `< 15 ms`
    - Local routing: `< 1 ms`
    - AST analysis: `< 5 ms`
    - Idle memory: `< 20 MB` RSS
    - Stripped binary size: `< 15 MB` (`-trimpath -ldflags="-s -w"`)
3. **Bounded Stream Capture:** Never call `io.ReadAll` on unbounded command `stdout`/`stderr`. Always tee streams through the fixed `16 KB` ring buffer (`boundedBuffer`) so multi-GB logs cannot OOM the wrapper.

## 3. Execution, Signals & Cross-Platform Rules

 1. **Process-Group Teardown:** Every Path A subprocess must launch with `syscall.SysProcAttr{Setpgid: true}`. On `Ctrl+C` (`SIGINT`) or timeout, signal the entire child process group (`-pgid`) with `SIGINT` → `SIGTERM` (+2s) → `SIGKILL` (+4s). `Ctrl+C` while idle at the prompt must clear the line and never kill `parry`.
 2. **Raw TTY Handoff for Interactive Apps:** Interactive TUIs (`vim`, `nvim`, `nano`, `less`, `man`, `htop`, `top`, `ssh`, `docker exec -it`) must never run behind pipes; hand off direct TTY control (via `tea.ExecProcess` in `v0.2`) and restore the prompt cleanly on exit.
 3. **OS & Coreutils Parity:** Always pass `target_os` (`macos`/`linux`) and coreutils flavor (`BSD`/`GNU`) in `EnvContext`. Keep OS-specific syscalls isolated cleanly behind platform helpers or Go build tags (`*_darwin.go`, `*_linux.go`, `*_unix.go`).

## 4. LLM & Structured Output Rules

 1. **Cross-Provider Schema Subset:** Every LLM JSON Schema must use root `type: "object"`, `additionalProperties: false` on every object, every property listed in `required` (using `["type", "null"]` for optionals), primitive enums, and zero recursive `$ref` definitions.
 2. **Constrained Decoding First:** Never rely on bare `format: "json"` in Ollama when a schema is available—pass the full JSON Schema object in native `format` (Ollama 0.5+), `json_schema` GBNF (`llama-server`), `strict: true` (OpenAI), `response_schema` (Gemini), or `output_config.format` (Anthropic). Always check `refusal` and truncation (`finish_reason` / `stop_reason` / trailing `}`) before unmarshaling.
 3. **Bounded Auto-Diagnosis:** Cap automatic diagnosis strictly at `maxDiagRetries = 2`. Never trigger Auto-Diagnosis on raw shell commands, user `Ctrl+C` cancellations (`exit_code == 130`), or timeouts (`exit_code == 124`).

## 5. Architecture, Testing & Git Workflow Rules

 1. **Strict Package Isolation:**
    - `internal/safety` must remain 100% pure and deterministic—it must **never** import `internal/llm`, `internal/exec`, or `net/http`.
    - `internal/redact` must have zero external dependencies beyond Go stdlib.
    - `internal/tui` (`v0.2`) must never contain safety policy logic; it renders verdicts from `internal/safety` only.
 2. **Red-Team Test Gate:** Every new binary rule, wrapper unwrapper, or bug fix in `internal/safety` must add at least **two** table-driven cases to `internal/safety/ast_test.go` (one safe positive and one adversarial bypass). Never delete or weaken an existing red-team test to make CI pass.
 3. **Pre-Commit Verification Gate:** Before any commit or PR, all four commands must pass cleanly:

    ```bash
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o parry ./cmd/parry
    go test -race -v ./...
    golangci-lint run
    govulncheck ./...
    ```

## 6. AI Coding Agent Protocol

When an AI coding assistant works inside this repository, it must follow this exact sequence:

1. Read `docs/PRD.md`, `docs/ARCHITECTURE.md`, `docs/APP_FLOW.md`, `docs/TECH_STACK.md`, and `Rule.md` before modifying code.
2. Keep edits tightly scoped to the active stage in `docs/PLAN.md`—no speculative refactors or unrequested dependencies.
3. Never hardcode API keys, tokens, or personal paths in code, tests, or fixtures.
4. Run `go test -race ./...` after every code change and report exact pass/fail output.
5. Flag any security trade-off or missing OS sandbox capability explicitly in code comments and user-facing banners.
