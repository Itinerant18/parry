# Guarded mode

Run `parry --guard --local-only` from a terminal, including inside an existing
SSH session. Only the CLI binary is needed. The default model endpoint is local
Ollama unless your configuration selects another provider. The shell can run
raw commands without a model running. Use `!pwd` to force shell routing.

| Action | Behavior with `--guard` |
| --- | --- |
| Start or `:ro` | Read-only. Without a working OS sandbox, command execution in this mode is refused. `:plan` remains available. |
| `:rw` | Requires an interactive terminal. Raw writes require explicit consent. Destructive or unrecognized commands require `CONFIRM`. Hard blocks still apply. |
| Read-only actions | Local typed reads can run immediately. Recognized network clients ask. AI reads ask unless eligible for sandboxed `--auto-read`. The normal sandbox permits network access. |
| `:plan` | Show a proposal and policy decision without running the proposed command. Planning can contact the configured model. |
| Two-phase Docker stop | Approve the supported discovery command, select targets and review the final command. Post-run verification asks separately. |
| AI failure | Local diagnoses do not send data. Before model diagnosis, view the scrubbed output with `v` or decline with Enter. A fix always needs a fresh review. Two attempts maximum. Commands that already failed in that chain are skipped. |

## What leaves the process

```bash
parry --guard --local-only preview-context "list recent changes"
```

Place flags before `preview-context`. This prints the actual planner request
body for a fresh session, without credentials or a network request. Guarded CLI
requests omit command history and leave the working directory empty. OS, shell,
coreutils flavor, session mode and selected tool availability remain in context.
The model request body is capped at 1 MiB. Redaction is pattern-based. Inspect
the preview before sharing it and avoid putting secrets in prompts.

`--local-only` or `local_only: true` in the trusted user configuration requires
a loopback model endpoint. Parry pins `localhost` to `127.0.0.1`, skips HTTP
proxies and refuses redirects. Use `[::1]` for IPv6. A local server may forward
requests. Child commands have separate network access. The user setting also
applies to `parryd`. The guarded CLI's context limits and diagnosis prompt apply
only to the CLI. RPC clients explicitly request diagnosis.

## What a review covers

A review is single-use and expires after 60 seconds. It binds the exact command,
mode, working directory, effective user, environment fingerprint, effective
policy and verdict. The environment fingerprint stays in memory. Invalid
repository policy refuses guarded launches. Project policy can add protected
paths but cannot lower a confirmation requirement. The model and its endpoint
remain fixed for the session.

Parry checks filesystem metadata for the shell, literal command names,
redirections and literal operand candidates for `rm`, `rmdir`, `mkdir`, `mv`,
`cp`, `touch`, `cat`, `unlink`, `truncate`, `chmod`, `chown` and `ln`.
The guarded write prompt lists up to eight candidates. The snapshot is limited
to 128 distinct entries including executables. An unverifiable snapshot refuses
execution. Some option values can look like paths. Globs, expansions, aliases,
nested tools, recursive contents and remote state can change the actual impact.
Metadata checks cannot prevent a race between the final check and execution.
Persistent PTYs are disabled in guarded mode.

## Check the audit trail

```bash
parry audit verify
parry audit verify "$SAVED_CHECKPOINT"
```

Keep the printed checkpoint hash separately from `~/.parry/audit.jsonl`.
The second command checks that the saved hash still occurs in the verified
chain. Verification reports legacy records separately. Those older records
lack individual integrity guarantees. A writer with access to the log can
rewrite an unanchored chain. A saved checkpoint cannot reveal the loss of
later records unless a newer checkpoint was also saved.

Guarded commands, MCP launches and daemon launches require a synced intent
record before execution. Ordinary CLI writes also require this record. An
intent alone does not establish that the command ran. Match it to an outcome
by `approval_id`. Appending checks the tail on mandatory writes. Run the
verification command to check the entire linked history. Outcomes are
best-effort if storage fails after execution.
