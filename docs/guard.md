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
| AI failure | Local diagnoses do not send data. Before model diagnosis, review the quoted, scrubbed user message. Enter declines. A fix always needs a fresh review. Two attempts maximum. Repeated normalized commands in that chain are skipped. |

## Blast-radius preview

```bash
parry preview 'rm -- *.log'
parry preview --json 'cp report.txt archive/'
parry preview 'git clean -fd'
```

Quote the entire command so the caller's shell passes it intact. Preview uses
guarded read/write rules and reads metadata and bounded directory listings.
It runs no child command, makes no model request, writes no audit entry and
issues no approval. A live review always takes a fresh snapshot. In the shell,
use `:plan` and `!` to inspect raw input without asking the model.

| Status | Meaning |
| --- | --- |
| `bounded` | `count` is the number of distinct direct target names in the estimate. A removal glob with no matches can return `0`. A named missing file still counts as an operand. |
| `unknown` | `count` is `null`. Visible paths can be partial. Examples include recursive operations, unsupported flags, compound shell syntax and dynamic operands. |
| `unavailable` | Required checks failed, for example due to a scan limit, malformed syntax or a wildcard match that could be interpreted as an option. Guarded execution is refused. |

The JSON response includes `risk_tier`, `approval_policy`, `impact` and
`executed: false`. A successful preview exits 0 even when approval would be
required. Usage errors exit 2. A hard block or unavailable preview exits 3.
Always check the policy. The preview cannot authorize a later launch.

The display shows up to eight scrubbed names. Guarded mutations with more
than eight direct targets or unknown scope require `CONFIRM`. Existing
destructive and unknown-command confirmation rules still apply. A failed
display cancels the guarded CLI review. Ordinary interactive shell passthrough
keeps its existing approval rules.

| Supported form | Direct effects and limits |
| --- | --- |
| Simple `rm`, `unlink`, `rmdir`, `touch`, `mkdir`, `chmod` and `chown` | Show paths and entry types. Permission modes and owner names are excluded. Recursive contents and `mkdir -p` parent creation are unknown. |
| Simple `cp` and `mv` | Count writes at destinations, including a derived filename inside an existing directory. A move includes its source. The derived path is rechecked before launch. |
| Simple file output redirection | Distinguish append and overwrite for selected producers including `echo`, `printf` and `cat`. The estimate describes direct targets only. |
| `docker stop/start/restart/rm/kill` and `kill` | Count explicit container identifiers or positive PIDs. Liveness, PID reuse, remote identity, daemon configuration and indirect service effects remain unverified. |
| `git clean -f`, `-df` or `-fd` | Show a fixed local dry-run hint without invoking Git. The affected count stays unknown. Model-supplied dry-run commands are omitted. |

The estimate is a bounded list of candidate names. Aliases, hard links,
filesystem changes, shell options, application configuration and hidden
side effects can change what happens. No target file contents are read or hashed.
Neither a count of zero nor a dry-run hint relaxes the safety decision.

### Docker discovery

Guarded discovery captures output before rendering rows. The fixed stats
format must validate in full. Duplicate or ambiguous ID prefixes, malformed
names or memory units, control characters, stderr, truncation and more than
128 rows prevent selection. Select within 60 seconds, then review the exact
assembled command under its own 60-second deadline. Invalid or duplicate
picker selections are rejected. Post-run verification reports malformed
output as inconclusive. A successful empty listing means the selected IDs
are no longer listed. It cannot establish the cause of their disappearance.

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
`cp`, `touch`, `cat`, `unlink`, `truncate`, `chmod`, `chown`, `ln` and `ls`.
The guarded write prompt lists up to eight candidates. The snapshot is limited
to 128 distinct entries including executables. An unverifiable snapshot refuses
execution. Some option values can look like paths. For simple unquoted `*` and `?`
patterns in the last path component, Parry compares the sorted matching names
and rechecks the matching entries. It refuses unsupported patterns such as
recursive `**` or a wildcard directory component, more than 16 patterns, or a
scan exceeding 8,192 directory entries per pattern. Quoted wildcards stay
literal. The checks assume ordinary shell glob settings.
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

## Threat model

The assets are the user's execution authority, private terminal data and
local review history. Treat model responses, project files, shell output and
tool arguments as untrusted. Assume a trusted OS, Parry binary, user config,
shell, executable search path and interactive terminal. A process already
running with the user's authority can bypass Parry. This wrapper governs
launches routed through its own gate.

| Threat | Guarded behavior | Residual risk |
| --- | --- | --- |
| Prompt injection or a misleading model verdict | The local Bash classifier decides. A fix needs a new review. Unsupported commands cannot receive automatic AI approval. | Human approval can authorize a harmful proposal. The classifier cannot model every flag, shell dialect, alias, substitution or program behavior. |
| Replayed approval or changed execution context | Atomic consumption, 60-second deadline, exact command, mode, effective policy digest, directory identity, user and in-memory environment comparison. Invalidating a review burns it. | The environment fingerprint covers all inherited entries and may invalidate unrelated changes. The final check and OS launch are separate operations. |
| Replaced executable, target or symlink | Recheck sampled identities, modes and non-directory size and modification time. Compare literal candidates and supported glob membership, including an initially empty set. | Metadata can miss same-inode edits with restored timestamps. Nested programs, directory contents, unrecognized file arguments, dynamic paths and remote resources have no exhaustive identity guarantee. |
| Unauthorized writes or data disclosure | Guarded read-only commands require a working OS sandbox. Guarded writes require interactive read/write mode and approval. Recognized network tools ask. | A filesystem sandbox permits network activity. Read access can expose secrets. Approved read/write commands run with user privileges. Ordinary CLI raw mode has different rules. |
| Output containing credentials or terminal controls | The guarded CLI shows the exact scrubbed diagnosis user message as reversible Go-quoted bytes before sending it. Enter, EOF and noninteractive input decline. | Pattern-based scrubbing can miss secrets. The message omits HTTP headers, provider framing and the fixed system prompt. Local servers may relay data. `--local-only` covers Parry model connections only. |
| Repeated model fixes | Both CLI and daemon compare Bash syntax after normalizing comments, separators, whitespace and simple static quoting. Exact launch strings remain authoritative. | The comparison does not prove semantic equality across programs or shell expansions. Parse failures use trimmed text. Two diagnosis attempts remain the hard limit. |
| Log edit, deletion or rollback | Linked records detect inconsistent edits and ordering. Preserve a trusted checkpoint outside the audit directory to detect rollback through that point. | No signing key or independent witness. Complete suffix removal leaves a valid prefix. Later events beyond the last checkpoint and legacy lines lack rollback protection. |

See [verification and measurements](eval.md) for the corpus, negative tests,
benchmark samples and scope of the evidence.
