# Security policy

Parry checks commands before launching them. **In ordinary read/write mode,
commands you type can run without a confirmation prompt.** Start with
[`parry --guard`](docs/guard.md) to require review of writes you type yourself.

## Reporting a vulnerability

**Keep vulnerability details private.** Report a bypass of the safety checks,
an approval that works twice, unexpected command execution or a possible
secret leak even if you cannot reproduce it consistently.

1. Check the repository’s [Security page](https://github.com/Itinerant18/parry/security)
   for **Report a vulnerability**. If available, use [GitHub’s private form](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately).
2. If the form is unavailable, you can [request a private contact in a public issue](https://github.com/Itinerant18/parry/issues/new?title=Private%20security%20contact&body=How%20can%20I%20contact%20the%20maintainers%20privately%3F).
   **Ask only for contact information.** Wait for a private channel before
   sharing any details.
3. In the private report, include `parry --version`, OS, shell, session mode,
   sandbox status and the smallest safe reproduction. Describe the expected
   verdict, what happened and the impact. Replace real keys, tokens, private
   paths and personal data with synthetic values. Omit raw audit logs.

We aim to acknowledge reports within **3 business days** and ship a fix or
document a mitigation within **30 days**. We treat safety bypasses as security
bugs and include [red-team regression tests](CONTRIBUTING.md#red-team-test-rules)
with fixes.

## Supported versions

| Version | Supported |
| :--- | :--- |
| [`v0.7.1`](https://github.com/Itinerant18/parry/releases/tag/v0.7.1) | Current release |
| `v0.4.0` | Yes |
| `v0.2.x` | Yes |
| `< v0.2` | No (please upgrade) |

Use the [latest release](https://github.com/Itinerant18/parry/releases/latest)
when reproducing an issue if you can do so safely. The [installers](README.md#download)
verify the downloaded archive against the release’s SHA-256 checksums.

## What runs and when

| Session | What Parry allows |
| --- | --- |
| Ordinary `RW` | Typed commands run directly unless hard-blocked. AI proposals classified as mutations require approval. |
| Ordinary `:ro` | Static policy blocks commands it cannot classify as read-only. If the sandbox probe fails, only static checks remain. |
| `--guard` | Starts read-only and refuses execution in that mode without a working kernel sandbox. After `:rw`, writes and recognized network clients require approval. |
| `--auto-read` | Only eligible read-only AI proposals can run automatically, and only inside a verified sandbox. Recognized network clients still require review. |
| `:plan` | Shows the proposal without launching it. Planning may contact the configured provider. |
| [Machine mode](docs/GETTING_STARTED.md#machine-mode) | Never reads approvals from stdin. Only eligible sandboxed reads can run with `--auto-read`. |

To inspect a command locally without a model request or an execution approval,
use `parry preview 'touch report.txt'`. [Impact previews](docs/guard.md#blast-radius-preview)
estimate direct targets. They cannot predict every recursive or remote effect.

## Guarantees

- **Local policy decides.** Parry checks raw commands, model proposals, discovery,
  selected targets, fixes and rollbacks independently of model risk hints.
  It uses a shell syntax tree and additional native Windows checks. Unknown
  commands and ambiguous syntax are ineligible for automatic reads. When
  approval is required, destructive and escalated commands need `CONFIRM`.
- **Hard blocks cannot be approved.** Recognized download-and-execute pipelines
  such as `curl … | sh` and `irm … | iex` are refused. Parry validates and quotes
  discovered targets, then checks the assembled command again.
- **Approvals are single-use.** Reviews expire after 60 seconds. Parry rechecks
  the command, working directory, mode, effective policy and verdict before
  launch. A failed validation consumes the approval. See [what a review covers](docs/guard.md#what-a-review-covers).
- **Project settings have limited authority.** A [project file](docs/GETTING_STARTED.md#project-file)
  can add protected paths and declare tools. A declaration can lower an ordinary
  proposal’s confirmation from `CONFIRM` to `[y/N]`. It cannot grant read-only
  access, enable automatic execution or choose a provider. Guarded mode ignores
  that reduction in confirmation.

## Threat model

Treat model output, terminal output, repositories and tool arguments as
untrusted. Parry assumes you trust the operating system, shell, executable
search path, user configuration and terminal. It controls only the commands
launched through its own checks.

### Platform limits

| Platform | Read-only enforcement |
| --- | --- |
| Linux and WSL2 | Bubblewrap (`bwrap`) when the startup probe succeeds |
| macOS | `sandbox-exec` when the startup probe succeeds |
| Native Windows | Static checks only. Guarded read-only execution, automatic reads and sandboxed discovery are unavailable. |

**Read-only commands can still read secrets.** The filesystem sandbox permits
network access and local sockets. Files outside the project may be readable.
Approved writes run with your account’s privileges. For sandboxed execution on
Windows, use [Ubuntu in WSL2](docs/GETTING_STARTED.md#ubuntu-in-wsl2).

### Model requests and credentials

- Choose **0** in [`:setup`](docs/GETTING_STARTED.md#ai-provider-setup) for No-AI
  mode. Parry never silently switches from an unavailable local model to a cloud provider.
- `--local-only` restricts Parry’s model requests to loopback, bypasses proxies
  and refuses redirects. A local server can forward requests. Child commands
  retain their own network access.
- Ordinary planning can include the working directory and command history.
  Failed AI commands can send scrubbed output for diagnosis. Guarded CLI
  sessions omit that history and directory and ask before sending failure
  output. Parry labels terminal output as untrusted and never runs a suggested
  fix automatically. [Inspect the request context](docs/guard.md#what-leaves-the-process).
- Parry scrubs recognized secrets from prompts, diagnostic output and audit
  records. Redaction can miss secrets. Keep keys out of commands and prompts.
  Use the masked setup prompt or the provider’s environment variable. Preset
  keys are tied to the provider’s HTTPS endpoint.
- Saved keys are plaintext in a separate [credentials file](docs/GETTING_STARTED.md#user-file).
  Unix uses a private `0700` directory and `0600` file. Windows checks ownership
  and restricts access using the account’s permissions.

### Agent hooks, MCP and the daemon

[`parry check`](docs/agents.md#shell-hooks) classifies a command without running
it. A hook should allow only exit code `0` for the exact command checked.
The [MCP server](docs/agents.md#mcp-clients) permits a limited set of sandboxed
reads. Only connect clients you trust with the returned data.

The optional [`parryd` daemon](docs/parryd.md#trust-and-lifecycle) runs on
Linux and macOS. **Any process running as the same user can submit confirmations**
on its private Unix socket. Never forward the socket to an untrusted client.
Set `read_only: true` in the user configuration to prevent RPC clients from
switching to write mode.

## Audit trail

Guarded commands, MCP launches, daemon launches and ordinary CLI commands
classified above `READ_ONLY` require a synced audit record before execution.
If Parry cannot write the required record, it refuses the launch. A recorded
intent alone does not prove the command ran.

Run `parry audit verify` to check `~/.parry/audit.jsonl` on Unix or
`%USERPROFILE%\.parry\audit.jsonl` on Windows. Keep the reported checkpoint
separate from the log to detect rollback through that point. Someone who can
rewrite the file can also replace an unanchored chain. See
[audit verification and limits](docs/guard.md#check-the-audit-trail).

## Known limitations

- Static analysis cannot predict every alias, function, program option or
  shell expansion. In ordinary `RW` sessions, a persistent PowerShell worker
  on Windows or an optional Unix `--pty` session can retain state between
  typed commands. AI proposals and guarded commands use fresh processes.
- Files can change between the final metadata check and launch. Review the
  exact command and targets before granting consent.
- Processes already running with your account’s privileges can act outside
  Parry. See the [guarded threat model](docs/guard.md#threat-model) for examples
  and remaining risks.
