# parryd Unix socket API

The Linux and macOS release archives include the optional foreground daemon.
On Linux, WSL2 Ubuntu or macOS, run `./parryd` from the extracted archive.
To build and start the daemon from source, use the following commands.

```sh
make daemon
./parryd
```

The daemon starts sessions in its launch directory. It uses the same user configuration and `PARRY_*` provider overrides as the CLI, with local Ollama by default and no fallback to cloud. The default execution timeout is 30 seconds. Use the user config's `timeout` to change it. The daemon ignores PTY and auto-read preferences. The `read_only: true` setting also locks out switching to `rw`.

## Trust and lifecycle

- The only listener is `~/.parry/parryd.sock` (0600) under an owned directory (0700). The daemon checks peer effective UID using Linux `SO_PEERCRED` or Darwin `LOCAL_PEERCRED`. An active listener, foreign socket, symlink or ordinary file prevents startup. The daemon can recover a stale owned socket after a refused connection.
- **Trust clients like a shell running as your user.** A same-UID process can submit confirmations. The daemon cannot verify a physical keystroke. Never forward this socket to a browser, container, network service or untrusted process. Display the exact command, directory, sandbox status and verdict in a trusted UI before asking for consent. Treat model and terminal text as untrusted data.
- Every connection has its own mode, cwd, five-entry history, pending review, target list and diagnosis budget. Keep the connection open for an entire interaction. Disconnect cancels active work, including silent children. SIGINT or SIGTERM shuts down the daemon, waits for child teardown and removes its socket.
- Sessions start in `ro`. Kernel sandbox failure blocks read-only execution and discovery. The filesystem sandbox leaves network and local sockets reachable. Explicit `rw` runs ordinary commands with the daemon user's privileges. Interactive applications and PTYs require the CLI.
- The daemon writes redacted audit entries to `~/.parry/audit.jsonl` (0600). Every launch requires a synced intent first. The server reloads policy at review and launch. Repository rules can add protected paths. Repository tool declarations cannot relax confirmation. Failed policy loads or invalid repository settings refuse review. See [approval and audit limits](guard.md). Clients cannot provide a verdict, provider, executable path override, credentials or a working-directory override.

## Wire format

Send one UTF-8 JSON-RPC 2.0 request per line, terminated by LF. Use named parameters and a unique string or integer ID. A valid notification without an ID is ignored, including for mutations. A batch can include up to 16 requests processed in order. Within a connection only one request runs at a time. Wait for the final response before issuing dependent requests.

The server allows 32 concurrent clients. A frame over 64 KiB including LF, an unterminated frame at EOF, an overfull queue (eight waiting frames) or a blocked write exceeding five seconds closes the connection. Do not half-close the write side while waiting for results.

| Method | Params | Result |
| --- | --- | --- |
| `session.route` | `{"input":"? list files"}` | Local `kind` (ai, shell, builtin, explain), scrubbed payload, cwd and mode. Routing has no side effects. |
| `session.set_mode` | `{"mode":"ro"}`, `rw` or `plan` | Mode, cwd, sandbox name and availability. A successful call clears outstanding approvals, selections and diagnoses. Plan mode issues no execution approvals. |
| `planner.plan` | `{"prompt":"show the current directory"}` | Structured `plan` and a `review` for its concrete command or discovery. Clarification returns only the plan. |
| `safety.analyze` | `{"command":"pwd"}` or `{"targets":["123456abcdef"]}` | A review containing the exact command, cwd, mode, sandbox details and deterministic verdict. A refusal includes a reason and no approval ID. |
| `exec.run` | `command`, `approval_id`, `confirmation` | Stream notifications followed by `exit_code`, `cwd`, `timed_out`, `canceled`, `can_diagnose` and optional discovery targets. |
| `diagnose.error` | `{}` | Diagnosis of the last eligible failed AI command on this connection. A new, actionable fix carries its own review. No client-supplied output or automatic fixes. |

## Review and execute

For a raw command, send the following request.

```json
{"jsonrpc":"2.0","id":1,"method":"safety.analyze","params":{"command":"pwd"}}
```

Display the returned review. If it has an `approval_id`, ask for confirmation. Ordinary reads and bounded low-impact mutations require `yes`. Destructive, unknown and elevated reviews require the literal `CONFIRM`. An AST policy of `auto_allow` still requires consent over RPC. Never copy the response's `confirmation` field as proof of consent. After approval use the actual ID on the **same connection**.

```json
{"jsonrpc":"2.0","id":2,"method":"exec.run","params":{"command":"pwd","approval_id":"<approval_id from review>","confirmation":"yes"}}
```

Mutation reviews can include an `impact` object with `status`, nullable `count`,
scrubbed `items` and an optional `reason` or local `dry_run_hint`. Display
untrusted names as escaped data. Follow the returned verdict and required
confirmation even if the list is partial. Plan mode never grants approval.
See [blast-radius preview](guard.md#blast-radius-preview).

A review lasts 60 seconds and is single-use. New reviews supersede earlier ones. Changes to command, mode, directory, sandbox requirements or safety classification invalidate approval. An unsuccessful attempt can consume it. To cancel, disconnect or request a new review. Do not retry a disconnected write blindly, as it may already have run.

Example server messages for a successful run follow.

```json
{"jsonrpc":"2.0","method":"exec.stdout","params":{"id":2,"data":"/work\n"}}
{"jsonrpc":"2.0","id":2,"result":{"exit_code":0,"cwd":"/work","timed_out":false,"canceled":false,"can_diagnose":false}}
```

`exec.stdout` and `exec.stderr` carry the originating request ID in `params.id`. Streams are scrubbed text, with no ordering guarantee between streams. A notification can contain multiple lines. An unfinished line flushes on completion. Lines over 16 KiB are replaced with a notice to bound buffering and avoid exposing split secrets. The runner retains separate 16 KiB tails for diagnostics.

## Multi-step flows

For two-phase Docker stops, review and approve the sandboxed `docker stats` preview returned by `planner.plan`. Discovery suppresses raw streams and rejects incomplete or ambiguous output. Select targets within 60 seconds. The successful run returns rows with `id`, `row` and `over` fields. Send only selected IDs to `safety.analyze` via `targets`. Parry validates membership, rejects duplicates, shell-quotes IDs, assembles the stop command and returns a fresh review. No mutation is implicit. Unsupported templates and malformed or truncated previews cannot advance.

For errors, call `diagnose.error` only when `can_diagnose` is true. The daemon uses the captured, scrubbed failure and the existing untrusted-output prompt boundary. It allows at most two diagnosis attempts, each following a separate failed execution. Raw commands, discovery, cancellations, exit 130 and timeout 124 are ineligible. Repeated fixes receive no approval.

## Errors

Malformed JSON returns `-32700`. Invalid requests, unknown methods and invalid parameters return `-32600`, `-32601` and `-32602`. Execution refusal uses `-32001`, policy loading failure `-32002`, provider failure `-32003`, no eligible diagnosis `-32004` and invalid discovery output `-32005`. A child process exiting nonzero is a normal execution result.
