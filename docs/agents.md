# Agent guardrails

Build from this checkout and put the resulting `parry` on the client's trusted PATH.
Both entry points run locally without a model or `parryd`. The v0.2.0 release predates them.

## Shell hooks

```sh
parry check 'git status --short'
parry check --read-only --cmd 'touch report'
printf '%s\n' '{"command":"ls -la"}' | parry check --strict
printf '%s\n' 'pwd' | parry check
```

Pass one complete command. Check the exit status before allowing the exact same
command. Only **0** permits execution. **3** means ask for approval and **2**
means deny. Treat any other failure as deny. JSON includes `decision`, `risk_tier`,
`reason`, `hazards`, `flags` and `flag_breakdown`. The hook never runs the command.

User and repository policy apply. Writes and unknown commands normally ask,
as do network clients. Hard blocks always deny. `--read-only` denies every
non-`READ_ONLY` tier and `--strict` turns every ask into deny. Decisions go to
`~/.parry/audit.jsonl` after redaction. Invalid input, invalid user configuration
or an unavailable audit log fail closed. Input is limited to 64 KiB.

## Claude Code

Merge this into `~/.claude/settings.json` for [Bash PreToolUse hooks](https://code.claude.com/docs/en/hooks#pretooluse).

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "Bash",
      "hooks": [{"type": "command", "command": "parry check --claude || exit 2"}]
    }]
  }
}
```

The ordinary checker accepts the Bash hook payload on stdin as well.
`--claude` uses the hook's `cwd` and `tool_input.command` and emits
`hookSpecificOutput` on exit 0. It sends `ask` or `deny` explicitly and leaves
native Claude permissions in place for safe commands. The shell fallback blocks
on invocation failure.

## MCP clients

Merge this into a client that uses `mcpServers` and restart it.

```json
{
  "mcpServers": {
    "parry": {"command": "parry", "args": ["mcp"]}
  }
}
```

The [stdio server](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
accepts newline-delimited JSON-RPC 2.0, up to 64 KiB per frame. After
`initialize` and `notifications/initialized`, call a tool with
`{"command":"ls -la"}`. The server uses its launch directory for policy and reads.

- `parry_analyze` returns a deterministic assessment without running the command.
- `parry_explain` adds operator meanings and probes trusted local binaries with
  `--help` inside the sandbox. Unsupported flags are marked `[unverified]`.
- `parry_run_readonly` accepts a conservative subset of static local reads such
  as `pwd`, `ls -la` or `head README.md | wc -l`. It rejects writes, redirects,
  network tools, wrappers, custom binaries and programs with execution hooks
  such as Git. A successful OS sandbox probe is mandatory. No AST-only fallback.

Only connect trusted clients. The read-only filesystem includes files outside
the project. Output is untrusted, with known secrets scrubbed and a combined
16 KiB limit across stdout and stderr. Redaction cannot recognize every secret.
