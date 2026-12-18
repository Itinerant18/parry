# parry

**macOS & Linux**

```sh
curl -fsSL https://raw.githubusercontent.com/Itinerant18/parry/master/install.sh | sh
```

**Windows (PowerShell 5.1 or 7+)**

```powershell
Invoke-RestMethod https://raw.githubusercontent.com/Itinerant18/parry/master/install.ps1 | Invoke-Expression
```

Run the command for your system in a regular terminal. Both installers verify
the latest release against `checksums.txt` (SHA-256) and install for your user
on amd64 or arm64. No admin rights, Node, Go or Python required.
[Review the scripts or pin a version](docs/GETTING_STARTED.md#install).

Run familiar shell commands and ask for help in plain English at the same prompt.

Inspect a proposed command, its flags and its likely targets before approving it.

**Start with `parry init` or type `:setup` inside Parry.** Choose a cloud API,
local Ollama, or **0** for shell commands, safety checks and `??` explanations
offline. You can also start typing commands immediately. No Ollama installation
or model download is required.

## v0.4.0 measurements

Linux amd64 on WSL2 Ubuntu 24.04, Intel Core i5-13450HX. The CLI and daemon
ship together in each archive. The CLI runs on its own.

| Metric | Measured result |
| --- | --- |
| Stripped Linux executables | `parry` 8,573,090 bytes · `parryd` 7,577,762 bytes |
| Process start to first prompt, median of 30 | 5.990 ms ordinary · 5.203 ms guarded |
| Idle CLI RSS, median of 30 | 9.445 MiB ordinary · 9.422 MiB guarded |
| Bash AST analysis | 1.880 µs for `ls -la` · 5.706 µs for a six-stage pipeline |
| Routing with a warm `$PATH` index | 83.04 ns for `ls -la` |
| Go race suite and offline evaluation | 181 top-level passes · 25/25 prompts |
| Policy corpus | 350 commands · 0/178 false allows · 14/172 false denials |
| AST fuzzing | 298,633 executions in one 30-second run, passed |

[Measurement methods and reproduction](docs/GETTING_STARTED.md#reproduce-the-benchmarks)
cover the published binary and the matching Go code at `0e399e4`.
Startup uses piped input with OS caches intact. It excludes model loading.

## Install

For manual installation, [download the latest release and its SHA-256 checksums](https://github.com/Itinerant18/parry/releases/latest) or follow the guide for your system.

| Platform | Start here |
| --- | --- |
| macOS, Apple Silicon or Intel | [Verify and install the archive](docs/GETTING_STARTED.md#macos) or use [Go](docs/GETTING_STARTED.md#install-with-go). Parry probes the built-in `sandbox-exec`. |
| Linux, amd64 or arm64 | [Install the archive and Bubblewrap](docs/GETTING_STARTED.md#linux) or use [Go](docs/GETTING_STARTED.md#install-with-go). |
| Windows 10 or 11, x64 or ARM64 | [Download the native CLI](docs/GETTING_STARTED.md#native-windows) or [use Ubuntu in WSL2](docs/GETTING_STARTED.md#ubuntu-in-wsl2). |

After [installation](docs/GETTING_STARTED.md#install), try a local preview. The quoted command does not run.

```sh
parry preview --json 'touch report.txt'
```

### Windows Terminal desktop setup

The one-line installer offers a **parry (native)** profile with the Concept B
icon. Restart Windows Terminal to see it. To build from a checkout instead,
use PowerShell with Go 1.25 or newer.

```powershell
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags="-s -w" -o parry.exe ./cmd/parry
.\parry.exe init
.\parry.exe
```

Run `parry.exe` directly in CMD or PowerShell. For a Windows Terminal profile,
run `.\contrib\windows-terminal\install.ps1 -Native -Executable .\parry.exe`.
Omit both arguments for the existing WSL2 profile. [See the setup guide](docs/GETTING_STARTED.md#windows-terminal-desktop-setup).

### Open a folder in parry

`parry --dir <folder>` starts in that folder, and the tab or window title shows
`parry — <folder>` and follows `cd`. Per-user, no admin rights:

- **Windows:** After the one-line install, type `parry` in any File Explorer address bar and press Enter. For a manual build or the **Open in Parry** context menu, see [the Windows instructions](docs/GETTING_STARTED.md#open-a-folder-in-parry).
- **macOS:** `sh contrib/macos/install-macos.sh` adds a Finder Quick Action.
- **Linux:** `sh contrib/linux/install-linux.sh` adds a launcher and icon; `--file-manager` adds Nautilus and Dolphin right-click entries.

Native Windows uses PowerShell with a CMD fallback. The AST gate enforces
`:ro`. Windows has no kernel read-only sandbox, so `--auto-read` stays off
and guarded read-only execution is blocked. Use WSL2 for sandboxed execution,
persistent `--pty` sessions or the Unix daemon.

## AI provider setup

From your regular shell, run

```sh
parry init
parry --guard
```

The [setup menu](docs/GETTING_STARTED.md#ai-provider-setup) offers Gemini, OpenRouter,
OpenAI, Claude, DeepSeek, Qwen, NVIDIA NIM, Kimi and local Ollama. Paste a key
at the masked prompt or press Enter to use an exported one. Parry tests the
connection with one sample request. Pasted keys go in a separate private
`credentials` file (`0600`). A failed local request stays local.

## First two minutes

Type these lines **inside Parry**, one at a time. The last one needs a model.

```text
! pwd
?? ls -la
:plan
? show the five largest files here
```

`:ro` resumes read-only execution. `:rw` enables writes. `:quit` exits.
In ordinary `parry` sessions, raw shell commands run directly in read/write mode
unless blocked. **Use `parry --guard` to require approval for raw writes.**
See the [prompt, keys and safety tiers](docs/GETTING_STARTED.md#first-two-minutes)
and [guard limits](docs/guard.md).

## Configuration

[User settings and project policy](docs/GETTING_STARTED.md#configuration)
cover `~/.config/parry/config.yaml`, `.parry.yaml`, credentials and CLI overrides.

## Automation and external clients

- [Machine mode and exit codes](docs/GETTING_STARTED.md#machine-mode) for scripts.
- [`parry check` and `parry mcp`](docs/agents.md) for agent hooks and MCP clients.
- [`parryd`](docs/parryd.md) for trusted external clients that need a persistent
  session over a local JSON-RPC socket on Linux or macOS.

Both binaries are written in Go. The CLI, hooks and MCP server run independently
of the optional daemon.

## Troubleshooting

[Fix model, sandbox and Windows issues or inspect the audit log](docs/GETTING_STARTED.md#troubleshooting).
See [security](SECURITY.md), [contributing](CONTRIBUTING.md) and the [MIT license](LICENSE).
