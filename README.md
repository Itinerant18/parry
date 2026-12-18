<p align="center">
  ![Uploading clean_Gemini_Generated_Image_d7f2931244e47ea0.png…]()

  <img src="contrib/windows-terminal/parry.svg" width="88" alt="parry icon">
</p>

<h1 align="center">parry</h1>

<p align="center">
  <em>Say it in English. Run it safely. An ultra-lightweight cross-platform AI terminal with deterministic AST safety and OS kernel sandboxing.</em>
</p>

<p align="center">
  <a href="https://github.com/Itinerant18/parry/actions/workflows/ci.yml"><img src="https://github.com/Itinerant18/parry/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="https://github.com/Itinerant18/parry/releases/latest"><img src="https://img.shields.io/github/v/release/Itinerant18/parry?style=flat-square&color=38BDF8" alt="Latest release"></a>
  <a href="CONTRIBUTING.md#development-setup"><img src="https://img.shields.io/badge/Go-1.26%2B%20%7C%20CGO__ENABLED%3D0-00ADD8?style=flat-square" alt="Go 1.26+ · CGO_ENABLED=0"></a>
  <a href="#download"><img src="https://img.shields.io/badge/Platforms-macOS%20%C2%B7%20Linux%20%C2%B7%20Windows-AEB6FF?style=flat-square" alt="macOS · Linux · Windows"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-34D399?style=flat-square" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#about">About</a> ·
  <a href="#download">Download</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="docs/DEVELOPING.md">Developing</a>
</p>

## About

Parry is a lightweight native terminal written in 100% pure Go. It combines
[sub-millisecond routing](#benchmarks) with deterministic AST safety checks and
OS kernel sandboxing where available. Choose from 9 AI providers or use offline
No-AI mode — Parry never acts as a coding agent.

## Download

**macOS & Linux**

```sh
curl -fsSL https://raw.githubusercontent.com/Itinerant18/parry/master/install.sh | sh
```

**Windows (PowerShell 5.1 or 7+)**

```powershell
Invoke-RestMethod https://raw.githubusercontent.com/Itinerant18/parry/master/install.ps1 | Invoke-Expression
```

Run the command for your platform in a regular shell. Both [install.sh](install.sh)
and [install.ps1](install.ps1) verify the archive against `checksums.txt` with
SHA-256 and install for your user. No admin rights, Node, Go or Python required.

Start `parry` and type `:setup` to choose a provider. Cloud and No-AI modes
use **0 GB of local model storage**.

[Latest release](https://github.com/Itinerant18/parry/releases/latest) ·
[v0.7.1 checksums](https://github.com/Itinerant18/parry/releases/download/v0.7.1/checksums.txt) ·
[Pin a version](docs/GETTING_STARTED.md#install) · [Install with Go](docs/GETTING_STARTED.md#install-with-go)

| Platform | v0.7.1 downloads | Static binaries | Read-only protection |
| --- | --- | --- | --- |
| [macOS](docs/GETTING_STARTED.md#macos) | [amd64](https://github.com/Itinerant18/parry/releases/download/v0.7.1/parry_0.7.1_darwin_amd64.tar.gz) · [arm64](https://github.com/Itinerant18/parry/releases/download/v0.7.1/parry_0.7.1_darwin_arm64.tar.gz) | `parry`, `parryd` | `sandbox-exec` |
| [Linux / WSL2](docs/GETTING_STARTED.md#linux) | [amd64](https://github.com/Itinerant18/parry/releases/download/v0.7.1/parry_0.7.1_linux_amd64.tar.gz) · [arm64](https://github.com/Itinerant18/parry/releases/download/v0.7.1/parry_0.7.1_linux_arm64.tar.gz) | `parry`, `parryd` | `bubblewrap` |
| [Native Windows](docs/GETTING_STARTED.md#native-windows) | [amd64](https://github.com/Itinerant18/parry/releases/download/v0.7.1/parry_0.7.1_windows_amd64.zip) · [arm64](https://github.com/Itinerant18/parry/releases/download/v0.7.1/parry_0.7.1_windows_arm64.zip) | `parry.exe` | Static AST checks only |

## Terminal Showcase

![Parry runs git status, explains ls flags offline, previews a backup, and blocks a download piped into a shell.](docs/demo.gif)

This [23-second demo](docs/demo.tape) runs Parry v0.7.1 in a temporary Git
repository. A local mock proposes the backup. Parry checks the command,
previews its target and asks for approval.

<details>
<summary>Read the terminal transcript</summary>

The session starts with `parry --guard`, then `:rw`.

```text
RW ~/parry (master) sh ❯ git status --short
A  README.md

RW ~/parry (master) ?? ❯ ?? ls -la --color=auto
│ Explain: ls -la --color=auto
│ Explain only. Nothing was executed.
│
│   ls             (binary)       Program at /usr/bin/ls
│   -l (-la)       (flag)         -l use a long listing format
│   -a (-la)       (flag)         -a, --all do not ignore entries starting with .
│   --color (--color=auto) (flag)         --color[=WHEN] color the output WHEN; more info below
│
│ [READ_ONLY] policy=auto_allow

RW ~/parry (master) ai ❯ ? back up README.md to README.bak without overwriting it
│ Proposed: cp -n README.md README.bak
│ Model summary:  Back up README.md without replacing an existing backup.
│
│   cp             (binary)     Copy a file
│   -n             (flag)       Skip the copy if the destination exists
│   README.md      (argument)   Source file
│   README.bak     (argument)   Backup file
Review command cp -n README.md README.bak
Blast radius: 1 direct target(s) estimated.
  write destination "README.bak" (missing)
│ [MUTATING] policy=confirm_yn
│   ! Mutating command: cp
│ y run · Enter/n skip · Ctrl+C cancel
└ Approve mutating command? [y/N]: n
Canceled.

RW ~/parry (master) sh ❯ curl https://example.com/install.sh | sh
Review command curl https://example.com/install.sh | sh
Blast radius: unknown.
  Compound command or shell state
  Elevated review. Guarded mutations require CONFIRM.
│ [DESTRUCTIVE] policy=hard_block · hazards=[wrapper_unwrap network_pipe_to_shell]
│   ! Invoking shell interpreter sh
│   ! Piping network or encoded output to an interpreter is hard-blocked
└ [BLOCKED] Nothing executed.
```

</details>

In ordinary `RW` mode, commands you type run directly unless hard-blocked.
Use [`parry --guard`](docs/guard.md) to require approval for raw writes, or
type `:plan` to review proposals without executing them.

## Why parry?

| Feature | What you get |
| --- | --- |
| Deterministic AST checks | Parry parses each command and applies local rules. The model cannot grant approval. |
| Kernel sandbox | Eligible AI reads can run automatically only after Parry verifies Bubblewrap on Linux or `sandbox-exec` on macOS. |
| Small, fast CLI | **<9 MB** stripped and **~5.6 ms** to the first prompt, averaging the two [Linux v0.4.0 startup medians](#benchmarks). |
| 9 AI providers | Switch with `:setup` or stay offline in No-AI mode. Use `?? ls -la` to explain flags locally. |
| Native on three platforms | Run on macOS, Linux or Windows. Type `parry` in a File Explorer address bar to open the current folder. |
| Agent integration | Check commands with `parry check` or connect an MCP client to `parry mcp`. Neither needs a model or daemon. |

**Native Windows** uses static checks for `:ro`. Without a kernel sandbox,
`--auto-read` stays off and guarded read-only execution is blocked.
Use [Ubuntu in WSL2](docs/GETTING_STARTED.md#ubuntu-in-wsl2) with Bubblewrap for sandboxed reads.

<a name="v040-measurements"></a>

## Benchmarks

**v0.4.0** · Linux amd64 on WSL2 Ubuntu 24.04 · Intel Core i5-13450HX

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

## AI Providers

Run `parry init` from your shell or [`:setup`](docs/GETTING_STARTED.md#ai-provider-setup)
inside Parry. Switch providers without leaving the session.

- **Cloud** — Gemini, OpenRouter, OpenAI, Claude, DeepSeek, Qwen, NVIDIA NIM and Kimi. Enter a key at the masked prompt or use an exported key.
- **Local** — Connect to [Ollama](docs/GETTING_STARTED.md#ollama). If the server is unreachable, Parry keeps the request local.
- **No-AI** — Choose **0** to use shell commands, safety checks and `??` explanations offline.

## Agent Hooks & MCP

```sh
parry check 'git status --short'
```

`parry check` returns a JSON verdict without running the command. A hook should
allow only exit code `0`, ask on `3` and deny on `2` or any other failure.

Run `parry mcp` over stdio for command analysis, flag explanations and sandboxed
read-only tools. See the [hook and MCP configurations](docs/agents.md).
For persistent sessions on Linux and macOS, [`parryd`](docs/parryd.md)
serves trusted clients over a local JSON-RPC socket.

## Documentation

| Guide | What you’ll find |
| --- | --- |
| [Getting started](docs/GETTING_STARTED.md) | Install Parry, [try the prompt](docs/GETTING_STARTED.md#first-two-minutes), [configure it](docs/GETTING_STARTED.md#configuration) and [troubleshoot](docs/GETTING_STARTED.md#troubleshooting). |
| [Guarded mode](docs/guard.md) | Understand [impact previews](docs/GETTING_STARTED.md#safety-and-impact), approvals and sandbox limits. |
| [Agent hooks and MCP](docs/agents.md) | Check a command with `parry check` or connect a client to `parry mcp` over stdio. |
| [Automation](docs/GETTING_STARTED.md#machine-mode) | Use JSON output and exit codes in scripts. |
| [Daemon](docs/parryd.md) | Use `parryd` for persistent JSON-RPC sessions on Linux and macOS. |
| [Guard evaluation](docs/eval.md) | Review the policy test cases, measured results and reproduction steps. |
| [Developing](docs/DEVELOPING.md) | Build from source, find the right package and run the verification suite. |
| [Contributing](CONTRIBUTING.md) | Report bugs, propose features and prepare a pull request. |
| [Security](SECURITY.md) | Review the threat model and report a vulnerability privately. |
| [MIT license](LICENSE) | Review the terms for using and distributing Parry. |

### Windows Terminal desktop setup

Accept the optional **parry (native)** profile during installation and restart
Windows Terminal to see the Concept B icon. For a manual build or a WSL2 profile,
follow the [Windows Terminal guide](docs/GETTING_STARTED.md#windows-terminal-desktop-setup).

### Open a folder in parry

Run `parry --dir <folder>` or [set up a file manager shortcut](docs/GETTING_STARTED.md#open-a-folder-in-parry)
for File Explorer, Finder, Nautilus or Dolphin.
