# Getting started with Parry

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
See [installation details and version pinning](#install).

Type a command or ask a question in the same terminal. Review what the model proposes before it runs.
Start with `--guard` if you want the same review for writes you type yourself.

**Fastest start** — run `parry init` in your shell
or `:setup` inside Parry. [Pick a provider](#ai-provider-setup) or choose **0**
to stay offline. Shell commands work immediately, even if you skip setup.

The manual download examples use [v0.6.0](https://github.com/Itinerant18/parry/releases/tag/v0.6.0).
See the [v0.4.0 measured results](../README.md#v040-measurements).

[Install](#install) · [Providers](#ai-provider-setup) · [First two minutes](#first-two-minutes) ·
[Configuration](#configuration) · [Automation](#automation) · [Troubleshooting](#troubleshooting)

## Install

The commands above run [install.sh](../install.sh) or [install.ps1](../install.ps1)
directly from `master`. Review the script first if you prefer. The checksum
covers the release archive. The installer stops before extraction if the
matching entry is missing, duplicated or incorrect.

- **macOS and Linux** use `curl`, `tar` and either `sha256sum` or `shasum`.
  The installer puts `parry` and `parryd` in `~/.local/bin` and leaves the daemon
  stopped. If prompted, run `export PATH="$HOME/.local/bin:$PATH"` in your shell.
  See [first launch](#first-launch) to make this permanent.
- **Windows** installs `parry.exe` in `%LOCALAPPDATA%\Programs\parry` and updates
  your user PATH. Type `parry` in a File Explorer address bar to start there.
  Accept the optional profile and restart Windows Terminal to see **parry (native)**
  with the Concept B icon. For unattended installs, set `$env:PARRY_PROFILE = '1'`
  to add the profile or `'0'` to skip it.

To pin a release, set `PARRY_VERSION` in the shell that runs the installer.
For example, replace the final `| sh` with `| PARRY_VERSION=v0.6.1 sh` on macOS
or Linux. On Windows, run `$env:PARRY_VERSION = 'v0.6.1'` before the install
command. To upgrade, close Parry, stop any running `parryd` and rerun the
one-liner in a fresh shell without the pin.

If you used the one-liner, skip the manual installation steps below.

### macOS

Use the [verified archive installer](#install-the-release-archive) below.
Apple Silicon uses `darwin_arm64` and Intel uses `darwin_amd64`. Run a native
terminal on Apple Silicon so `uname -m` reports `arm64`. Alternatively, [install with Go](#install-with-go).
Parry probes macOS's built-in `/usr/bin/sandbox-exec`. No separate sandbox package is needed.

### Linux

The installer runs without sudo. On Ubuntu or Debian, if you need the download
tools or want kernel-enforced read-only execution, install the missing packages.

```sh
sudo apt-get update
sudo apt-get install -y curl ca-certificates
sudo apt-get install -y bubblewrap
```

On other distributions install `curl` and the package providing `bwrap`.
Then use the [release archive](#install-the-release-archive) or [Go](#install-with-go).
Linux x86-64 uses `linux_amd64` and 64-bit Arm uses `linux_arm64`.

### Install the release archive

This block selects the v0.6.0 archive for the current machine, downloads the
[checksum list](https://github.com/Itinerant18/parry/releases/download/v0.6.0/checksums.txt)
and checks just that archive before installing both binaries. macOS can use
`shasum -a 256` when `sha256sum` is unavailable. The daemon stays stopped.

```sh
(
  set -eu
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) target=darwin_arm64 ;;
    Darwin-x86_64) target=darwin_amd64 ;;
    Linux-aarch64|Linux-arm64) target=linux_arm64 ;;
    Linux-x86_64) target=linux_amd64 ;;
    *) echo "No v0.6.0 archive for this system" >&2; exit 1 ;;
  esac
  base=https://github.com/Itinerant18/parry/releases/download/v0.6.0
  archive="parry_0.6.0_$target.tar.gz"
  cd "$(mktemp -d)"
  curl -fsSLO "$base/$archive"
  curl -fsSLO "$base/checksums.txt"
  awk -v file="$archive" '$2 == file { print }' checksums.txt > selected.sha256
  test -s selected.sha256
  if command -v sha256sum >/dev/null; then
    sha256sum -c selected.sha256
  else
    shasum -a 256 -c selected.sha256
  fi
  tar -xzf "$archive" parry parryd
  mkdir -p "$HOME/.local/bin"
  install -m 0755 parry parryd "$HOME/.local/bin/"
  "$HOME/.local/bin/parry" --version
)
```

Expect `OK` and `parry 0.6.0`. To upgrade, stop any running `parryd`, run the
same block again, then restart `parryd` and reopen any open Parry tabs. Continue
with [the first launch](#first-launch).

### Native Windows

Download `parry_0.6.0_windows_amd64.zip` for x64 or
`parry_0.6.0_windows_arm64.zip` for ARM64 from the
[v0.6.0 release](https://github.com/Itinerant18/parry/releases/tag/v0.6.0).
Download `checksums.txt` from the same release and verify the archive in
PowerShell before extracting it:

```powershell
$archive = 'parry_0.6.0_windows_amd64.zip' # choose arm64 for Windows on ARM
$expected = (Select-String -Path .\checksums.txt -Pattern ([regex]::Escape($archive))).Line.Split()[0]
$actual = (Get-FileHash ".\$archive" -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw 'SHA-256 checksum mismatch' }
$bin = Join-Path $HOME '.local\bin\parry'
New-Item -ItemType Directory -Force -Path $bin | Out-Null
Expand-Archive ".\$archive" -DestinationPath $bin -Force
& (Join-Path $bin 'parry.exe') init
```

Add `$HOME\.local\bin\parry` to your user `PATH` to run `parry.exe` from
CMD, PowerShell or Windows Terminal. To install a Windows Terminal profile,
run the [native profile installer](../contrib/windows-terminal/install.ps1)
from a source checkout and point it at the extracted executable. Windows has
no kernel read-only sandbox, so `--auto-read` stays disabled and `:ro` uses
the AST safety gate. The Windows ZIP contains the CLI; `parryd` remains Unix-only.

### Install with Go

To build the current checkout instead, run this from its repository root.
Use Go 1.25 or newer.

```sh
mkdir -p "$HOME/.local/bin"
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$HOME/.local/bin/parry" ./cmd/parry
export PATH="$HOME/.local/bin:$PATH"
parry init
```

For a **tagged release** instead, use the following instructions.

With [Go](https://go.dev/doc/install) 1.25.0 or newer, install the CLI on Linux or macOS.
`@latest` follows new releases. Substitute `@v0.6.0` to pin this version.

```sh
mkdir -p "$HOME/.local/bin"
GOBIN="$HOME/.local/bin" go install github.com/Itinerant18/parry/cmd/parry@latest
go version -m "$HOME/.local/bin/parry"
```

The optional daemon uses a separate Go install.

```sh
GOBIN="$HOME/.local/bin" go install github.com/Itinerant18/parry/cmd/parryd@latest
```

A Go install prints `parry dev` for `--version` because the release linker supplies the version string.
Use the `mod` line from `go version -m` to identify the installed version.

### First launch

Add the installation directory to this shell’s PATH, then preview a write and
start a guarded session.

```sh
export PATH="$HOME/.local/bin:$PATH"
command -v parry
parry --version
parry preview --json 'touch report.txt'
parry --guard
```

The preview should include `"executed":false`. In Parry, try `! pwd` and then
`:quit`. Look for `AST + Linux bubblewrap` or `AST + macOS sandbox-exec` in
the banner. With no OS sandbox, ordinary `:ro` uses the parser alone, automatic
reads are disabled and guarded read-only execution is refused.

To keep Parry on PATH after restarting your terminal, run this once in your
regular shell. It appends the export to the login file for zsh on macOS or
Bash on Ubuntu. Skip it if a new login shell already finds Parry.

```sh
(
  case "$SHELL" in
    */zsh) profile="$HOME/.zprofile" ;;
    */bash)
      profile="$HOME/.profile"
      if [ -f "$HOME/.bash_profile" ]; then
        profile="$HOME/.bash_profile"
      elif [ -f "$HOME/.bash_login" ]; then
        profile="$HOME/.bash_login"
      fi ;;
    *) echo 'Add ~/.local/bin to PATH in your shell configuration.'; exit 1 ;;
  esac
  line='export PATH="$HOME/.local/bin:$PATH"'
  grep -Fqx "$line" "$profile" 2>/dev/null || printf '\n%s\n' "$line" >> "$profile"
)
```

### Windows Terminal desktop setup

#### Native Windows

Use a regular PowerShell window in this checkout with Go 1.25 or newer.
Go selects x64 (`amd64`) or ARM64 (`arm64`) from the installed toolchain.

```powershell
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags="-s -w" -o parry.exe ./cmd/parry
.\parry.exe --version
.\parry.exe preview --json "Remove-Item -Recurse temp"
.\parry.exe init
.\parry.exe
```

You can also run `parry.exe` from CMD. For a release with Windows artifacts,
verify the matching `parry_<version>_windows_amd64.zip` or
`parry_<version>_windows_arm64.zip` against `checksums.txt` with
`Get-FileHash -Algorithm SHA256`, then extract it to a permanent folder.
The Windows ZIP contains the CLI. The daemon runs on Linux and macOS.

To add a profile, run the installer from the checkout with the path to the
executable you plan to keep. You can omit `-Executable` when it is on PATH.

```powershell
.\contrib\windows-terminal\install.ps1 -Native -Executable .\parry.exe
```

Restart Windows Terminal and select **parry (native)**. The installer writes
a separate [fragment](../contrib/windows-terminal/parry-native.json) and leaves
the WSL profile alone.

### Open a folder in parry

`parry --dir <folder>` starts in an existing directory on every OS. On a
terminal, parry sets the tab or window title to `parry — <folder>` at startup
and after each `cd`, `pushd`, `popd` or `cd -`. It also reports the folder to
the terminal (OSC 9;9 on Windows Terminal, OSC 7 on macOS and Linux) so
Duplicate Tab, Split Pane and New Tab open in the same folder. Nothing is
emitted when output is piped, `TERM=dumb`, or in `-p --json`, `check` and `mcp`.

**Windows.** The one-line installer already handles `-AddToPath`. From a checkout,
use the first command for a manual build and the second for the optional context menu.

```powershell
.\contrib\windows-terminal\install.ps1 -AddToPath -Executable .\parry.exe
.\contrib\windows-terminal\install.ps1 -ContextMenu
```

`-AddToPath` copies `parry.exe` to `%LOCALAPPDATA%\Programs\parry` and adds it
to your user PATH. Type `parry` in any File Explorer address bar and press
Enter to open parry in that folder (in Windows Terminal when it is your default
terminal). `-ContextMenu` adds **Open in Parry** to folder and folder-background
right-click menus under `HKCU` (Windows 11: **Show more options**); it launches
`wt.exe -p "parry (native)" -d "%V"`, or `parry.exe --dir "%V"` without Windows
Terminal. Remove it with `-UninstallContextMenu`.

**macOS.** `sh contrib/macos/install-macos.sh` installs a Finder Quick Action.
Right-click a folder, then **Quick Actions → Open in Parry**. Enable it under
System Settings → Privacy & Security → Extensions → Finder if it is missing.
Use `--uninstall` to remove it.

**Linux.** `sh contrib/linux/install-linux.sh` installs `parry.desktop` and the
icon under `~/.local/share`. Add `--file-manager` for a Nautilus script and a
Dolphin service menu. Use `--uninstall` to remove everything.

Commands use `pwsh.exe`, then Windows PowerShell, then `cmd.exe` in order of
availability. PowerShell runs with `-NoProfile`. Raw `[RW]` commands share one
PowerShell session, so you can enter `$x = "hello"` and then `echo $x` on the
next line. Static checks cannot see how functions and aliases expand.
Raw commands have no Parry timeout, so long builds and installs finish.
Ctrl+C during a command resets the worker and clears its variables. AI commands, `:ro`, `--guard` and agent
tools stay isolated. Use `!` to force a custom function call onto the shell route.

In Windows Terminal, a bracketed paste joins command lines with `;` for
review. Press Enter to submit the edited line.
Parry keeps the directory and stack for standalone commands such as
`cd "C:\Program Files"`, `pushd ..`, `dirs`, `popd` and `cd -`. Interactive tools
use the console directly. Persistent `:pty` and `--pty` are unavailable.

**Safety on Windows.** Ordinary `:ro` uses static checks alone. There is no
kernel sandbox, so automatic reads and two-phase discovery stay disabled.
`--guard` starts in read-only mode and blocks execution until you choose
`:rw`. Writes then require approval. Preview lists literal targets when it
can verify them. Expressions, wildcards and recursive contents may have
unknown impact. Use WSL2 with working Bubblewrap for kernel-enforced reads.

#### Ubuntu in WSL2

1. Install [Windows Terminal](https://learn.microsoft.com/en-us/windows/terminal/install).
   On Windows 11 or Windows 10 build 19041 or newer, run the following in
   **administrator PowerShell**. See [Microsoft's WSL guide](https://learn.microsoft.com/en-us/windows/wsl/install).

   ```powershell
   wsl --install -d Ubuntu
   ```

2. Restart Windows if prompted. Open Ubuntu and create the Linux username and password.
   In **PowerShell**, confirm that `Ubuntu` is listed at version `2` with `wsl.exe -l -v`.
   If it shows version 1, run `wsl.exe --set-version Ubuntu 2`. Inside **Ubuntu**, follow
   [Linux](#linux), [install the archive](#install-the-release-archive) or [use Go](#install-with-go),
   then complete [the first launch](#first-launch). The profile uses the Linux executable.

3. Choose one setup path in **regular Windows PowerShell**.

   **From source** — Extract the [desktop source ZIP](https://github.com/Itinerant18/parry/archive/0e399e4e0b4931849fb2721e18befad9ea04c32a.zip)
   or use a checkout containing `contrib/windows-terminal`. Open PowerShell in
   the folder containing `README.md` and run the [installer](../contrib/windows-terminal/install.ps1).

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\contrib\windows-terminal\install.ps1
   ```

   **From a release tarball** — The desktop files were added after the tag.
   Download the same [profile](../contrib/windows-terminal/parry.json) directly into
   `%LOCALAPPDATA%\Microsoft\Windows Terminal\Fragments\parry\parry.json`.

   ```powershell
   $folder = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows Terminal\Fragments\parry'
   New-Item -ItemType Directory -Force -Path $folder | Out-Null
   $url = 'https://raw.githubusercontent.com/Itinerant18/parry/0e399e4e0b4931849fb2721e18befad9ea04c32a/contrib/windows-terminal/parry.json'
   Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile (Join-Path $folder 'parry.json')
   ```

4. Close all Windows Terminal windows, reopen Terminal and select **parry** from the
   new tab dropdown. This [fragment](https://learn.microsoft.com/en-us/windows/terminal/json-fragment-extensions)
   starts `wsl.exe -d Ubuntu -- bash -lc "exec parry"` in `~` with the dark Parry scheme.
   It opens an ordinary read/write session. For a guarded session, run
   `parry --guard --local-only` from the Ubuntu tab. To uninstall the profile,
   remove only the fragment file above and restart Terminal. Neither setup edits `settings.json`.

## AI provider setup

Run `parry init` before launching Parry, or enter `:setup` at the Parry prompt.
The same menu works in both places. You can switch providers in a running
session. Existing safety settings and project policy stay in effect.

| Choice | Service | Preset model | Key variable |
| --- | --- | --- | --- |
| 1 | [Gemini](https://aistudio.google.com/apikey) | `gemini-3.8-flash` | `GEMINI_API_KEY` |
| 2 | [OpenRouter](https://openrouter.ai/keys) | [`openai/gpt-oss-20b`](https://openrouter.ai/openai/gpt-oss-20b) | `OPENROUTER_API_KEY` |
| 3 | [OpenAI / ChatGPT](https://platform.openai.com/api-keys) | `gpt-4o-mini` | `OPENAI_API_KEY` |
| 4 | [Anthropic / Claude](https://console.anthropic.com/settings/keys) | `claude-haiku-5-5` | `ANTHROPIC_API_KEY` |
| 5 | [DeepSeek](https://platform.deepseek.com/api_keys) | `deepseek-chat` | `DEEPSEEK_API_KEY` |
| 6 | [Qwen / DashScope](https://dashscope.console.aliyun.com/apiKey) | `qwen-turbo` | `DASHSCOPE_API_KEY` |
| 7 | [NVIDIA NIM](https://build.nvidia.com/) | [`nvidia/nemotron-3.5-lightning-30b-a3b`](https://build.nvidia.com/nvidia/nemotron-3.5-lightning-30b-a3b) | `NVIDIA_API_KEY` |
| 8 | [Kimi / Moonshot](https://platform.moonshot.ai/console/api-keys) | `kimi-k3.1-pro` | `MOONSHOT_API_KEY` |
| 9 | Local Ollama | `qwen2.5-coder:7b` at `http://localhost:11434` | None |
| 0 | Shell and safety only | `provider: none` | None |

1. Choose a number. **0** saves your preference without making any requests.
   Shell commands, safety checks and `??` work offline. Use `parry --guard` for
   mandatory approval of raw writes. **9** requires a running [Ollama](#ollama) server.
2. For a cloud service, follow the displayed link or type `o` and press Enter
   to open it. Paste the API key at the masked prompt. Press Enter alone to
   use an exported or previously saved key. Never paste keys at the shell prompt.
3. Parry asks the selected provider to plan “show current directory” once
   with a 10-second timeout. The test omits your actual directory, history
   and terminal output. It never runs the proposed command. A successful test
   saves the settings. On failure, press `r` to retry, `k` to replace a key,
   or Enter to cancel and keep your previous setup.

Cloud use requires no local model download. Check API billing, quotas, model
availability and structured output support for your account. The sample request
can incur charges. [Kimi lists its older small models as deprecated](https://platform.kimi.ai/docs/models),
so its preset uses the high-speed K3.1 Pro model. `--local-only` or
`local_only: true` limits the menu to **9** and **0**.

### Manual provider settings

Choose one provider. Examples assume a fresh configuration. Selecting a different
connector drops the saved model and URL. Explicit model and endpoint overrides
still apply. Use `:setup` to switch between services that share the OpenAI connector.

### Ollama

[Install Ollama](https://ollama.com/download) on the same machine as Parry.
For WSL, the simplest setup is to run the [Linux server](https://docs.ollama.com/linux)
inside Ubuntu. Ollama can use a supported GPU. The CLI itself needs no GPU.

If the app or service is running, go straight to the pull command. Otherwise,
start the server in one terminal and leave it running.

```sh
ollama serve
```

In another terminal, download the default model once and launch Parry.

```sh
ollama pull qwen2.5-coder:7b
parry
```

Try `? show the current directory`. A model error never triggers a cloud fallback.
To see the scrubbed request a fresh guarded session would send, exit with `:quit` and run this in your regular shell.

```sh
parry --guard --local-only preview-context 'list the files here'
```

This prints the planner body locally without making an HTTP request. Guarded
planning omits command history and leaves the working directory blank. Ordinary
planning can include both. Parry [scrubs recognized secrets](../internal/redact/redact.go)
from prompts, context and diagnosis data before sending them. Pattern matching
can miss secrets. Inspect sensitive requests before sharing them.

### llama-server

Install [llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/docs/install.md)
with its [server](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md).
Start a server on loopback. This example downloads a
[small GGUF model](https://huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF)
on first use and gives it the alias `local`.

```sh
llama-server -hf Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF:Q4_K_M \
  --host 127.0.0.1 --port 8080 --alias local
```

In another terminal, use Parry's provider name `llamacpp`. Include `/v1` in the base.
Parry appends `/chat/completions`.

```sh
parry --provider llamacpp --api-base http://127.0.0.1:8080/v1 --model local --local-only
```

To save this choice, use the following [user configuration](#configuration).

```yaml
provider: llamacpp
api_base: http://127.0.0.1:8080/v1
model: local
local_only: true
```

### Cloud providers

Cloud access is opt-in. These are the [connector defaults](../internal/llm/client.go).
Check model availability for your account. Use `--model` to select another supported model.

| `--provider` | Default model | Default API base | Credential variable |
| --- | --- | --- | --- |
| `ollama` | `qwen2.5-coder:7b` | `http://127.0.0.1:11434` | None |
| `llamacpp` | `local` | `http://127.0.0.1:8080/v1` | Optional `PARRY_API_KEY` |
| `openai` | `gpt-4o-mini` | `https://api.openai.com/v1` | `OPENAI_API_KEY` |
| `gemini` | `gemini-3.8-flash` | `https://generativelanguage.googleapis.com/v1beta` | `GEMINI_API_KEY` |
| `anthropic` | `claude-haiku-5-5` | `https://api.anthropic.com/v1` | `ANTHROPIC_API_KEY` |

Use one of these commands in a regular terminal. Each starts a child Bash
that prompts privately for the key and exports it for the Parry session.
Start without overrides such as `PARRY_API_BASE`, `PARRY_API_KEY` or `local_only: true`.

```sh
bash -c 'read -rs -p "OpenAI key: " OPENAI_API_KEY && echo && export OPENAI_API_KEY && exec parry --provider openai'
```

```sh
bash -c 'read -rs -p "Gemini key: " GEMINI_API_KEY && echo && export GEMINI_API_KEY && exec parry --provider gemini'
```

```sh
bash -c 'read -rs -p "Anthropic key: " ANTHROPIC_API_KEY && echo && export ANTHROPIC_API_KEY && exec parry --provider anthropic'
```

For repeat use, have your secret manager export the matching variable and put
**one** of these alternatives in `~/.config/parry/config.yaml`. Then start `parry`.

```yaml
provider: openai
api_key_env: OPENAI_API_KEY
```

```yaml
provider: gemini
api_key_env: GEMINI_API_KEY
```

```yaml
provider: anthropic
api_key_env: ANTHROPIC_API_KEY
```

The generic `PARRY_API_KEY` takes precedence and can go to a custom endpoint.
A key named by `api_key_env` applies when the provider and base still match the
user file. Automatic vendor-variable lookup only applies at the corresponding
official base. Ollama discards API keys. Redirects are refused.
`--local-only` limits Parry’s model transport to loopback and disables HTTP proxies.
Child commands and local servers can still use the network.

## First two minutes

Start `parry --guard --local-only` from a regular shell. Then enter these lines
one at a time **at the Parry prompt**. The first four work without a model.
Use `parry --guard` for a configured cloud provider.

```text
! pwd
?? ls -la
:plan
! touch report.txt
? show the five largest files in this directory
:ro
:audit
:quit
```

The `touch` line is a proposal in plan mode. No file is created. The English
request still contacts the selected model. Back in your regular shell, use
`parry preview 'touch report.txt'` for a completely local preview.

### Read the prompt

```text
RW ~/w/s/parry (master) sh ❯ ls -la
```

The example shows an ordinary read/write session. `--guard` starts in `RO`.
From left to right you see the mode, shortened directory, Git branch when available,
live route and input. A failed command can add `(exit N)`. `·AUTO` marks auto-read.
The route updates as you type and as the background `$PATH` index becomes ready.
A bare single word normally routes to the shell.

| Pill | Meaning | What to type |
| --- | --- | --- |
| `sh` | Shell command | `! git status` forces shell routing |
| `ai` | Ask the configured model | `? list recent changes` forces planning |
| `??` | Explain flags and operators locally | `?? tar -tf backup.tar` |
| `:` | Parry command | `:help` |

`!` selects the shell route. Policy checks still apply. `??` never executes
the supplied command. It can run a separate, sandboxed `--help` probe for
an eligible binary. Unavailable documentation leaves flags unverified.

### Session controls

| Command | Effect |
| --- | --- |
| `:setup` | Connect a provider or switch off AI immediately. |
| `:ro` or `:readonly` | Resume read-only mode. Mutations and unknown commands are blocked. |
| `:rw` or `:readwrite` | Resume read/write mode. Guarded sessions require a terminal to switch. |
| `:plan` | Show proposals without launching them. `:ro` or `:rw` exits plan mode. |
| `:autoread` | Toggle automatic eligible AI reads. Requires a working OS sandbox. Recognized network clients still ask. |
| `:pty` | Toggle a persistent Bash for ordinary raw read/write commands. Requires `bash` on PATH. Disabled in guard mode. |
| `:undo` or `:rollback` | Review the last saved rollback hint, if any. A hint needs a new approval and may not reverse every effect. |
| `:audit` | Print the audit log path. |
| `:help` | Show commands and keys. |
| `:quit`, `:q` or `exit` | End the session. |

| Key | Action |
| --- | --- |
| Up / Down | Recall approved history and current-session input. Down returns to your draft. |
| Ctrl+R | Fuzzy search recalled history. |
| Tab | Complete a command, file or directory, or list candidates. |
| Ctrl+C | Clear the current line, cancel a prompt or planning request, or interrupt a command. |
| Ctrl+D | Exit on an empty line. |
| Picker arrows / Space / Enter | Move, toggle a target, then submit the selection for review. Esc cancels. |

### Safety and impact

**Ordinary `RW` runs raw shell input directly unless hard-blocked.** Use
`--guard` for interactive review of raw writes and recognized network clients.
These are the default decisions for model proposals in read/write mode.

| Classification | Typical example | Decision |
| --- | --- | --- |
| `READ_ONLY` | `ls -la` | Enter accepts an ordinary read. Guarded prompts default to no. Eligible auto-reads can run in the sandbox. |
| `MUTATING` | `touch report.txt` | Type `y` to approve. Enter declines. |
| `DESTRUCTIVE` | `rm report.txt` | Type the exact word `CONFIRM`. |
| `UNKNOWN_ESCALATED` | An unfamiliar executable or a dynamic command name | Requires `CONFIRM` if otherwise permitted. |
| `HARD_BLOCK` | Network output piped into a shell | No approval can override it. This is an approval policy (`hard_block` in JSON), separate from the four risk tiers. |

Inspect the [`internal/core` Impact preview](../internal/core/impact_unix.go) without
executing anything. Single quotes keep the outer shell from expanding wildcards.

```sh
parry preview 'rm -- *.log'
parry preview --json 'cp report.txt archive/'
```

`bounded` counts distinct direct targets. `unknown` gives a null count and may
list partial candidates. `unavailable` means required checks failed and guard
refuses execution. Up to eight names are displayed. Unknown scope or more than
eight direct targets requires typed confirmation for guarded writes. Recursive
effects and remote resource identity can remain unknown.

A preview grants no approval. A guarded review is single-use and expires after
60 seconds. The [launch snapshot](../internal/core/snapshot_unix.go) checks
the command’s context and supported paths again before execution. Changes to
the command, directory, environment, policy, tracked symlinks or matched file
set can invalidate approval. A time-of-check to time-of-use (TOCTOU) race
remains between the last check and execution.

Failed AI commands can trigger up to two diagnosis attempts. Guarded sessions
ask before sending the scrubbed failure message. Fixes require another review.
See [guard behavior and limits](guard.md).

## Configuration

### User file

Native Windows stores `config.yaml` and `credentials` in
`%APPDATA%\parry`, with the audit log in `%USERPROFILE%\.parry\audit.jsonl`.
Setup uses a private Windows access control list. Files must belong to your
account. Linked files and grants to unrelated accounts are rejected.

On Linux and macOS the default location is `~/.config/parry/config.yaml`. An absolute
`XDG_CONFIG_HOME` moves it to `$XDG_CONFIG_HOME/parry/config.yaml`.
On Unix, setup writes the settings file with mode `0600` and stores pasted keys separately
in `credentials` beside it. This is a plaintext file protected by OS permissions.
Parry requires a user-owned `0700` directory and user-owned `0600` credentials file.
Keys never go into setup history, the audit log or YAML. The process environment
takes priority over the saved key. Switching providers retains saved keys for
later reuse. Delete the credentials file to forget all stored keys.

Each preset key is pinned to its official HTTPS API base. Project settings
cannot select it or redirect it. Setup uses the chosen preset immediately.
Normal environment and flag overrides apply again on the next launch.

To configure manually, prepare the file from a regular shell. These commands preserve existing contents.

```sh
config_dir="$HOME/.config/parry"
case "${XDG_CONFIG_HOME:-}" in
  /*) config_dir="$XDG_CONFIG_HOME/parry" ;;
esac
mkdir -p "$config_dir"
touch "$config_dir/config.yaml"
chmod 600 "$config_dir/config.yaml"
printf '%s\n' "$config_dir/config.yaml"
```

Open the printed path in your editor. The file must be a regular file owned by
you and cannot be group- or world-writable. Use `0600`. Never paste raw keys
into YAML. The annotated example includes every supported user key.

```yaml
provider: ollama                     # none, ollama, llamacpp, openai, gemini or anthropic
model: qwen2.5-coder:7b              # Omit to follow the selected provider's default
base_url: http://127.0.0.1:11434     # Older api_base spelling is also accepted
api_key_env: ""                      # Variable name only, e.g. OPENAI_API_KEY
local_only: false                    # true restricts model transport to loopback
timeout: 30                          # Seconds for generated commands, 0 uses 30, maximum 3600
read_only: false                     # Start the CLI in RO when true, lock the daemon to RO
auto_read: false                     # Automatic sandboxed reads for eligible AI proposals
pty: false                           # Persistent Bash for ordinary raw RW commands
policy:
  read_only_tools: []                # Bare names of trusted, otherwise unknown inspection tools
  protected_paths: []                # Example: ["/srv/production"]
```

When switching providers manually, remove the old `model` and `base_url` together or set
both for the new provider. Adding a tool to your own `read_only_tools` trusts
its behavior across arguments. Built-in rules and restricted runner names
cannot be reclassified. Protected paths escalate matching output redirections
and `uniq` output operands. They do not provide a general filesystem lock.

### Project file

Parry uses the nearest `.parry.yaml` between the current directory and its Git
root. Outside a Git repository it ignores project files. These are the only
two accepted project settings.

```yaml
policy:
  read_only_tools: [project-inspect]
  protected_paths: [deploy/keys]
```

A project declaration alone can change an unknown tool to a yes/no prompt in
ordinary read/write mode. It cannot grant auto-read or read-only access.
Guarded reviews keep the added path protections and ignore that reduction in
confirmation. Projects cannot set credentials, providers or session modes.
Each file is limited to 64 KiB and one YAML document. Invalid user config
stops startup. An invalid project file produces a warning in ordinary mode
and prevents guarded startup. See the [configuration loader](../internal/config/config.go).

### CLI and environment reference

For provider, model and base URL, Parry checks explicit flags first,
then the environment, the user file and finally the provider default. Explicit boolean flags
can override YAML with `=false`. A configured `local_only: true` remains enforced.

| Flag | Environment or default | Purpose |
| --- | --- | --- |
| `--provider` | `PARRY_PROVIDER`, then `ollama` by default | Select the connector. |
| `--model` | `PARRY_MODEL` | Select a model by name. |
| `--api-base` | `PARRY_API_BASE` | HTTP(S) base URL without embedded credentials, query or fragment. |
| `--local-only` | Off | Allow loopback model endpoints only. |
| `--guard` | Off | Start read-only and require reviewed writes and a synced launch record. |
| `--read-only` | Off | Start read-only. Use `:rw` to switch in the CLI. |
| `--auto-read` | Off | Permit eligible reads after the sandbox probe succeeds. |
| `--pty` | Off | Use persistent Bash. If configured, pass `--pty=false` with `--guard`. |
| `--timeout` | 30 seconds | Positive integer for generated commands. Raw shell commands have no Parry timeout. |
| `-p` and `--json` | Off | Submit one nonempty request in machine mode. |
| `--version`, `--help` | — | Print the version or flag list and exit. |

[Provider keys](#cloud-providers) use environment variables or private storage. There is no CLI
key flag. Parry also uses `HOME` for user files, `PATH` for command lookup,
and `SHELL` for ordinary subprocesses with a `/bin/sh` fallback. Set `NO_COLOR=1`
to disable colors. `TERM=dumb` or redirected input or output selects line mode.

Put global flags before `preview-context` or `explain`. The other subcommands
(`preview`, `audit`, `check` and `mcp`) must follow `parry` immediately.

| Invocation | Purpose |
| --- | --- |
| `parry preview [--json] 'command'` | Estimate guarded read/write impact locally. Exit 0 means preview succeeded, 2 usage, 3 denied or unavailable, 5 output error. |
| `parry [flags] preview-context 'request'` | Inspect a fresh planner body without sending it. |
| `parry [flags] explain 'command'` | Explain the command without running it. |
| `parry audit verify [checkpoint]` | Verify linked records, optionally against a saved hash. |
| `parry check [--read-only] [--strict] [--cmd] 'command'` | Check one quoted command or supply it via stdin. |
| `parry check --claude` | Read a Bash hook event from stdin. |
| `parry mcp` | Serve local MCP tools on standard input and output. |

## Automation

### Machine mode

With your model running, ask for one plan from a regular shell. This first
example explicitly disables automatic execution even if enabled in YAML.

```sh
parry -p "list the files here" --json --auto-read=false
```

To allow an eligible single-phase read to run under a working sandbox, use
the following command. Machine mode never reads approvals from stdin.

```sh
parry -p "show the current directory" --json --auto-read
```

Check the **Parry process status** and the JSON `decision`. The JSON
`exit_code` belongs to the child and is null when nothing ran. Setup errors
can terminate before any JSON is written.

| Status | Meaning in [machine mode](../cmd/parry/machine.go) |
| ---: | --- |
| 0 | `executed` successfully |
| 1 | Startup failure such as an inaccessible working directory |
| 2 | Invalid flags, usage or configuration |
| 3 | `denied` by policy or launch checks, or guarded startup refused |
| 4 | `needs_approval` or `needs_clarification`, including interactive and two-phase plans |
| 5 | `execution_failed`, timeout or JSON write error |
| 6 | `planner_error`, including a missing or unreachable model |

### Agent hooks and MCP

```sh
parry check 'ls -la'
parry check --strict --cmd 'touch report.txt'
```

The second command intentionally returns 2. The normal checker never runs
the command. It returns 0 for allow, 3 for ask and 2 for deny. `--strict` turns
ask into deny. `--read-only` denies writes.

For a Claude Code Bash `PreToolUse` hook, merge the [hook JSON](agents.md#claude-code)
into `~/.claude/settings.json`. The command is `parry check --claude || exit 2`.
This adapter returns the decision in JSON on success. A safe check leaves
Claude Code's native permissions in place.

Start the stdio server with `parry mcp`. In an [MCP client](agents.md#mcp-clients),
set the command to `parry` and arguments to `["mcp"]`. The server exposes `parry_analyze`, `parry_explain`
and `parry_run_readonly`. Execution requires an OS sandbox and can read local
files. Only grant access to trusted clients. Both integrations work without a model.

### Optional daemon for external clients

Use `parryd` when a trusted local client needs to keep a session open across
JSON-RPC requests. The interactive CLI, `parry check` and `parry mcp` work on
their own.

On Linux (including WSL2) or macOS, start the daemon in the directory where
new sessions should begin.

```sh
parryd
```

The daemon runs in the foreground and listens on `~/.parry/parryd.sock`.
Each connection starts in read-only mode. Processes running as your user
can submit approvals, so keep the socket private. See the
[protocol and examples](parryd.md) for the review and execution steps. Press Ctrl+C in
the daemon terminal to stop it.

## Troubleshooting

### Why is Ollama unreachable?

You can skip Ollama entirely. Use `:setup` or `parry init` for a cloud API or
choose **0** for offline use. Prefix a raw shell command with `!`.

Run `ollama list` in the same environment as Parry. If the server is down,
start the app or leave `ollama serve` running in a separate terminal.
If port 11434 is already in use, check the existing service first. For WSL,
confirm that Ubuntu can reach the server. To test with explicit settings, run

```sh
ollama pull qwen2.5-coder:7b
parry --local-only --provider ollama --api-base http://127.0.0.1:11434 --model qwen2.5-coder:7b
```

### What if the model runs out of GPU memory?

Use `ollama ps` to check [where a loaded model runs](https://docs.ollama.com/faq).
Try a [smaller model](https://ollama.com/library/qwen2.5-coder).

```sh
ollama pull qwen2.5-coder:1.5b
parry --provider ollama --model qwen2.5-coder:1.5b
```

For an [NVIDIA server](https://docs.ollama.com/gpu), stop the existing server
before launching a CPU-only instance with `CUDA_VISIBLE_DEVICES=-1 ollama serve`.
Set this on the Ollama server process. Then run Parry in a second terminal.

### Why does Bubblewrap report “Operation not permitted” on Ubuntu 24.04?

Check that `bwrap` is installed and try the sandbox probe in Ubuntu.

```sh
command -v bwrap
bwrap --ro-bind / / --dev /dev --proc /proc --die-with-parent --new-session --unshare-pid -- /bin/true
sysctl kernel.apparmor_restrict_unprivileged_userns
```

If the probe fails and the last command reports `1`, check for an AppArmor
user-namespace denial. Prefer a targeted profile on managed systems.
[Ubuntu documents a temporary workaround](https://documentation.ubuntu.com/release-notes/24.04/)
that relaxes the restriction **system-wide**. On a machine you administer,
use it only if the restriction is the cause.

```sh
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
parry --guard
```

After exiting Parry, restore the previous value with
`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=1` if it was 1.
If the key is missing, skip this workaround. Restart Parry after changing
sandbox permissions so it probes again.

### Why is the Windows profile missing or closing immediately?

For **parry (native)**, check the executable path in
`%LOCALAPPDATA%\Microsoft\Windows Terminal\Fragments\parry\parry-native.json`.
Run the native installer again if you moved the executable.

For the WSL2 profile, run these checks in Windows PowerShell.

```powershell
wsl.exe -l -v
wsl.exe -d Ubuntu -- bash -lc "type -P parry"
wsl.exe -d Ubuntu -- bash -lc "exec parry --version"
Test-Path (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows Terminal\Fragments\parry\parry.json')
```

The distribution name must be `Ubuntu`. If the executable is missing from the
login shell, add `export PATH="$HOME/.local/bin:$PATH"` to the Ubuntu login
file described in [First launch](#first-launch). Rerun the [installer](#windows-terminal-desktop-setup)
from the Windows account that runs Terminal, then close and reopen all windows.

### How do I inspect the audit trail?

Run `:audit` inside Parry to see the path. From a regular shell, inspect and
verify the redacted JSON Lines after a command has run.

```sh
tail -n 10 "$HOME/.parry/audit.jsonl"
parry audit verify
```

The directory uses `0700` and the log uses `0600`. Save the printed checkpoint
hash separately. To check for rollback through that record, pass the hash as the
last argument to `parry audit verify`. An intact earlier prefix can verify on its
own. See [audit limits](guard.md#check-the-audit-trail).

## Reproduce the benchmarks

The [README](../README.md#v040-measurements) uses the verified Linux amd64
v0.4.0 release binary for startup and memory. Tests and microbenchmarks used
the same Go sources at `0e399e4` with Go 1.26.12 on WSL2 Ubuntu 24.04.
From the repository root, with that binary installed in `~/.local/bin`,
Python 3.10+ and working Bubblewrap, run

```sh
python3 eval/guard_bench.py "$HOME/.local/bin/parry" /tmp/parry-bench.csv
go test -run '^$' -bench 'BenchmarkAnalyze/' -benchtime=500ms -count=3 ./internal/safety
go test -run '^$' -bench 'BenchmarkClassify/' -benchtime=500ms -count=3 ./internal/router
go test -race -count=1 ./...
go test -count=1 -run '^TestGuardCorpus$' -v ./eval
go run ./eval
go test -run '^$' -fuzz=FuzzAnalyze -fuzztime=30s ./internal/safety
```

The [harness](../eval/guard_bench.py) starts 30 processes per mode on the
Linux filesystem, measures to the first piped prompt and samples wrapper
RSS after 150 ms. The [AST](../internal/safety/fuzz_test.go) and
[routing](../internal/router/router_test.go) figures use the median of three
runs per input. The race count includes top-level tests and fuzz seed suites.
Fuzz throughput varies with the host and seed cache. The [350-command corpus](../eval/guard.tsv)
measures this classifier on fixed labels, without running the commands.
