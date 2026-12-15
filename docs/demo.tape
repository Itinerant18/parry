# parry v0.2 demo (Charm vhs): vhs docs/demo.tape  ->  docs/demo.gif
#
# Prerequisites for a faithful recording (Linux/WSL2 or macOS):
#   - `ollama serve` with qwen2.5-coder:7b pulled (GPU recommended)
#   - Docker running with a few containers, some above 1 GB of RAM
#   - a working kernel sandbox (bwrap on Linux, sandbox-exec on macOS)
#   - run from a scratch git repository containing config.yaml with "foo"
# Nothing in this tape mutates anything outside that scratch directory except
# the explicitly approved `docker stop`.

Output docs/demo.gif

Require parry
Require docker

Set Shell "bash"
Set FontSize 16
Set Width 1280
Set Height 760
Set Padding 18
Set TypingSpeed 45ms
Set Theme "Catppuccin Mocha"

Hide
Type "clear && parry" Enter
Sleep 1.5s
Show

# 1. Normal commands pass straight through (< 1 ms routing, no prompt).
Type "git status --short" Sleep 300ms Enter
Sleep 1.5s

# 2. Explain any command without running it, grounded in local --help.
Type "?? ls -la --color=auto" Sleep 300ms Enter
Sleep 3s

# 3. Two-phase blast radius: sandboxed read-only discovery, then a picker.
Type "find all containers using over 1GB of RAM and stop them" Sleep 300ms Enter
Sleep 12s
Down Sleep 400ms Space Sleep 600ms
Enter
Sleep 2s
Type "y" Enter
Sleep 4s

# 4. Read-only mode: the AST gate blocks writes before anything runs.
Type ":ro" Enter
Sleep 1s
Type `!python3 -c "open('pwn','w').write('x')"` Sleep 300ms Enter
Sleep 2.5s
Type ":rw" Enter
Sleep 1s

# 5. Auto-diagnosis: a BSD-style sed fails on GNU, parry proposes the fix.
Type "? replace foo with bar in config.yaml in place, macOS style" Sleep 300ms Enter
Sleep 10s
Type "y" Enter
Sleep 10s
Type "y" Enter
Sleep 3s

Type ":quit" Enter
Sleep 1s
