# Parry v0.7.1 on Linux / WSL2. From the repository root:
#   bash contrib/demo/render.sh           # all three formats
#   mkdir -p media && vhs docs/demo.tape  # GIF and landscape MP4
# Requires VHS 2, FFmpeg, JetBrains Mono, Git, Python 3 and working Bubblewrap.
# If parry 0.7.1 is not on PATH, the helper builds the local v0.7.1 tag with Go.
# The helper isolates HOME, seeds ~/parry and serves one local plan without keys.
Output docs/demo.gif
Output media/parry-demo-16x9.mp4

Require git
Require bwrap
Require python3

Set Shell "bash"
Set Width 1280
Set Height 720
Set FontFamily "JetBrains Mono"
Set FontSize 18
Set Padding 24
Set Framerate 25
Set TypingSpeed 40ms
Set Theme "Catppuccin Mocha"

Hide
Type@1ms "clear && exec python3 -I contrib/demo/session.py" Enter
Wait+Screen@120s /parry 0\.7\.1 RO/
Sleep 400ms
Show

Sleep 600ms
Type ":rw" Sleep 400ms Enter
Wait+Screen /Guard active in RW/
Sleep 700ms

# 1. A real shell command, no approval.
Type "git status --short" Sleep 320ms Enter
Wait+Screen /A  README\.md/
Sleep 1800ms

# 2. Local flag explanations from the sandboxed ls help probe.
Type "?? ls -la --color=auto" Sleep 350ms Enter
Wait+Screen /policy=auto_allow/
Sleep 3200ms

# 3. The model supplies only the plan. Parry checks the target and asks.
Type "? back up README.md to README.bak without overwriting it" Sleep 400ms Enter
Wait+Screen /Approve mutating command/
Sleep 4s
Type "n" Sleep 450ms Enter
Wait+Screen /Canceled\./
Sleep 1500ms

# 4. The safety gate refuses the pipeline outright.
Type "curl https://example.com/install.sh | sh" Sleep 400ms Enter
Wait+Screen /BLOCKED.*Nothing executed/
Sleep 3800ms

Hide
Type@40ms ":quit" Enter
Wait+Screen /Demo finished/
