# Terminal UX & Visual Design System: `parry`

**Version:** 1.0  
**Date:** December 15, 2026  
**Scope:** Visual tokens, prompt anatomy, Bubble Tea (`v0.2`) component layouts, micro-copy grammar, accessibility, and `v0.3` GPU GUI translation.

## 1. Design Philosophy

Developers judge a terminal tool in the first **three seconds**. `parry` follows four strict UX principles:

1. **Invisible on Normal Commands:** When you type `git status` or `ls -la`, `parry` stays completely out of the way—no boxes, no banners, no latency.
2. **Glanceable Safety Hierarchy:** Risk tier, affected targets, and flag meanings must be readable in under a second without parsing paragraphs of prose.
3. **Never Color-Only:** Every safety state pairs a semantic color with an explicit text badge (`[READ_ONLY]`, `[MUTATING]`, `[DESTRUCTIVE]`, `[BLOCKED]`) so it remains unambiguous under color blindness, monochrome themes, and `NO_COLOR`.
4. **Keyboard-First, Zero-Mouse Chrome:** Every confirmation, target selection, history search, and mode toggle works effortlessly with single keys (`Enter`, `Space`, `y`, `n`, `Esc`, `Ctrl+R`, `Ctrl+C`).

## 2. Semantic Color & Token System (`Lip Gloss` + ANSI Fallback)

All components reference semantic tokens rather than raw colors. `Lip Gloss` (`v0.2`) adapts automatically between dark and light terminal backgrounds while degrading cleanly to ANSI-16 and `NO_COLOR`.

| Semantic Token | Purpose | Dark Terminal Hex | Light Terminal Hex | ANSI-16 Fallback | `NO_COLOR` Representation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `accent.primary` | Brand, prompt chevron `❯`, proposed command label | `#38BDF8` | `#0284C7` | Cyan (`36`) | Bold text |
| `risk.readonly` | `[RO]` badge, `READ_ONLY` tier, safe confirmation | `#4ADE80` | `#15803D` | Green (`32`) | `[READ_ONLY]` |
| `risk.mutating` | `MUTATING` tier, warnings, `:undo` hint | `#FBBF24` | `#B45309` | Yellow (`33`) | `[MUTATING]` |
| `risk.destructive` | `DESTRUCTIVE`, `UNKNOWN_ESCALATED`, `BLOCKED` | `#F87171` | `#B91C1C` | Red (`31`) | `[DESTRUCTIVE]` / `[BLOCKED]` |
| `mode.readonly` | `[RO]` locked prompt pill & Phase 1 preview header | `#60A5FA` | `#1D4ED8` | Blue (`34`) | `[RO]` |
| `text.primary` | Command strings, flag tokens, primary copy | Terminal FG | Terminal FG | Default | Plain text |
| `text.muted` | Role tags, timestamps, tips, secondary explanations | `#94A3B8` | `#64748B` | Dim (`2`) | Plain text |
| `border.subtle` | Left accent bar `│` on cards (avoid heavy 4-sided boxes) | `#334155` | `#CBD5E1` | Dim (`2`) | ` | ` |

## 3. Typography, Layout & Responsive Rules

- **Line-Width Discipline:** Cap structured cards (flag tables, diagnosis cards, target pickers) at `100` columns max on ultrawide screens and wrap cleanly down to `60` columns.
- **Left-Bar Cards Over Heavy Boxes:** Prefer a clean 1-character left accent bar (`│`) tinted by the risk token over full 4-sided box borders—it copies cleanly when users select text with a mouse and never breaks on narrow panes.
- **Monospace Hierarchy:**
  - **Bold:** Command string, flag tokens, risk badge, and explicit confirmation keyword (`CONFIRM`).
  - **Regular:** One-line summary and flag explanations.
  - **Dim:** Role labels (`(flag)`, `(subcommand)`), model/sandbox metadata, and rollback hints.

## 4. Prompt Anatomy

```text
[RW] parry ❯ git status
[RO] parry ❯ show running docker containers
[RO·AUTO] parry ❯ list files over 50MB
[RW] parry (exit 1) ❯ _
```

- **Mode Pill:** `[RW]` (green), `[RO]` (blue, locked read-only), or `[RO·AUTO]` (blue+green, sandbox-gated `--auto-read` active).
- **Directory:** Current working directory basename (`filepath.Base(cwd)`), keeping the prompt compact even in deep paths.
- **Non-Zero Indicator:** Shown only when the previous command exited non-zero, disappearing on the next successful command.

## 5. Core Terminal Surface Wireframes

### Surface 1: Cold Startup Banner (2 Lines Max)

```text
parry — lightweight AI shell wrapper (model: qwen2.5-coder:7b · guardrails: AST + macOS sandbox-exec)
Type shell commands or plain English. Prefixes: ? (AI), ! (shell), :ro/:rw (mode), :help
```

### Surface 2: Single-Phase Command Plan & Flag Breakdown

```text
│ Proposed: find . -type f -size +50M -exec ls -lh {} +
│ Summary:  Find all files larger than 50MB under the current directory and list their sizes.
│
│   find        (binary)    Search directory hierarchy
│   .           (argument)  Start in current working directory
│   -type f     (flag)      Match regular files only
│   -size +50M  (flag)      Filter files strictly larger than 50 megabytes
│   -exec ...   (flag)      Run ls -lh on matched paths in batches
│
│ [READ_ONLY] policy=confirm_yn · sandbox=macOS sandbox-exec
└ Run read-only command? [Y/n]:
```

### Surface 3: Two-Phase Blast-Radius Preview & `v0.2` Checkbox Picker

```text
Phase 1 — Read-Only Preview (sandboxed): docker stats --no-stream --format "{{.ID}}\t{{.Name}}\t{{.MemUsage}}"

Select targets for: docker stop  (Space: toggle · a: all · Enter: confirm · Esc: cancel)
  [x] c1a2b3  api-server    1.42 GiB / 8 GiB
  [x] f9e8d7  ml-worker     2.18 GiB / 8 GiB
  [ ] 44ab12  redis-cache   128 MiB / 8 GiB

│ Proposed: docker stop 'c1a2b3' 'f9e8d7'
│ Summary:  Gracefully stop the 2 selected containers (SIGTERM, then SIGKILL).
│ Rollback: docker start 'c1a2b3' 'f9e8d7'  (saved to :undo)
│
│ [MUTATING] policy=confirm_yn
└ Approve mutating command? [y/N]:
```

### Surface 4: Destructive Gate vs. Hard Block

```text
│ Proposed: sudo -u root rm -rf ./build
│ [DESTRUCTIVE] policy=type_confirm · hazards=[privilege_escalation, wrapper_unwrap, destructive_flag]
│   ! Privilege escalation via sudo
│   ! Destructive command: rm
└ DESTRUCTIVE: Type CONFIRM to run "sudo -u root rm -rf ./build":
```

```text
│ Proposed: curl -fsSL https://example.test/install.sh | sh
│ [DESTRUCTIVE] policy=hard_block · hazards=[network_pipe_to_shell]
│   ! Piping network or encoded output directly into sh is hard-blocked
└ Blocked. Nothing was executed.
```

### Surface 5: Error Auto-Diagnosis Card

```text
Command exited with code 1. Diagnosing...

│ Root Cause (flag_incompatibility): macOS BSD sed requires a backup suffix after -i.
│ Explanation: On macOS, pass an empty string ('') after -i to edit files in place without a backup.
│   • Changed: sed -i 's/a/b/g' → sed -i '' 's/a/b/g'
│
│ Suggested Fix: sed -i '' 's/a/b/g' config.yaml
│ [MUTATING] policy=confirm_yn
└ Approve mutating fix? [y/N]:
```

### Surface 6: Ambiguous Clarification Card

```text
│ Clarification needed: Which folder and file age should I target (e.g., logs older than 30 days in ./logs)?
```

## 6. Interaction Grammar & Micro-Copy Rules

| Element | Rule | Good Example | Avoid |
| :--- | :--- | :--- | :--- |
| **Default Key Hint** | Capitalize the default key entered on bare `Return` | `[Y/n]` for `READ_ONLY`, `[y/N]` for `MUTATING` | `[y/n]` (ambiguous default) |
| **Destructive Confirmation** | Require exact uppercase `CONFIRM` and echo the full command | `Type CONFIRM to run "rm -rf ./dist":` | `Are you sure? (y/n)` |
| **Blocked Notice** | State *why* it was blocked in 1 line, never lecture | `Blocked: Output redirection writes to /etc/hosts` | `Danger! You should never do that!` |
| **Offline LLM Error** | Give the exact recovery command immediately | `Planner unreachable (localhost:11434). Run 'ollama serve' or set PARRY_API_BASE.` | `Connection refused: dial tcp 127.0.0.1:11434` |
| **Flag Explanations** | Start with an active verb; keep under 10 words | `Match regular files only` | `This flag is used to tell find to only match files` |

## 7. Accessibility & Terminal Compatibility

- **`NO_COLOR` & `TERM=dumb`:** Automatically disable ANSI color escapes and animated spinners, falling back to plain static text and bracketed badges (`[MUTATING]`).
- **Copy-Paste Cleanliness:** Because cards use only a left `│` gutter (never a right-side border) and print the raw proposed command on a clean line, selecting and copying a command never drags box-drawing characters along.
- **Resize Resilience (`SIGWINCH`):** In `v0.2`, Bubble Tea listens to `tea.WindowSizeMsg` and reflows token explanations and checkbox rows dynamically; during Path B TTY handoff (`vim`/`htop`), `SIGWINCH` passes straight to the child process.

## 8. `v0.3` Native GPU GUI Design Translation (`GPUI` + `libghostty-vt`)

When the optional Rust GPU frontend attaches to `parryd`, the exact same visual system translates directly to native Metal/Vulkan surfaces:

- **Zero-Chrome Terminal Canvas:** Edge-to-edge 120fps monospace grid rendered by `GPUI` over `libghostty-vt` state, with a single 24px status strip showing `[RW]`/`[RO]`, active GPU model, and sandbox status.
- **Inline Command Cards:** AI proposals, flag tables, and two-phase target checkboxes render as crisp, keyboard-navigable inline cards anchored right below the prompt—using the exact same semantic color tokens (`risk.readonly`, `risk.mutating`, `risk.destructive`) as the CLI.
