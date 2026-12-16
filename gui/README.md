# Rust frontend

A standalone Unix Cargo workspace with two crates:

- `parry-rpc`: a blocking, single-session client for the
  [daemon protocol](../docs/parryd.md). It contains no model, shell runner or
  policy engine.
- `parry-gui`: a GPUI 0.3.0 window over `parry-rpc`. It shows reviews and sends
  explicit consent back. Routing, policy, approvals, execution and redaction
  stay in `parryd`.

## Build and verify on WSL2 Ubuntu

Run these from the repository root with Go on PATH. Rustup is installed
user-locally with the stable toolchain, Clippy and rustfmt. Place the Cargo
target directory on the Linux filesystem, because GPUI builds slowly over `/mnt/c`.

```sh
source "$HOME/.cargo/env"
export CARGO_TARGET_DIR="$HOME/.cache/parry-gui-target"
cd gui
cargo fmt --all -- --check
env -u DISPLAY -u WAYLAND_DISPLAY cargo test   # no display needed
cargo clippy --all-targets -- -D warnings
cargo build --release -p parry-gui
```

`parry-rpc`'s integration test builds `./cmd/parryd` with CGO disabled. It
starts the daemon with a temporary HOME. The `parry-gui` tests use a scripted
socket and need no daemon or display. They still link GPUI, so the native
packages below are required. No Rust CI job exists yet.

Native packages (Ubuntu 24.04, installed and verified for Stage 6C-2):

```sh
sudo apt-get install --no-install-recommends \
  build-essential pkg-config libfontconfig1-dev libfreetype-dev \
  libwayland-dev wayland-protocols libxkbcommon-dev libxkbcommon-x11-dev \
  libx11-dev libx11-xcb-dev libxcb1-dev libvulkan-dev libgl-dev libegl-dev \
  mesa-utils vulkan-tools
```

## Run

```sh
parry-gui                        # connect to ~/.parry/parryd.sock
parry-gui --spawn-daemon         # start parryd first if the socket is down
parry-gui --socket /path/to.sock # use another private socket
```

`--spawn-daemon` starts `parryd` from the GUI's directory. It looks next to the
`parry-gui` binary first, then on PATH. The daemon keeps running after the
window closes. `parryd` listens only on the default socket, so the flag cannot
be combined with `--socket`. The socket and its directory must be owned by you
with modes 0600 and 0700.

| Key | Action |
| --- | --- |
| Enter | Submit input, or apply the card's default (`[Y/n]` read-only, `[y/N]` mutating) |
| `y` / `n` | Approve or deny a read-only or mutating card |
| type `CONFIRM`, then Enter | Approve a DESTRUCTIVE or UNKNOWN_ESCALATED card |
| Esc | Deny or dismiss the card |
| Ctrl+M or click the badge | Cycle `[RO]` → `[RW]` → `[PLAN]` with `session.set_mode` |
| Ctrl+C or Cancel | Cancel running work, otherwise deny the card or clear input |
| Mouse wheel | Scroll back through output |

Badges follow `docs/DESIGN.md`: `READ_ONLY`, `MUTATING`, `DESTRUCTIVE`,
`UNKNOWN_ESCALATED` and `BLOCKED` for `hard_block`. Approve is disabled when the
daemon issued no approval, as in plan mode, a refusal or a hard block. Cards
ignore keys for 400 ms after they appear, and auto-repeat never answers one.
Keys typed while parryd works are dropped, so typing ahead cannot approve a card.
Control and bidi characters in a command are displayed as escapes.

Cancel closes the connection, and parryd ends the child. The next command opens a
new session in `[RO]`. Nothing is replayed.

Not built yet: the two-phase target picker, `diagnose.error`, `??` explain and
clipboard paste. Use the `parry` CLI for those.

## Design notes

- `state` is the headless UI state machine. `vt` holds the `VtEngine` trait and
  the `alacritty_terminal` 0.26.0 implementation (ADR-020 in
  [Memory](../docs/Memory.md)). `worker` owns the blocking client on a thread.
  `main` only renders.
- parryd streams `\n` without a PTY, so `feed_output` adds the carriage return
  that a TTY would add.
- `libghostty-vt` is still preferred once its Zig 0.17.x build is acceptable.
  Swapping it in only changes `vt.rs`.

## WSLg status

WSLg reports Mesa llvmpipe (CPU) for both GL and Vulkan, and GPUI logs
`ZINK: failed to choose pdev`. The window opens as an `msrdc` window titled
`[WARN:COPY MODE] parry (Ubuntu)`. Its RSS was about 175 MB in that mode.
The release binary is 40.6 MB, or 29.8 MB stripped. Measure frame rate and
memory again on hardware-accelerated Linux or macOS.
