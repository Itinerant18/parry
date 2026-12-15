# Rust frontend bootstrap

This standalone Unix workspace currently builds only `parry-rpc`. It connects to
`~/.parry/parryd.sock` using the [daemon protocol](../docs/parryd.md).
The client has no model, shell runner or policy engine.

## Verify in WSL2 Ubuntu

Run from the repository root with Go on PATH. Rustup was installed locally
with the minimal stable toolchain, Clippy and rustfmt.

```sh
source "$HOME/.cargo/env"
cd gui
cargo fmt --all -- --check
cargo test
cargo clippy --all-targets -- -D warnings
```

The integration test builds `./cmd/parryd` with CGO disabled, starts it with
an isolated temporary HOME and deletes the temporary directory on exit.
No running daemon or model is needed. A working kernel sandbox enables the
read-only launch test. Without one the test checks for refusal.

## Session lifecycle

Use one blocking `Client::connect()` per session on a worker thread.
Keep the same connection through routing, review and execution. Display
the daemon's exact review and obtain explicit consent before calling
`run(review, user_confirmation)`. The confirmation hint is for display only.
Consume `Event::Stdout` and `Event::Stderr` incrementally until
`Event::Finished`. A nonzero child exit is a normal result.

Dropping an unfinished execution closes the connection. For a worker
blocked on a silent call, hold the guard returned by `cancel_on_drop()`
in the owning UI and drop it to disconnect. Start a new session after
cancellation. Never replay a disconnected command automatically.

## Native prerequisites before resuming 6C-1

On Ubuntu 24.04, Rust and Cargo 1.100.1 compiled `gpui` 0.3.0.
The default `gpui_platform` 0.3.0 probe did not enable a Linux display
backend. With `features = ["wayland", "x11"]`, `yeslogic-fontconfig-sys`
could not run `pkg-config` and `freetype-sys` could not find `c++`.
Vulkan, GL, Wayland, X11 and XKB development headers were also absent.

This package set passed an APT simulation. It has not been installed or
verified by a subsequent native build.

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends \
  build-essential pkg-config libfontconfig1-dev libfreetype-dev \
  libwayland-dev wayland-protocols libxkbcommon-dev libxkbcommon-x11-dev \
  libx11-dev libx11-xcb-dev libxcb1-dev libvulkan-dev libgl-dev libegl-dev \
  mesa-utils vulkan-tools
glxinfo -B
vulkaninfo --summary
```

WSLg advertised `DISPLAY=:0` and `WAYLAND_DISPLAY=wayland-0`.
The sockets and `/dev/dxg` existed, but both renderer probes reported
Mesa llvmpipe (CPU). Check hardware acceleration again before measuring
frame rate. No GPUI window was launched.

The `ghostty-vt-sys` 0.9.0 build for libghostty-vt 1.0.1 requires
[Zig 0.17.x](https://lib.ghostty.org/vt/installing.html). Install the
matching toolchain and make `zig version` work or set `ZIG` to its binary.
The Ubuntu package probe found no Zig candidate. Retry Ghostty first.
`alacritty_terminal` 0.26.0 compiled as an isolated fallback probe.
Neither VT engine nor GPUI is linked into the RPC library.
