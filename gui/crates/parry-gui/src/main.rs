//! GPUI window: status strip, terminal viewport, safety card, input bar.
//! Rendering only; decisions live in `state` (headless-tested) and parryd.

use gpui::{
    App, Bounds, Context, Div, FocusHandle, FontWeight, KeyDownEvent, ScrollEvent, Stateful,
    TitlebarOptions, Window, WindowBounds, WindowOptions, div, prelude::*, px, rgb, size,
};
use parry_gui::{
    state::{
        AppState, Busy, Card, Conn, Gate, Key, Request, Tone, mode_label, policy_name, visible,
    },
    vt::{Alacritty, FG},
    worker::Worker,
};
use parry_rpc::Mode;
use std::{path::PathBuf, time::Duration};

// docs/DESIGN.md §2, dark terminal column.
const ACCENT: u32 = 0x38BDF8;
const RO: u32 = 0x4ADE80;
const MUT: u32 = 0xFBBF24;
const DES: u32 = 0xF87171;
const MODE_RO: u32 = 0x60A5FA;
const MUTED: u32 = 0x94A3B8;
const BORDER: u32 = 0x334155;
const BG: u32 = 0x0F172A;
const STRIP: u32 = 0x111827;

const FONT: &str = "DejaVu Sans Mono";
const FONT_PX: f32 = 14.;
const LINE_PX: f32 = 18.;
const CELL_PX: f32 = 8.4; // ponytail: approximate monospace advance; measure glyphs if grids drift.

struct ParryView {
    state: AppState,
    worker: Worker,
    focus: FocusHandle,
}

impl ParryView {
    fn send(&mut self, req: Option<Request>, cx: &mut Context<Self>) {
        if let Some(req) = req {
            self.worker.send(req);
        }
        cx.notify();
    }

    fn drain(&mut self, cx: &mut Context<Self>) {
        let mut changed = false;
        // Bounded per tick so a firehose (`yes`) cannot starve Ctrl+C.
        for _ in 0..256 {
            let Ok(update) = self.worker.rx.try_recv() else {
                break;
            };
            changed = true;
            if let Some(req) = self.state.apply(update) {
                self.worker.send(req);
            }
        }
        if changed {
            cx.notify();
        }
    }

    fn on_key(&mut self, ev: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        if ev.is_held && self.state.card.is_some() {
            return; // Auto-repeat never answers a safety card.
        }
        let k = &ev.keystroke;
        let m = k.modifiers;
        let key = match k.key.as_str() {
            "c" if m.control => Key::CtrlC,
            "m" if m.control => Key::ToggleMode,
            "enter" => Key::Enter,
            "escape" => Key::Escape,
            "backspace" => Key::Backspace,
            _ if m.control || m.alt || m.platform => return,
            _ => match &k.key_char {
                Some(t) if !t.chars().any(char::is_control) => Key::Text(t),
                _ => return,
            },
        };
        let req = self.state.key(key);
        self.send(req, cx);
    }

    fn status(&self, cx: &mut Context<Self>) -> Div {
        let s = &self.state;
        let (mode_fg, hint) = match s.mode {
            Mode::Ro => (MODE_RO, "locked read-only"),
            Mode::Rw => (RO, "read-write"),
            Mode::Plan => (MUT, "plan only"),
        };
        let (dot, conn) = match &s.conn {
            Conn::Connecting => (MUT, "connecting".to_string()),
            Conn::Connected => (RO, "parryd connected".to_string()),
            Conn::Disconnected(_) => (DES, "parryd disconnected".to_string()),
        };
        let mut strip = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_3()
            .h(px(24.))
            .px_2()
            .bg(rgb(STRIP))
            .text_color(rgb(MUTED))
            .child(
                div()
                    .id("mode")
                    .cursor_pointer()
                    .font_weight(FontWeight::BOLD)
                    .text_color(rgb(mode_fg))
                    .child(format!("[{}]", mode_label(s.mode)))
                    .on_click(cx.listener(|this, _, _, cx| {
                        let req = this.state.toggle_mode();
                        this.send(req, cx);
                    })),
            )
            .child(format!("{hint} · Ctrl+M"))
            .child(div().text_color(rgb(dot)).child(format!("● {conn}")))
            .child(format!(
                "sandbox: {}",
                if s.sandbox.is_empty() {
                    "?"
                } else {
                    &s.sandbox
                }
            ))
            .child(
                div()
                    .flex_1()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .child(s.cwd.clone()),
            );
        if s.busy != Busy::Idle {
            strip = strip.child(
                div()
                    .id("cancel")
                    .cursor_pointer()
                    .px_2()
                    .bg(rgb(BORDER))
                    .text_color(rgb(FG))
                    .child("Cancel (Ctrl+C)")
                    .on_click(cx.listener(|this, _, _, cx| {
                        let req = this.state.interrupt();
                        this.send(req, cx);
                    })),
            );
        }
        strip
    }

    fn terminal(&mut self, window: &Window, cx: &mut Context<Self>) -> Stateful<Div> {
        // Fit the VT grid to the space between the strip and the input bar.
        let vp = window.viewport_size();
        let card_rows = if self.state.card.is_some() { 12. } else { 0. };
        let rows = ((f32::from(vp.height) - 24. - 30.) / LINE_PX - card_rows).max(3.) as usize;
        let cols = ((f32::from(vp.width) - 16.) / CELL_PX).max(20.) as usize;
        self.state.vt.resize(cols, rows);
        let mut rows = self.state.vt.rows();
        while rows.last().is_some_and(Vec::is_empty) {
            rows.pop();
        }
        let lines = rows.into_iter().map(|spans| {
            div()
                .flex()
                .flex_row()
                .h(px(LINE_PX))
                .whitespace_nowrap()
                .children(spans.into_iter().map(|s| {
                    let mut d = div().text_color(rgb(s.fg)).child(s.text);
                    if let Some(bg) = s.bg {
                        d = d.bg(rgb(bg));
                    }
                    if s.bold {
                        d = d.font_weight(FontWeight::BOLD);
                    }
                    d
                }))
        });
        div()
            .id("terminal")
            .flex_1()
            .flex()
            .flex_col()
            .justify_end() // Newest output stays visible; overflow clips the top.
            .px_2()
            .overflow_hidden()
            .children(lines)
            .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                let dy = f32::from(ev.delta.pixel_delta(px(LINE_PX)).y);
                this.state.vt.scroll((dy / LINE_PX).round() as i32);
                cx.notify();
            }))
    }

    fn card(&self, card: &Card, cx: &mut Context<Self>) -> Stateful<Div> {
        let gate = card.gate();
        let (badge, tone) = card.badge().unwrap_or(("PLAN", Tone::Mutating));
        let bar = match tone {
            Tone::ReadOnly => RO,
            Tone::Mutating => MUT,
            Tone::Destructive => DES,
        };
        let row = |label: &str, value: String| {
            div()
                .flex()
                .flex_row()
                .gap_2()
                .child(
                    div()
                        .w(px(80.))
                        .text_color(rgb(MUTED))
                        .child(label.to_string()),
                )
                .child(div().flex_1().child(value))
        };
        let mut body = div().flex().flex_col().gap_1().max_w(px(100. * CELL_PX));
        if let Some(q) = &card.clarification {
            body = body.child(row("Clarify", visible(q)));
        }
        if let Some(r) = &card.review {
            body = body.child(
                row("Proposed", visible(&r.command))
                    .font_weight(FontWeight::BOLD)
                    .text_color(rgb(ACCENT)),
            );
        }
        if let Some(s) = &card.summary {
            body = body.child(row("Summary", visible(s)));
        }
        if let Some(rb) = &card.rollback {
            body = body.child(row("Rollback", visible(rb)).text_color(rgb(MUTED)));
        }
        for t in &card.tokens {
            body = body.child(
                div()
                    .flex()
                    .flex_row()
                    .gap_2()
                    .pl_4()
                    .child(
                        div()
                            .w(px(160.))
                            .font_weight(FontWeight::BOLD)
                            .child(visible(&t.token)),
                    )
                    .child(
                        div()
                            .w(px(110.))
                            .text_color(rgb(MUTED))
                            .child(format!("({})", t.role)),
                    )
                    .child(visible(&t.explanation)),
            );
        }
        if let Some(r) = &card.review {
            let v = &r.verdict;
            body = body
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap_2()
                        .child(
                            div()
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(bar))
                                .child(format!("[{badge}]")),
                        )
                        .child(div().text_color(rgb(MUTED)).child(format!(
                            "policy={} · mode={} · sandbox={}{} · cwd={}",
                            policy_name(v.approval_policy),
                            mode_label(r.mode),
                            r.sandbox,
                            if r.sandboxed { " (sandboxed)" } else { "" },
                            r.cwd
                        ))),
                )
                .children(
                    v.reasons
                        .iter()
                        .flatten()
                        .map(|why| div().pl_4().text_color(rgb(bar)).child(format!("! {why}"))),
                );
        }
        body = body.child(self.actions(&gate, r_cmd(card), cx));
        div()
            .id("card")
            .max_h(px(LINE_PX * 16.))
            .overflow_y_scroll()
            .flex()
            .flex_row()
            .mx_2()
            .my_1()
            .child(div().w(px(3.)).mr_2().bg(rgb(bar)))
            .child(body)
    }

    fn actions(&self, gate: &Gate, cmd: String, cx: &mut Context<Self>) -> Div {
        let button = |id: &'static str, label: &str, fg: u32, enabled: bool| {
            div()
                .id(id)
                .px_3()
                .border_1()
                .border_color(rgb(if enabled { fg } else { BORDER }))
                .text_color(rgb(if enabled { fg } else { MUTED }))
                .when(enabled, |d| d.cursor_pointer())
                .child(label.to_string())
        };
        let approve = |enabled: bool, fg: u32| {
            button("approve", "Approve", fg, enabled).on_click(cx.listener(|this, _, _, cx| {
                let req = this.state.approve();
                this.send(req, cx);
            }))
        };
        let deny =
            button("deny", "Deny (Esc)", FG, true).on_click(cx.listener(|this, _, _, cx| {
                this.state.deny();
                cx.notify();
            }));
        let row = div().flex().flex_row().items_center().gap_2();
        match gate {
            Gate::Blocked(why) => row
                .child(div().text_color(rgb(DES)).child(why.clone()))
                .child(approve(false, DES))
                .child(
                    button("dismiss", "Dismiss (Esc)", FG, true).on_click(cx.listener(
                        |this, _, _, cx| {
                            this.state.card = None;
                            cx.notify();
                        },
                    )),
                ),
            Gate::Confirm { default_yes } => row
                .child(approve(true, if *default_yes { RO } else { MUT }))
                .child(deny)
                .child(div().text_color(rgb(MUTED)).child(if *default_yes {
                    "[Y/n]"
                } else {
                    "[y/N]"
                })),
            Gate::TypeConfirm { ready } => {
                let typed = self
                    .state
                    .card
                    .as_ref()
                    .map(|c| c.typed.clone())
                    .unwrap_or_default();
                row.child(
                    div()
                        .text_color(rgb(DES))
                        .child(format!("Type CONFIRM to run \"{cmd}\":")),
                )
                .child(
                    div()
                        .min_w(px(90.))
                        .px_1()
                        .border_1()
                        .border_color(rgb(DES))
                        .child(format!("{typed}▏")),
                )
                .child(approve(*ready, DES))
                .child(deny)
            }
        }
    }

    fn input(&self) -> Div {
        let s = &self.state;
        let exit = match s.last_exit {
            Some(c) if c != 0 => format!(" (exit {c})"),
            _ => String::new(),
        };
        let hint = match (s.busy, s.card.is_some()) {
            (Busy::Running, _) => "running… Ctrl+C cancels",
            (Busy::Waiting, _) => "waiting for parryd…",
            (_, true) => "review the card above",
            _ => "",
        };
        div()
            .flex()
            .flex_col()
            .px_2()
            .border_t_1()
            .border_color(rgb(BORDER))
            .when_some(s.notice.clone(), |d, n| {
                d.child(div().text_color(rgb(MUT)).child(n))
            })
            .child(
                div()
                    .flex()
                    .flex_row()
                    .h(px(30.))
                    .items_center()
                    .child(
                        div()
                            .text_color(rgb(ACCENT))
                            .font_weight(FontWeight::BOLD)
                            .child(format!("[{}] parry{exit} ❯ ", mode_label(s.mode))),
                    )
                    .child(format!("{}▏", s.input))
                    .child(div().ml_4().text_color(rgb(MUTED)).child(hint)),
            )
    }
}

fn r_cmd(card: &Card) -> String {
    card.review
        .as_ref()
        .map(|r| visible(&r.command))
        .unwrap_or_default()
}

impl Render for ParryView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let terminal = self.terminal(window, cx);
        let card = self.state.card.as_ref().map(|c| self.card(c, cx));
        div()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key))
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(BG))
            .text_color(rgb(FG))
            .font_family(FONT)
            .text_size(px(FONT_PX))
            .line_height(px(LINE_PX))
            .child(self.status(cx))
            .child(terminal)
            .children(card)
            .child(self.input())
    }
}

fn usage() -> ! {
    eprintln!("usage: parry-gui [--socket PATH] [--spawn-daemon]");
    std::process::exit(2);
}

fn main() {
    let (mut socket, mut spawn) = (None, false);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--socket" => socket = Some(PathBuf::from(args.next().unwrap_or_else(|| usage()))),
            "--spawn-daemon" => spawn = true,
            _ => usage(),
        }
    }
    if spawn && socket.is_some() {
        eprintln!("parry-gui: --spawn-daemon only applies to ~/.parry/parryd.sock");
        std::process::exit(2);
    }
    let worker = Worker::spawn(parry_gui::connector(socket, spawn));

    gpui_platform::application().run(move |cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1000.), px(640.)), cx);
        let opts = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some("parry".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let window = cx.open_window(opts, |window, cx| {
            cx.new(|cx| {
                let focus = cx.focus_handle();
                window.focus(&focus, cx);
                // ponytail: 16 ms poll of the worker channel; switch to an
                // async channel if idle wakeups ever show up in profiles.
                cx.spawn(async move |this, cx| {
                    loop {
                        cx.background_executor()
                            .timer(Duration::from_millis(16))
                            .await;
                        if this
                            .update(cx, |v: &mut ParryView, cx| v.drain(cx))
                            .is_err()
                        {
                            break;
                        }
                    }
                })
                .detach();
                ParryView {
                    state: AppState::new(Box::new(Alacritty::new(120, 30))),
                    worker,
                    focus,
                }
            })
        });
        // No logger is installed, so report a failed window (e.g. no usable
        // GPU surface) loudly instead of idling without one.
        cx.spawn(async move |_| {
            if let Err(e) = window.await {
                eprintln!("parry-gui: cannot open window: {e:#}");
                std::process::exit(1);
            }
        })
        .detach();
        cx.activate(true);
    });
}
