use super::*;
use crate::vt::Alacritty;
use serde_json::{Value, json};
use std::time::Instant;

fn app() -> AppState {
    let mut a = AppState::new(Box::new(Alacritty::new(40, 6)));
    a.apply(Update::Connected(de(session("ro"))));
    a
}

fn de<T: serde::de::DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).unwrap()
}

fn session(mode: &str) -> Value {
    json!({"mode": mode, "cwd": "/work", "sandbox": "bwrap", "sandbox_available": true})
}

fn review(tier: &str, policy: &str, approval: bool) -> Review {
    de(json!({
        "command": "rm -rf ./dist",
        "verdict": {
            "risk_tier": tier, "approval_policy": policy,
            "parsed_binaries": ["rm"], "detected_hazards": null,
            "reasons": ["Destructive command: rm"], "blocked_in_readonly_mode": false
        },
        "mode": "rw", "cwd": "/work", "sandbox": "bwrap", "sandboxed": false,
        "approval_id": if approval { json!("secret-id") } else { Value::Null },
        "confirmation": "yes", "reason": null
    }))
}

fn with_card(tier: &str, policy: &str, approval: bool) -> AppState {
    let mut a = app();
    a.apply(Update::Reviewed(review(tier, policy, approval)));
    arm(&mut a);
    a
}

fn arm(a: &mut AppState) {
    let c = a.card.as_mut().unwrap();
    c.shown = Instant::now() - ARM_DELAY;
}

fn screen(a: &AppState) -> String {
    a.vt.rows()
        .iter()
        .map(|r| r.iter().map(|s| s.text.as_str()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn mode_toggle_cycles_and_waits_for_daemon() {
    let mut a = app();
    assert!(matches!(
        a.key(Key::ToggleMode),
        Some(Request::SetMode(Mode::Rw))
    ));
    // Busy until the daemon confirms; a second toggle is ignored.
    assert!(a.toggle_mode().is_none());
    assert_eq!(a.mode, Mode::Ro, "mode only changes on daemon reply");
    a.apply(Update::Mode(de(session("rw"))));
    assert_eq!((a.mode, a.busy), (Mode::Rw, Busy::Idle));
    assert!(matches!(
        a.toggle_mode(),
        Some(Request::SetMode(Mode::Plan))
    ));
    a.apply(Update::Mode(de(session("plan"))));
    assert!(matches!(a.toggle_mode(), Some(Request::SetMode(Mode::Ro))));
}

#[test]
fn mode_toggle_clears_card_and_needs_connection() {
    let mut a = with_card("READ_ONLY", "confirm_yn", true);
    assert!(a.toggle_mode().is_some());
    assert!(a.card.is_none(), "set_mode invalidates approvals");
    let mut d = AppState::new(Box::new(Alacritty::new(10, 2)));
    assert!(d.toggle_mode().is_none(), "no toggle while connecting");
}

#[test]
fn builtins_route_to_set_mode() {
    let mut a = app();
    a.input = ":rw".into();
    assert!(matches!(a.submit(), Some(Request::Route(_))));
    let r = a.apply(Update::Routed(de(
        json!({"kind":"builtin","payload":":rw","cwd":"/work","mode":"ro"}),
    )));
    assert!(matches!(r, Some(Request::SetMode(Mode::Rw))));
    assert!(
        a.apply(Update::Routed(de(
            json!({"kind":"builtin","payload":":audit","cwd":"/work","mode":"ro"}),
        )))
        .is_none()
    );
    assert_eq!(a.busy, Busy::Idle);
    assert!(a.notice.as_deref().unwrap().contains("CLI only"));
}

#[test]
fn readonly_card_confirms_with_yes_and_enter_default() {
    let mut a = with_card("READ_ONLY", "confirm_yn", true);
    let card = a.card.as_ref().unwrap();
    assert_eq!(card.gate(), Gate::Confirm { default_yes: true });
    assert_eq!(card.badge(), Some(("READ_ONLY", Tone::ReadOnly)));
    match a.key(Key::Enter) {
        Some(Request::Run {
            review,
            confirmation,
        }) => {
            assert_eq!(confirmation, "yes");
            assert_eq!(review.command, "rm -rf ./dist");
        }
        other => panic!("{other:?}"),
    }
    assert!(a.card.is_none() && a.busy == Busy::Running);
    assert!(a.approve().is_none(), "review is single-use");
}

#[test]
fn mutating_card_defaults_to_no() {
    let mut a = with_card("MUTATING", "confirm_yn", true);
    assert_eq!(
        a.card.as_ref().unwrap().badge(),
        Some(("MUTATING", Tone::Mutating))
    );
    assert!(a.key(Key::Enter).is_none(), "bare Enter denies [y/N]");
    assert!(a.card.is_none());
    assert!(a.notice.as_deref().unwrap().starts_with("Denied"));

    let mut a = with_card("MUTATING", "confirm_yn", true);
    assert!(a.key(Key::Text("x")).is_none(), "stray keys do nothing");
    assert!(matches!(
        a.key(Key::Text("y")),
        Some(Request::Run {
            confirmation: "yes",
            ..
        })
    ));
}

#[test]
fn destructive_card_requires_exact_confirm() {
    let mut a = with_card("DESTRUCTIVE", "type_confirm", true);
    assert_eq!(
        a.card.as_ref().unwrap().badge(),
        Some(("DESTRUCTIVE", Tone::Destructive))
    );
    assert!(a.key(Key::Text("y")).is_none(), "y is not consent here");
    assert!(a.key(Key::Enter).is_none());
    assert!(a.card.is_some(), "Enter does not dismiss before CONFIRM");
    for c in ["c", "o", "n", "f", "i", "r", "m"] {
        a.key(Key::Text(c));
    }
    a.key(Key::Backspace);
    assert_eq!(a.card.as_ref().unwrap().typed, "yconfir");
    assert_eq!(
        a.card.as_ref().unwrap().gate(),
        Gate::TypeConfirm { ready: false }
    );
    a.card.as_mut().unwrap().typed = "CONFIRM".into();
    assert!(matches!(
        a.key(Key::Enter),
        Some(Request::Run {
            confirmation: "CONFIRM",
            ..
        })
    ));
}

#[test]
fn unknown_escalated_also_requires_confirm() {
    let a = with_card("UNKNOWN_ESCALATED", "confirm_yn", true);
    assert_eq!(
        a.card.as_ref().unwrap().gate(),
        Gate::TypeConfirm { ready: false }
    );
}

#[test]
fn hard_block_never_approves() {
    let mut a = with_card("DESTRUCTIVE", "hard_block", true);
    let card = a.card.as_mut().unwrap();
    assert_eq!(card.badge(), Some(("BLOCKED", Tone::Destructive)));
    card.typed = "CONFIRM".into();
    assert!(matches!(card.gate(), Gate::Blocked(m) if m.contains("rm")));
    assert!(a.approve().is_none());
    assert!(a.key(Key::Text("y")).is_none());
    assert!(a.key(Key::Enter).is_none());
    assert!(a.card.is_none(), "Enter dismisses a blocked card");
}

#[test]
fn missing_approval_id_blocks_any_tier() {
    // Plan mode and refusals return a review with no approval ID.
    let mut a = with_card("READ_ONLY", "auto_allow", false);
    assert!(matches!(a.card.as_ref().unwrap().gate(), Gate::Blocked(_)));
    assert!(a.approve().is_none());
}

#[test]
fn shell_routes_to_analyze_and_ai_to_plan() {
    let mut a = app();
    a.input = "  ls -la ".into();
    assert!(matches!(a.key(Key::Enter), Some(Request::Route(l)) if l == "ls -la"));
    assert!(screen(&a).contains("[RO] parry ❯ ls -la"));
    assert!(a.submit().is_none(), "one request at a time");
    let r = a.apply(Update::Routed(de(
        json!({"kind":"shell","payload":"ls -la","cwd":"/work","mode":"ro"}),
    )));
    assert!(matches!(r, Some(Request::Analyze(c)) if c == "ls -la"));
    let r = a.apply(Update::Routed(de(
        json!({"kind":"ai","payload":"list files","cwd":"/work","mode":"ro"}),
    )));
    assert!(matches!(r, Some(Request::Plan(p)) if p == "list files"));
}

#[test]
fn plan_card_carries_tokens_and_clarification() {
    let mut a = app();
    let plan = json!({
        "plan": {
            "needs_clarification": false, "clarification_question": null, "target_os": "linux",
            "summary": "List files", "is_two_phase": false, "discovery_command": null,
            "command": "ls -la", "dry_run_command": null, "rollback_hint": null,
            "tokens": [{"token":"-la","role":"flag","explanation":"Show all files in long format"}],
            "model_risk_hint": "READ_ONLY"
        },
        "review": null
    });
    a.apply(Update::Planned(de(plan.clone())));
    let card = a.card.as_ref().unwrap();
    assert_eq!(card.summary.as_deref(), Some("List files"));
    assert_eq!(card.tokens[0].token, "-la");
    assert!(
        matches!(card.gate(), Gate::Blocked(_)),
        "no review, nothing to approve"
    );

    let mut q = plan;
    q["plan"]["needs_clarification"] = json!(true);
    q["plan"]["clarification_question"] = json!("Which folder?");
    a.apply(Update::Planned(de(q)));
    assert_eq!(
        a.card.as_ref().unwrap().clarification.as_deref(),
        Some("Which folder?")
    );
}

#[test]
fn streamed_output_reaches_terminal_and_finish_resets() {
    let mut a = with_card("READ_ONLY", "confirm_yn", true);
    a.approve();
    a.apply(Update::Stdout("one\ntwo\n".into()));
    a.apply(Update::Stderr("bad\n".into()));
    let s = screen(&a);
    assert!(s.contains("one\ntwo\nbad"), "{s}");
    let red =
        a.vt.rows()
            .iter()
            .flatten()
            .find(|s| s.text == "bad")
            .unwrap()
            .fg;
    assert_eq!(red, 0xF87171, "stderr tinted");
    a.apply(Update::Finished(de(json!({
        "exit_code": 1, "cwd": "/work/sub", "timed_out": false, "canceled": false,
        "can_diagnose": false
    }))));
    assert_eq!(
        (a.busy, a.last_exit, a.cwd.as_str()),
        (Busy::Idle, Some(1), "/work/sub")
    );
}

#[test]
fn ctrl_c_cancels_denies_or_clears() {
    let mut a = with_card("READ_ONLY", "confirm_yn", true);
    a.approve();
    assert!(matches!(a.key(Key::CtrlC), Some(Request::Cancel)));
    a.apply(Update::Disconnected(
        "Canceled. New session in [RO].".into(),
    ));
    assert_eq!(a.busy, Busy::Idle);
    assert!(matches!(a.conn, Conn::Disconnected(_)));

    let mut a = with_card("MUTATING", "confirm_yn", true);
    assert!(a.key(Key::CtrlC).is_none());
    assert!(a.card.is_none());

    a.input = "half typed".into();
    a.key(Key::CtrlC);
    assert!(a.input.is_empty());
}

#[test]
fn disconnect_drops_pending_card() {
    let mut a = with_card("READ_ONLY", "confirm_yn", true);
    a.apply(Update::Disconnected("parryd exited".into()));
    assert!(a.card.is_none() && a.approve().is_none());
}

#[test]
fn server_error_returns_to_idle() {
    let mut a = app();
    a.input = "ls".into();
    a.submit();
    a.apply(Update::Failed(
        "parryd (-32003): planner unreachable".into(),
    ));
    assert_eq!(a.busy, Busy::Idle);
    assert!(a.notice.as_deref().unwrap().contains("-32003"));
}

#[test]
fn typeahead_cannot_approve_fresh_card() {
    let mut a = app();
    a.apply(Update::Reviewed(review("MUTATING", "confirm_yn", true)));
    assert!(a.key(Key::Text("y")).is_none());
    assert!(a.key(Key::Enter).is_none());
    assert!(a.approve().is_none(), "click before arming does nothing");
    assert!(a.card.is_some(), "unarmed keys neither approve nor deny");
    assert!(a.key(Key::Escape).is_none());
    assert!(a.card.is_none(), "Esc always dismisses");

    let mut a = app();
    a.apply(Update::Reviewed(review(
        "DESTRUCTIVE",
        "type_confirm",
        true,
    )));
    a.key(Key::Text("C"));
    assert!(
        a.card.as_ref().unwrap().typed.is_empty(),
        "typed buffer ignores typeahead"
    );
    arm(&mut a);
    assert!(a.key(Key::Text("y")).is_none());
    assert_eq!(a.card.as_ref().unwrap().typed, "y");
}

#[test]
fn keys_while_waiting_are_dropped() {
    let mut a = app();
    a.input = "ls".into();
    a.submit();
    a.key(Key::Text("y"));
    a.key(Key::Enter);
    assert!(a.input.is_empty());
    assert_eq!(a.busy, Busy::Waiting);
}

#[test]
fn visible_escapes_controls_and_bidi() {
    assert_eq!(visible("rm a\nrm b\t\x1b[2J"), "rm a\\nrm b\\t\\u{001b}[2J");
    assert_eq!(visible("ls \u{202e}fdp.exe"), "ls \\u{202e}fdp.exe");
    assert_eq!(visible("echo héllo ❯"), "echo héllo ❯");
}
