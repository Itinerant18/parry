//! Headless UI state. All policy lives in parryd: this only decides what to
//! display and which already-reviewed command the user explicitly approved.

use crate::vt::VtEngine;
use std::time::{Duration, Instant};

use parry_rpc::{
    ApprovalPolicy, CommandToken, Mode, Plan, Review, RiskTier, Route, RouteKind, RunResult,
    Session,
};

/// Work for the RPC worker. `Cancel` is handled locally by dropping the
/// connection; it is never sent over the socket.
// ponytail: a few messages per command; boxing buys nothing measurable.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Request {
    Route(String),
    SetMode(Mode),
    Analyze(String),
    Plan(String),
    Run {
        review: Review,
        confirmation: &'static str,
    },
    Cancel,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Update {
    Connected(Session),
    Disconnected(String),
    Routed(Route),
    Mode(Session),
    Reviewed(Review),
    Planned(Plan),
    Stdout(String),
    Stderr(String),
    Finished(RunResult),
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Conn {
    Connecting,
    Connected,
    Disconnected(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    Idle,
    Waiting,
    Running,
}

/// How the card may be approved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gate {
    /// No approval was issued (hard block, plan mode or refusal).
    Blocked(String),
    /// Read-only or mutating: one explicit approval, sends `yes`.
    Confirm { default_yes: bool },
    /// Destructive or unknown: Approve stays disabled until the user types
    /// the exact keyword `CONFIRM`.
    TypeConfirm { ready: bool },
}

/// Semantic tokens from docs/DESIGN.md §2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    ReadOnly,
    Mutating,
    Destructive,
}

pub struct Card {
    pub review: Option<Review>,
    pub summary: Option<String>,
    pub tokens: Vec<CommandToken>,
    pub rollback: Option<String>,
    pub clarification: Option<String>,
    pub typed: String,
    /// Approval is ignored until `ARM_DELAY` after display, so keys typed
    /// ahead for the next command cannot approve a card that just landed.
    pub shown: Instant,
}

pub const ARM_DELAY: Duration = Duration::from_millis(400);

impl Card {
    fn from_review(review: Review) -> Self {
        Self {
            review: Some(review),
            summary: None,
            tokens: Vec::new(),
            rollback: None,
            clarification: None,
            typed: String::new(),
            shown: Instant::now(),
        }
    }

    pub fn armed(&self) -> bool {
        self.shown.elapsed() >= ARM_DELAY
    }

    pub fn gate(&self) -> Gate {
        let Some(review) = &self.review else {
            return Gate::Blocked("Nothing to run.".into());
        };
        let v = &review.verdict;
        if v.approval_policy == ApprovalPolicy::HardBlock || !review.has_approval() {
            let why = review.reason.clone().or_else(|| first(&v.reasons));
            return Gate::Blocked(match why {
                Some(why) => format!("Blocked: {why}. Nothing was executed."),
                None => "Blocked. Nothing was executed.".into(),
            });
        }
        if needs_typed_confirm(v.risk_tier, v.approval_policy) {
            Gate::TypeConfirm {
                ready: self.typed == "CONFIRM",
            }
        } else {
            Gate::Confirm {
                default_yes: v.risk_tier == RiskTier::ReadOnly,
            }
        }
    }

    /// Badge text and tone. Never color-only: the text carries the tier.
    pub fn badge(&self) -> Option<(&'static str, Tone)> {
        let v = &self.review.as_ref()?.verdict;
        Some(if v.approval_policy == ApprovalPolicy::HardBlock {
            ("BLOCKED", Tone::Destructive)
        } else {
            match v.risk_tier {
                RiskTier::ReadOnly => ("READ_ONLY", Tone::ReadOnly),
                RiskTier::Mutating => ("MUTATING", Tone::Mutating),
                RiskTier::Destructive => ("DESTRUCTIVE", Tone::Destructive),
                RiskTier::UnknownEscalated => ("UNKNOWN_ESCALATED", Tone::Destructive),
            }
        })
    }
}

fn needs_typed_confirm(tier: RiskTier, policy: ApprovalPolicy) -> bool {
    matches!(tier, RiskTier::Destructive | RiskTier::UnknownEscalated)
        || policy == ApprovalPolicy::TypeConfirm
}

fn first(v: &Option<Vec<String>>) -> Option<String> {
    v.as_ref()?.first().cloned()
}

pub fn policy_name(p: ApprovalPolicy) -> &'static str {
    match p {
        ApprovalPolicy::AutoAllow => "auto_allow",
        ApprovalPolicy::ConfirmYn => "confirm_yn",
        ApprovalPolicy::TypeConfirm => "type_confirm",
        ApprovalPolicy::HardBlock => "hard_block",
    }
}

pub fn mode_label(m: Mode) -> &'static str {
    match m {
        Mode::Ro => "RO",
        Mode::Rw => "RW",
        Mode::Plan => "PLAN",
    }
}

/// Keys the view forwards. `text` is the typed character, if any.
pub enum Key<'a> {
    Enter,
    Escape,
    Backspace,
    CtrlC,
    ToggleMode,
    Text(&'a str),
}

pub struct AppState {
    pub mode: Mode,
    pub cwd: String,
    pub sandbox: String,
    pub conn: Conn,
    pub busy: Busy,
    pub input: String,
    pub card: Option<Card>,
    pub notice: Option<String>,
    pub last_exit: Option<i32>,
    pub vt: Box<dyn VtEngine>,
}

impl AppState {
    pub fn new(vt: Box<dyn VtEngine>) -> Self {
        Self {
            mode: Mode::Ro,
            cwd: String::new(),
            sandbox: String::new(),
            conn: Conn::Connecting,
            busy: Busy::Idle,
            input: String::new(),
            card: None,
            notice: None,
            last_exit: None,
            vt,
        }
    }

    pub fn submit(&mut self) -> Option<Request> {
        let line = self.input.trim().to_string();
        if line.is_empty() || self.busy != Busy::Idle {
            return None;
        }
        self.input.clear();
        self.card = None;
        self.notice = None;
        let prompt = format!(
            "\x1b[1;36m[{}] parry ❯\x1b[0m {line}\n",
            mode_label(self.mode)
        );
        self.vt.feed_output(&prompt);
        self.busy = Busy::Waiting;
        Some(Request::Route(line))
    }

    pub fn toggle_mode(&mut self) -> Option<Request> {
        if self.busy != Busy::Idle || self.conn != Conn::Connected {
            return None;
        }
        // set_mode clears daemon approvals; drop the local card to match.
        self.card = None;
        self.busy = Busy::Waiting;
        Some(Request::SetMode(match self.mode {
            Mode::Ro => Mode::Rw,
            Mode::Rw => Mode::Plan,
            Mode::Plan => Mode::Ro,
        }))
    }

    pub fn approve(&mut self) -> Option<Request> {
        let card = self.card.as_mut()?;
        if !card.armed() {
            return None;
        }
        let confirmation = match card.gate() {
            Gate::Blocked(_) | Gate::TypeConfirm { ready: false } => return None,
            Gate::TypeConfirm { ready: true } => "CONFIRM",
            Gate::Confirm { .. } => "yes",
        };
        if self.busy != Busy::Idle {
            return None;
        }
        // The review is consumed: approval is single-use on the daemon too.
        let review = card.review.take()?;
        self.card = None;
        self.busy = Busy::Running;
        Some(Request::Run {
            review,
            confirmation,
        })
    }

    pub fn deny(&mut self) {
        if self.card.take().is_some() {
            self.notice = Some("Denied. Nothing was executed.".into());
        }
    }

    /// Ctrl+C: cancel running work, else dismiss the card, else clear input.
    pub fn interrupt(&mut self) -> Option<Request> {
        if self.busy != Busy::Idle {
            return Some(Request::Cancel);
        }
        if self.card.is_some() {
            self.deny();
        } else {
            self.input.clear();
        }
        None
    }

    pub fn key(&mut self, key: Key<'_>) -> Option<Request> {
        if let Key::CtrlC = key {
            return self.interrupt();
        }
        if let Key::ToggleMode = key {
            return self.toggle_mode();
        }
        match &self.card {
            // Typeahead guard: until armed only Esc reaches the card.
            Some(c) if !c.armed() && !matches!(key, Key::Escape) => return None,
            // Keys typed while parryd works are dropped, not queued.
            None if self.busy != Busy::Idle => return None,
            _ => {}
        }
        let gate = self.card.as_ref().map(Card::gate);
        match (gate, key) {
            (None, Key::Enter) => self.submit(),
            (None, Key::Backspace) => {
                self.input.pop();
                None
            }
            (None, Key::Text(t)) => {
                self.input.push_str(t);
                None
            }
            (Some(Gate::Blocked(_)), Key::Enter | Key::Escape) => {
                self.card = None;
                None
            }
            (Some(_), Key::Escape) => {
                self.deny();
                None
            }
            (Some(Gate::Confirm { default_yes }), Key::Enter) if !default_yes => {
                self.deny();
                None
            }
            (Some(Gate::Confirm { .. }), Key::Text("y" | "Y")) | (_, Key::Enter) => self.approve(),
            (Some(Gate::Confirm { .. }), Key::Text("n" | "N")) => {
                self.deny();
                None
            }
            (Some(Gate::TypeConfirm { .. }), Key::Text(t)) => {
                self.typed().push_str(t);
                None
            }
            (Some(Gate::TypeConfirm { .. }), Key::Backspace) => {
                self.typed().pop();
                None
            }
            _ => None,
        }
    }

    fn typed(&mut self) -> &mut String {
        &mut self.card.as_mut().expect("card").typed
    }

    pub fn apply(&mut self, update: Update) -> Option<Request> {
        match update {
            Update::Connected(s) => {
                self.conn = Conn::Connected;
                self.session(s);
            }
            Update::Disconnected(why) => {
                // Reviews are bound to the session; a new one starts in ro.
                self.conn = Conn::Disconnected(why.clone());
                self.busy = Busy::Idle;
                self.card = None;
                self.notice = Some(why);
            }
            Update::Mode(s) => {
                self.busy = Busy::Idle;
                self.session(s);
            }
            Update::Routed(route) => {
                self.mode = route.mode;
                self.cwd = route.cwd;
                return self.routed(route.kind, route.payload);
            }
            Update::Reviewed(review) => {
                self.busy = Busy::Idle;
                self.card = Some(Card::from_review(review));
            }
            Update::Planned(plan) => {
                self.busy = Busy::Idle;
                let p = plan.plan;
                let mut card = match plan.review {
                    Some(r) => Card::from_review(r),
                    None => Card {
                        review: None,
                        summary: None,
                        tokens: Vec::new(),
                        rollback: None,
                        clarification: None,
                        typed: String::new(),
                        shown: Instant::now(),
                    },
                };
                card.summary = Some(p.summary).filter(|s| !s.is_empty());
                card.tokens = p.tokens.unwrap_or_default();
                card.rollback = p.rollback_hint.filter(|s| !s.is_empty());
                if p.needs_clarification {
                    card.clarification = p.clarification_question.or(Some(String::new()));
                }
                self.card = Some(card);
            }
            Update::Stdout(text) => self.vt.feed_output(&text),
            Update::Stderr(text) => self.vt.feed_output(&format!("\x1b[31m{text}\x1b[0m")),
            Update::Finished(r) => {
                self.busy = Busy::Idle;
                self.cwd = r.cwd;
                self.last_exit = Some(r.exit_code);
                self.notice = if r.timed_out {
                    Some("Timed out.".into())
                } else if r.canceled {
                    Some("Canceled.".into())
                } else if !r.targets.is_empty() {
                    Some(format!(
                        "{} targets found. Target selection is CLI-only for now.",
                        r.targets.len()
                    ))
                } else {
                    None
                };
            }
            Update::Failed(why) => {
                self.busy = Busy::Idle;
                self.notice = Some(why);
            }
        }
        None
    }

    fn routed(&mut self, kind: RouteKind, payload: String) -> Option<Request> {
        match kind {
            RouteKind::Shell if !payload.is_empty() => Some(Request::Analyze(payload)),
            RouteKind::Ai => {
                // The model call can take minutes (CPU, or an endpoint that hangs).
                self.notice = Some(
                    "Not a known command; asking the AI planner. Ctrl+C cancels. Prefix ! to run as shell.".into(),
                );
                Some(Request::Plan(payload))
            }
            RouteKind::Builtin => match payload.as_str() {
                ":ro" => Some(Request::SetMode(Mode::Ro)),
                ":rw" => Some(Request::SetMode(Mode::Rw)),
                ":plan" => Some(Request::SetMode(Mode::Plan)),
                _ => self.idle_notice(format!("{payload} is available in the parry CLI only.")),
            },
            RouteKind::Explain => {
                self.idle_notice("Explain (??) is available in the parry CLI only.".into())
            }
            RouteKind::Shell => self.idle_notice(String::new()),
        }
    }

    fn idle_notice(&mut self, msg: String) -> Option<Request> {
        self.busy = Busy::Idle;
        self.notice = Some(msg).filter(|m| !m.is_empty());
        None
    }

    fn session(&mut self, s: Session) {
        self.mode = s.mode;
        self.cwd = s.cwd;
        self.sandbox = if s.sandbox_available {
            s.sandbox
        } else {
            "none".into()
        };
    }
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;

/// Render control and format (bidi, zero-width) characters as visible
/// escapes so the card shows the exact command parryd will run.
pub fn visible(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() || is_format(c) => {
                out.push_str(&format!("\\u{{{:04x}}}", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

// ponytail: Unicode Cf subset that matters for spoofing (bidi controls,
// zero-width, BOM, soft hyphen); a full Cf table needs a new dependency.
fn is_format(c: char) -> bool {
    matches!(c, '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}'
        | '\u{feff}' | '\u{fff9}'..='\u{fffb}')
}
