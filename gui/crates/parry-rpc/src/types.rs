use serde::{Deserialize, Serialize};

#[derive(Debug, Copy, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Ro,
    Rw,
    Plan,
}

#[derive(Debug, Copy, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RouteKind {
    Ai,
    Builtin,
    Explain,
    Shell,
}

#[derive(Debug, Deserialize)]
pub struct Route {
    pub kind: RouteKind,
    pub payload: String,
    pub cwd: String,
    pub mode: Mode,
}

#[derive(Debug, Deserialize)]
pub struct Session {
    pub mode: Mode,
    pub cwd: String,
    pub sandbox: String,
    pub sandbox_available: bool,
}

#[derive(Debug, Copy, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskTier {
    ReadOnly,
    Mutating,
    Destructive,
    UnknownEscalated,
}

#[derive(Debug, Copy, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalPolicy {
    AutoAllow,
    ConfirmYn,
    TypeConfirm,
    HardBlock,
}

#[derive(Debug, Deserialize)]
pub struct Verdict {
    pub risk_tier: RiskTier,
    pub approval_policy: ApprovalPolicy,
    // Go encodes a nil slice as null, including on scrubbed reviews.
    pub parsed_binaries: Option<Vec<String>>,
    pub detected_hazards: Option<Vec<String>>,
    pub reasons: Option<Vec<String>>,
    pub blocked_in_readonly_mode: bool,
}

// Keep the daemon-issued capability out of Debug output. The client consumes
// the review on submission and never manufactures consent from the hint.
#[derive(Deserialize)]
pub(crate) struct ApprovalId(pub String);

impl std::fmt::Debug for ApprovalId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<private>")
    }
}

#[derive(Debug, Deserialize)]
pub struct Review {
    pub command: String,
    pub verdict: Verdict,
    pub mode: Mode,
    pub cwd: String,
    pub sandbox: String,
    pub sandboxed: bool,
    pub(crate) approval_id: Option<ApprovalId>,
    pub confirmation: Option<String>,
    pub reason: Option<String>,
}

impl Review {
    pub fn has_approval(&self) -> bool {
        self.approval_id.as_ref().is_some_and(|id| !id.0.is_empty())
    }
}

#[derive(Debug, Deserialize)]
pub struct Plan {
    pub plan: CommandPlan,
    pub review: Option<Review>,
}

#[derive(Debug, Deserialize)]
pub struct CommandPlan {
    pub needs_clarification: bool,
    pub clarification_question: Option<String>,
    pub target_os: String,
    pub summary: String,
    pub is_two_phase: bool,
    pub discovery_command: Option<String>,
    pub command: Option<String>,
    pub dry_run_command: Option<String>,
    pub rollback_hint: Option<String>,
    pub tokens: Option<Vec<CommandToken>>,
    pub model_risk_hint: String,
}

#[derive(Debug, Deserialize)]
pub struct CommandToken {
    pub token: String,
    pub role: String,
    pub explanation: String,
}

#[derive(Debug, Deserialize)]
pub struct Diagnosis {
    pub diagnosis: ErrorDiagnosis,
    pub review: Option<Review>,
}

#[derive(Debug, Deserialize)]
pub struct ErrorDiagnosis {
    pub error_category: String,
    pub root_cause: String,
    pub plain_explanation: String,
    pub is_auto_fixable: bool,
    pub suggested_fix_command: Option<String>,
    pub fix_diff_notes: Option<Vec<String>>,
    pub manual_next_steps: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct Target {
    pub id: String,
    pub row: String,
    pub over: bool,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct RunResult {
    pub exit_code: i32,
    pub cwd: String,
    pub timed_out: bool,
    pub canceled: bool,
    pub can_diagnose: bool,
    #[serde(default)]
    pub targets: Vec<Target>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Stdout(String),
    Stderr(String),
    Finished(RunResult),
}
