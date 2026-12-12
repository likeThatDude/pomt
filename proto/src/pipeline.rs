use std::collections::HashMap;

use crate::protocol::{Checks, RoundPlan, ServerSession, SweepPlan};
use crate::wire::{ClientMessage, PROTOCOL_VERSION, RoundChallenge, ServerMessage};
use crate::{Seed, StepKind};

#[derive(Clone, Copy, Debug)]
pub struct Schedule {
    pub session_step_ns: f64,
    pub sweep_step_ns: f64,
    pub pace_factor: f64,
    pub round_ms: f64,
    pub budget_ms: f64,
}

#[derive(Clone, Copy, Debug)]
pub struct PipelineConfig {
    pub block_count: u64,
    pub session_reads: u32,
    pub session_steps: u32,
    pub sweep: SweepPlan,
    pub checks: usize,
    pub slack_ms: f64,
    pub session_step_ns: f64,
    pub sweep_step_ns: f64,
    pub answer_ms: f64,
    pub session_ms: f64,
    pub schedule: Option<Schedule>,
    pub fill_round_ms: Option<f64>,
    pub hold_round_ms: Option<f64>,
    pub allowed_misses: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ClientOverrides {
    pub hold_seconds: Option<u64>,
    pub fill_round_ms: Option<u64>,
    pub hold_round_ms: Option<u64>,
    pub allowed_misses: Option<u32>,
}

impl ClientOverrides {
    pub fn from_query(params: &HashMap<String, String>) -> ClientOverrides {
        let bounded = |name: &str, low: u64, high: u64| params.get(name).and_then(|v| v.trim().parse::<u64>().ok()).map(|v| v.clamp(low, high));
        ClientOverrides {
            hold_seconds: bounded("hold_s", 5, 300),
            fill_round_ms: bounded("fill_ms", 50, 10_000),
            hold_round_ms: bounded("hold_ms", 50, 10_000),
            allowed_misses: bounded("misses", 0, 1000).map(|v| v as u32),
        }
    }

    pub fn apply(&self, config: &mut PipelineConfig) {
        if let Some(seconds) = self.hold_seconds {
            config.session_ms = seconds as f64 * 1000.0;
        }
        if let Some(ms) = self.fill_round_ms {
            config.fill_round_ms = Some(ms as f64);
        }
        if let Some(ms) = self.hold_round_ms {
            config.hold_round_ms = Some(ms as f64);
        }
        if let Some(misses) = self.allowed_misses {
            config.allowed_misses = misses;
        }
    }
}

const HARD_DEADLINE_FACTOR: f64 = 4.0;
const HARD_DEADLINE_MIN_EXTRA_MS: f64 = 2000.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NextRound {
    pub round: u32,
    pub challenge: Seed,
    pub plan: RoundPlan,
    pub deadline_at: f64,
    pub hard_deadline_at: f64,
}

impl NextRound {
    pub fn to_wire(&self, now: f64) -> RoundChallenge {
        RoundChallenge {
            round: self.round,
            challenge: self.challenge,
            plan: self.plan,
            deadline_ms: (self.deadline_at - now).max(0.0) as u32,
        }
    }
}

pub enum ToClient {
    Start(NextRound),
    ChecksAndNext { round: u32, checks: Checks, next: Option<NextRound> },
    Done { accepted: bool, detail: String },
}

impl ToClient {
    pub fn to_wire(&self, now: f64) -> ServerMessage {
        match self {
            ToClient::Start(next) => ServerMessage::Challenge(next.to_wire(now)),
            ToClient::ChecksAndNext { round, checks, next } => ServerMessage::ChecksAndNext {
                round: *round,
                checks: Checks {
                    steps: checks.steps.clone(),
                },
                next: next.map(|n| n.to_wire(now)),
            },
            ToClient::Done { accepted, detail } => ServerMessage::Done {
                accepted: *accepted,
                detail: detail.clone(),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Phase {
    AwaitReady,
    AwaitCommit { round: u32, deadline_at: f64, hard_deadline_at: f64 },
    AwaitAnswer { round: u32, deadline_at: f64, next: Option<NextRound> },
    Over,
}

pub struct PipelineServer {
    config: PipelineConfig,
    session: ServerSession,
    phase: Phase,
    started_at: f64,
    hold_started_at: Option<f64>,
    planned_ms: f64,
    rounds_issued: u32,
    current_plan: Option<RoundPlan>,
    rounds_verified: u32,
    session_rounds_verified: u32,
    late_rounds: u32,
    challenges: Box<dyn FnMut() -> Seed + Send>,
    outcome: Option<Result<String, String>>,
}

fn compute_ms(plan: &RoundPlan, session_step_ns: f64, sweep_step_ns: f64) -> f64 {
    let per_step = match plan.kind {
        StepKind::Sweep { .. } => sweep_step_ns,
        StepKind::Session { .. } => session_step_ns,
    };
    per_step * plan.steps as f64 / 1e6
}

fn is_session(plan: Option<RoundPlan>) -> bool {
    matches!(plan.map(|p| p.kind), Some(StepKind::Session { .. }))
}

impl PipelineServer {
    pub fn new(config: PipelineConfig, challenges: Box<dyn FnMut() -> Seed + Send>) -> Result<PipelineServer, String> {
        let session = ServerSession::new(config.block_count, config.session_reads, config.session_steps, config.sweep)?;
        Ok(PipelineServer {
            config,
            session,
            phase: Phase::AwaitReady,
            started_at: 0.0,
            hold_started_at: None,
            planned_ms: 0.0,
            rounds_issued: 0,
            current_plan: None,
            rounds_verified: 0,
            session_rounds_verified: 0,
            late_rounds: 0,
            challenges,
            outcome: None,
        })
    }

    pub fn seed(&self) -> Seed {
        self.session.seed()
    }

    pub fn outcome(&self) -> Option<&Result<String, String>> {
        self.outcome.as_ref()
    }

    pub fn accepted(&self) -> bool {
        matches!(self.outcome, Some(Ok(_)))
    }

    pub fn rounds_verified(&self) -> u32 {
        self.rounds_verified
    }

    pub fn session_rounds_verified(&self) -> u32 {
        self.session_rounds_verified
    }

    pub fn late_rounds(&self) -> u32 {
        self.late_rounds
    }

    pub fn hold_started_at(&self) -> Option<f64> {
        self.hold_started_at
    }

    pub fn deadline_at(&self) -> Option<f64> {
        match self.phase {
            Phase::AwaitCommit { hard_deadline_at, .. } => Some(hard_deadline_at),
            Phase::AwaitAnswer { deadline_at, .. } => Some(deadline_at),
            Phase::AwaitReady | Phase::Over => None,
        }
    }

    fn fail(&mut self, reason: String) -> Vec<ToClient> {
        self.phase = Phase::Over;
        if self.outcome.is_none() {
            self.outcome = Some(Err(reason.clone()));
        }
        vec![ToClient::Done {
            accepted: false,
            detail: reason,
        }]
    }

    fn issue(&mut self, now: f64) -> NextRound {
        let plan = self.session.next_plan();
        if matches!(plan.kind, StepKind::Session { .. }) && self.hold_started_at.is_none() {
            self.hold_started_at = Some(now);
        }
        let config = &self.config;
        let fixed_ms = match plan.kind {
            StepKind::Sweep { .. } => config.fill_round_ms,
            StepKind::Session { .. } => config.hold_round_ms,
        };
        let mut deadline_at = now + fixed_ms.unwrap_or(config.slack_ms + compute_ms(&plan, config.session_step_ns, config.sweep_step_ns));
        if let Some(schedule) = config.schedule {
            self.planned_ms += schedule.pace_factor * compute_ms(&plan, schedule.session_step_ns, schedule.sweep_step_ns) + schedule.round_ms;
            if fixed_ms.is_none() {
                deadline_at = deadline_at.min(self.started_at + self.planned_ms + schedule.budget_ms);
            }
        }
        let soft_ms = deadline_at - now;
        let hard_deadline_at = if config.allowed_misses == 0 {
            deadline_at
        } else {
            now + (soft_ms * HARD_DEADLINE_FACTOR).max(soft_ms + HARD_DEADLINE_MIN_EXTRA_MS)
        };
        let round = self.rounds_issued;
        self.rounds_issued += 1;
        NextRound {
            round,
            challenge: (self.challenges)(),
            plan,
            deadline_at,
            hard_deadline_at,
        }
    }

    fn start_issued_round(&mut self, issued: &NextRound) -> Result<(), String> {
        let plan = self.session.begin_round(&issued.challenge)?;
        if plan != issued.plan {
            return Err("internal: plan changed between issue and start".to_string());
        }
        self.current_plan = Some(plan);
        Ok(())
    }

    pub fn tick(&mut self, now: f64) -> Vec<ToClient> {
        match self.phase {
            Phase::AwaitCommit { round, hard_deadline_at, .. } if now > hard_deadline_at => self.fail(format!("round {round}: commitment deadline missed")),
            Phase::AwaitAnswer { round, deadline_at, .. } if now > deadline_at => self.fail(format!("round {round}: answer deadline missed")),
            _ => Vec::new(),
        }
    }

    pub fn handle(&mut self, message: ClientMessage, now: f64) -> Vec<ToClient> {
        if self.phase == Phase::Over {
            return vec![ToClient::Done {
                accepted: false,
                detail: "session over".to_string(),
            }];
        }
        let timed_out = self.tick(now);
        if !timed_out.is_empty() {
            return timed_out;
        }
        match (self.phase, message) {
            (Phase::AwaitReady, ClientMessage::Ready { version }) => {
                if version != PROTOCOL_VERSION {
                    return self.fail(format!(
                        "client speaks protocol version {version}, server speaks {PROTOCOL_VERSION}; reload the page"
                    ));
                }
                self.started_at = now;
                let issued = self.issue(now);
                if let Err(e) = self.start_issued_round(&issued) {
                    return self.fail(e);
                }
                self.phase = Phase::AwaitCommit {
                    round: issued.round,
                    deadline_at: issued.deadline_at,
                    hard_deadline_at: issued.hard_deadline_at,
                };
                vec![ToClient::Start(issued)]
            }
            (Phase::AwaitCommit { round, deadline_at, .. }, ClientMessage::Commit { round: claimed, commitment }) => {
                if claimed != round {
                    return self.fail(format!("commitment for round {claimed}, expected {round}"));
                }
                if now > deadline_at {
                    self.late_rounds += 1;
                    if self.late_rounds > self.config.allowed_misses {
                        return self.fail(format!(
                            "round {round}: commitment deadline missed (опозданий {} из разрешённых {})",
                            self.late_rounds, self.config.allowed_misses
                        ));
                    }
                }
                let checks = self.session.accept_commitment(commitment, self.config.checks);
                if checks.steps.is_empty() {
                    return self.fail(format!("round {round}: commitment not accepted"));
                }
                let finished = is_session(self.current_plan) && self.hold_started_at.is_some_and(|t| now - t >= self.config.session_ms);
                let next = if finished { None } else { Some(self.issue(now)) };
                let answer_by = now + self.config.answer_ms;
                self.phase = Phase::AwaitAnswer {
                    round,
                    deadline_at: next.map_or(answer_by, |n| answer_by.min(n.hard_deadline_at)),
                    next,
                };
                vec![ToClient::ChecksAndNext { round, checks, next }]
            }
            (Phase::AwaitAnswer { round, next, .. }, ClientMessage::Answer { round: claimed, answer }) => {
                if claimed != round {
                    return self.fail(format!("answer for round {claimed}, expected {round}"));
                }
                if let Err(e) = self.session.verify(&answer) {
                    return self.fail(format!("round {round}: {e}"));
                }
                self.rounds_verified += 1;
                if is_session(self.current_plan) {
                    self.session_rounds_verified += 1;
                }
                let Some(issued) = next else {
                    self.phase = Phase::Over;
                    let detail = format!("accepted after {} rounds", self.rounds_verified);
                    self.outcome = Some(Ok(detail.clone()));
                    return vec![ToClient::Done { accepted: true, detail }];
                };
                if let Err(e) = self.start_issued_round(&issued) {
                    return self.fail(e);
                }
                self.phase = Phase::AwaitCommit {
                    round: issued.round,
                    deadline_at: issued.deadline_at,
                    hard_deadline_at: issued.hard_deadline_at,
                };
                Vec::new()
            }
            (Phase::AwaitReady, _) => self.fail("expected ready".to_string()),
            (Phase::AwaitCommit { round, .. }, _) => self.fail(format!("round {round}: expected commitment")),
            (Phase::AwaitAnswer { round, .. }, _) => self.fail(format!("round {round}: expected answer")),
            (Phase::Over, _) => self.fail("session over".to_string()),
        }
    }
}
