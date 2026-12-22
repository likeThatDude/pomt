use std::collections::HashMap;

use crate::hold_server::{HoldConfig, HoldServer};
use crate::protocol::{Checks, RoundPlan, ServerSession, SweepPlan};
use crate::wire::{ClientMessage, HoldShape, HoldStatus, PROTOCOL_VERSION, RoundChallenge, ServerMessage};
use crate::{ReadRange, RoundNumber, Seed, SessionId, StepKind};

#[derive(Clone, Copy, Debug)]
pub struct Schedule {
    pub sweep_step_ns: f64,
    pub pace_factor: f64,
    pub round_ms: f64,
    pub budget_ms: f64,
}

#[derive(Clone, Copy, Debug)]
pub struct PipelineConfig {
    pub block_count: u64,
    pub sweep: SweepPlan,
    pub checks: usize,
    pub slack_ms: f64,
    pub sweep_step_ns: f64,
    pub first_round_step_ns: f64,
    pub answer_ms: f64,
    pub schedule: Option<Schedule>,
    pub fill_round_ms: Option<f64>,
    pub hold: HoldConfig,
}

impl PipelineConfig {
    pub fn hold_shape(&self) -> HoldShape {
        HoldShape {
            reads: self.hold.reads,
            mini_steps: self.hold.mini_steps,
            macro_steps: self.hold.macro_steps,
            period_us: (self.hold.period_ms * 1000.0).round() as u32,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ClientOverrides {
    pub hold_seconds: Option<u64>,
    pub fill_round_ms: Option<u64>,
    pub window_min_ms: Option<u64>,
    pub window_max_ms: Option<u64>,
    pub fee: Option<f64>,
    pub stretch_max: Option<f64>,
}

impl ClientOverrides {
    pub fn from_query(params: &HashMap<String, String>) -> ClientOverrides {
        let bounded = |name: &str, low: u64, high: u64| params.get(name).and_then(|v| v.trim().parse::<u64>().ok()).map(|v| v.clamp(low, high));
        let fraction = |name: &str, low: f64, high: f64| {
            params
                .get(name)
                .and_then(|v| v.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite())
                .map(|v| v.clamp(low, high))
        };
        ClientOverrides {
            hold_seconds: bounded("hold_s", 5, 300),
            fill_round_ms: bounded("fill_ms", 50, 10_000),
            window_min_ms: bounded("window_min_ms", 20, 2000),
            window_max_ms: bounded("window_max_ms", 20, 2000),
            fee: fraction("fee", 0.0, 10.0),
            stretch_max: fraction("stretch_max", 1.0, 5.0),
        }
    }

    pub fn apply(&self, config: &mut PipelineConfig) {
        if let Some(seconds) = self.hold_seconds {
            config.hold.hold_ms = seconds as f64 * 1000.0;
        }
        if let Some(ms) = self.fill_round_ms {
            config.fill_round_ms = Some(ms as f64);
        }
        if let Some(ms) = self.window_min_ms {
            config.hold.window_min_ms = ms as f64;
        }
        if let Some(ms) = self.window_max_ms {
            config.hold.window_max_ms = ms as f64;
        }
        if config.hold.window_min_ms > config.hold.window_max_ms {
            if self.window_min_ms.is_none() {
                config.hold.window_min_ms = config.hold.window_max_ms;
            } else {
                config.hold.window_max_ms = config.hold.window_min_ms;
            }
        }
        if let Some(fee) = self.fee {
            config.hold.fee_per_s = fee;
        }
        if let Some(stretch) = self.stretch_max {
            config.hold.stretch_max = stretch;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NextRound {
    pub round: u32,
    pub challenge: RoundNumber,
    pub plan: RoundPlan,
    pub deadline_at: f64,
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
    Mini { index: u64, challenge: Seed, status: HoldStatus },
    MacroChecks { index: u64, steps: Vec<u32> },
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
            ToClient::Mini { index, challenge, status } => ServerMessage::Mini {
                index: *index,
                challenge: *challenge,
                status: *status,
            },
            ToClient::MacroChecks { index, steps } => ServerMessage::MacroChecks {
                index: *index as u32,
                checks: Checks { steps: steps.clone() },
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
    AwaitCommit { round: u32, deadline_at: f64 },
    AwaitAnswer { round: u32, deadline_at: f64, next: Option<NextRound> },
    Hold,
    Over,
}

pub struct PipelineServer {
    config: PipelineConfig,
    session: ServerSession,
    phase: Phase,
    started_at: f64,
    planned_ms: f64,
    rounds_issued: u32,
    rounds_verified: u32,
    hold: Option<HoldServer>,
    challenges: Box<dyn FnMut() -> Seed + Send>,
    outcome: Option<Result<String, String>>,
}

impl PipelineServer {
    pub fn new(config: PipelineConfig, challenges: Box<dyn FnMut() -> Seed + Send>) -> Result<PipelineServer, String> {
        config.hold.validate(config.block_count)?;
        let session = ServerSession::new(config.block_count, config.hold.reads, config.hold.macro_steps, config.sweep)?;
        Ok(PipelineServer {
            config,
            session,
            phase: Phase::AwaitReady,
            started_at: 0.0,
            planned_ms: 0.0,
            rounds_issued: 0,
            rounds_verified: 0,
            hold: None,
            challenges,
            outcome: None,
        })
    }

    pub fn seed(&self) -> SessionId {
        self.session.seed()
    }

    pub fn config(&self) -> &PipelineConfig {
        &self.config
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

    pub fn hold(&self) -> Option<&HoldServer> {
        self.hold.as_ref()
    }

    pub fn hold_started_at(&self) -> Option<f64> {
        self.hold.as_ref().map(HoldServer::hold_start)
    }

    pub fn next_wakeup(&self) -> Option<f64> {
        match self.phase {
            Phase::AwaitCommit { deadline_at, .. } | Phase::AwaitAnswer { deadline_at, .. } => Some(deadline_at),
            Phase::Hold => self.hold.as_ref().map(HoldServer::next_wakeup),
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
        let config = &self.config;
        let step_ns = match plan.kind {
            StepKind::Sweep { start: 0, read_range: ReadRange::EarlierNodes, .. } => config.first_round_step_ns,
            _ => config.sweep_step_ns,
        };
        let compute_ms = step_ns * plan.steps as f64 / 1e6;
        let mut deadline_at = now + config.fill_round_ms.unwrap_or(config.slack_ms + compute_ms);
        if let Some(schedule) = config.schedule {
            self.planned_ms += schedule.pace_factor * schedule.sweep_step_ns * plan.steps as f64 / 1e6 + schedule.round_ms;
            if config.fill_round_ms.is_none() {
                deadline_at = deadline_at.min(self.started_at + self.planned_ms + schedule.budget_ms);
            }
        }
        let round = self.rounds_issued;
        self.rounds_issued += 1;
        let mut challenge = [0u8; 64];
        challenge[..32].copy_from_slice(&(self.challenges)());
        challenge[32..].copy_from_slice(&(self.challenges)());
        NextRound {
            round,
            challenge,
            plan,
            deadline_at,
        }
    }

    fn start_issued_round(&mut self, issued: &NextRound) -> Result<(), String> {
        let plan = self.session.begin_round(&issued.challenge)?;
        if plan != issued.plan {
            return Err("internal: plan changed between issue and start".to_string());
        }
        Ok(())
    }

    fn fill_finished_after_current(&self) -> bool {
        matches!(self.session.next_plan().kind, StepKind::Session { .. })
    }

    fn start_hold(&mut self, now: f64) -> Vec<ToClient> {
        let Some((arena_root, final_state)) = self.session.verified_state() else {
            return self.fail("internal: fill not verified".to_string());
        };
        let mut hold = HoldServer::new(self.config.hold, self.config.block_count, &self.session.seed(), arena_root, final_state, now);
        let out = hold.release_due(now, &mut *self.challenges);
        self.hold = Some(hold);
        self.phase = Phase::Hold;
        out
    }

    fn settle_hold(&mut self, out: Vec<ToClient>) -> Vec<ToClient> {
        if let Some(outcome) = self.hold.as_ref().and_then(HoldServer::outcome) {
            self.outcome = Some(outcome.clone());
            self.phase = Phase::Over;
        }
        out
    }

    pub fn tick(&mut self, now: f64) -> Vec<ToClient> {
        match self.phase {
            Phase::AwaitCommit { round, deadline_at } if now > deadline_at => self.fail(format!("round {round}: commitment deadline missed")),
            Phase::AwaitAnswer { round, deadline_at, .. } if now > deadline_at => self.fail(format!("round {round}: answer deadline missed")),
            Phase::Hold => {
                let Some(hold) = self.hold.as_mut() else {
                    return self.fail("internal: no hold".to_string());
                };
                let out = hold.tick(now, &mut *self.challenges);
                self.settle_hold(out)
            }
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
        let mut out = self.tick(now);
        if self.phase == Phase::Over {
            return out;
        }
        let replies = self.dispatch(message, now);
        out.extend(replies);
        out
    }

    fn dispatch(&mut self, message: ClientMessage, now: f64) -> Vec<ToClient> {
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
                };
                vec![ToClient::Start(issued)]
            }
            (Phase::AwaitCommit { round, .. }, ClientMessage::Commit { round: claimed, commitment }) => {
                if claimed != round {
                    return self.fail(format!("commitment for round {claimed}, expected {round}"));
                }
                let checks = self.session.accept_commitment(commitment, self.config.checks);
                if checks.steps.is_empty() {
                    return self.fail(format!("round {round}: commitment not accepted"));
                }
                let next = if self.fill_finished_after_current() { None } else { Some(self.issue(now)) };
                let answer_by = now + self.config.answer_ms;
                self.phase = Phase::AwaitAnswer {
                    round,
                    deadline_at: next.map_or(answer_by, |n| answer_by.min(n.deadline_at)),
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
                let Some(issued) = next else {
                    return self.start_hold(now);
                };
                if let Err(e) = self.start_issued_round(&issued) {
                    return self.fail(e);
                }
                self.phase = Phase::AwaitCommit {
                    round: issued.round,
                    deadline_at: issued.deadline_at,
                };
                Vec::new()
            }
            (Phase::Hold, message) => {
                let Some(hold) = self.hold.as_mut() else {
                    return self.fail("internal: no hold".to_string());
                };
                let fresh = &mut *self.challenges;
                let out = match message {
                    ClientMessage::Tag { index, tag } => hold.on_tag(index, tag, now, fresh),
                    ClientMessage::MacroCommit { index, commitment } => hold.on_commit(index as u64, commitment, now, fresh),
                    ClientMessage::MacroAnswer { index, answer } => hold.on_answer(index as u64, &answer, now, fresh),
                    _ => return self.fail("hold: expected tag, macro commitment or macro answer".to_string()),
                };
                self.settle_hold(out)
            }
            (Phase::AwaitReady, _) => self.fail("expected ready".to_string()),
            (Phase::AwaitCommit { round, .. }, _) => self.fail(format!("round {round}: expected commitment")),
            (Phase::AwaitAnswer { round, .. }, _) => self.fail(format!("round {round}: expected answer")),
            (Phase::Over, _) => self.fail("session over".to_string()),
        }
    }
}
