use std::collections::VecDeque;

use crate::Seed;
use crate::hold::{HoldClient, HoldParams};
use crate::protocol::Client;
use crate::wire::{ClientMessage, PROTOCOL_VERSION, RoundChallenge, ServerMessage, decode_server, encode_client};

#[derive(Debug, PartialEq, Eq)]
pub enum DriverOutcome {
    Idle,
    Busy,
    Finished { accepted: bool, detail: String },
}

#[derive(Default)]
pub struct ClientDriver {
    clock: Option<fn() -> f64>,
    seed: Seed,
    params: Option<HoldParams>,
    fill: Option<Client>,
    hold: Option<HoldClient>,
    next_round: Option<RoundChallenge>,
    minis: VecDeque<(u64, Seed)>,
    checks: Option<(u64, Vec<u32>)>,
    outgoing: VecDeque<Vec<u8>>,
    pub last_steps_ms: f64,
    pub last_commit_ms: f64,
    pub last_answer_ms: f64,
}

impl ClientDriver {
    pub fn with_clock(clock: fn() -> f64) -> ClientDriver {
        ClientDriver {
            clock: Some(clock),
            ..ClientDriver::default()
        }
    }

    fn now(&self) -> f64 {
        self.clock.map_or(0.0, |c| c())
    }

    pub fn memory_bytes(&self) -> usize {
        self.fill.as_ref().map_or(0, Client::memory_bytes) + self.hold.as_ref().map_or(0, HoldClient::memory_bytes)
    }

    pub fn take_outgoing(&mut self) -> Option<Vec<u8>> {
        self.outgoing.pop_front()
    }

    fn send(&mut self, message: &ClientMessage) {
        self.outgoing.push_back(encode_client(message));
    }

    fn compute_round(&mut self, round: &RoundChallenge) -> Result<(), String> {
        let t0 = self.now();
        self.fill.as_mut().ok_or("fill round outside the fill phase")?.run_round(&round.plan, &round.challenge);
        let t1 = self.now();
        let commitment = self.fill.as_mut().ok_or("fill round outside the fill phase")?.commit();
        let t2 = self.now();
        self.last_steps_ms = t1 - t0;
        self.last_commit_ms = t2 - t1;
        self.send(&ClientMessage::Commit {
            round: round.round,
            commitment,
        });
        Ok(())
    }

    fn hold_client(&mut self) -> Result<&mut HoldClient, String> {
        if self.hold.is_none() {
            let fill = self.fill.take().ok_or("mini-round before hello")?;
            let params = self.params.ok_or("mini-round before hello")?;
            self.hold = Some(HoldClient::from_fill(fill, &self.seed, params)?);
        }
        Ok(self.hold.as_mut().unwrap())
    }

    fn can_answer(&self) -> bool {
        self.checks.is_some()
    }

    fn can_commit(&self) -> bool {
        self.hold.as_ref().is_some_and(|h| h.macro_complete() && h.awaiting_answer().is_none())
    }

    fn can_compute_mini(&self) -> bool {
        !self.minis.is_empty() && !self.hold.as_ref().is_some_and(HoldClient::macro_complete)
    }

    fn has_work(&self) -> bool {
        self.next_round.is_some() || self.can_answer() || self.can_commit() || self.can_compute_mini()
    }

    fn state(&self) -> DriverOutcome {
        if self.has_work() { DriverOutcome::Busy } else { DriverOutcome::Idle }
    }

    fn answer_checks(&mut self) -> Result<(), String> {
        if let Some((index, steps)) = self.checks.take() {
            let t0 = self.now();
            let answer = self.hold_client()?.answer(index, &steps)?;
            self.last_answer_ms = self.now() - t0;
            self.send(&ClientMessage::MacroAnswer {
                index: index as u32,
                answer,
            });
        }
        Ok(())
    }

    fn commit_macro(&mut self) -> Result<(), String> {
        let t0 = self.now();
        let (index, commitment) = self.hold_client()?.commit()?;
        self.last_commit_ms = self.now() - t0;
        self.send(&ClientMessage::MacroCommit {
            index: index as u32,
            commitment,
        });
        Ok(())
    }

    pub fn continue_work(&mut self) -> Result<DriverOutcome, String> {
        if let Some(round) = self.next_round.take() {
            self.compute_round(&round)?;
            return Ok(self.state());
        }
        if self.minis.is_empty() && self.hold.is_none() {
            return Ok(self.state());
        }
        self.hold_client()?;
        if self.can_answer() {
            self.answer_checks()?;
        }
        if self.can_commit() {
            self.commit_macro()?;
        }
        if self.can_compute_mini() {
            let (_, challenge) = self.minis.pop_front().unwrap();
            let t0 = self.now();
            let (index, tag) = self.hold_client()?.run_mini(&challenge)?;
            self.last_steps_ms = self.now() - t0;
            self.send(&ClientMessage::Tag { index, tag });
            if self.can_commit() {
                self.commit_macro()?;
            }
        }
        Ok(self.state())
    }

    pub fn handle_server_bytes(&mut self, data: &[u8]) -> Result<DriverOutcome, String> {
        match decode_server(data)? {
            ServerMessage::Hello { version, seed, block_count, hold } => {
                if version != PROTOCOL_VERSION {
                    return Err(format!(
                        "server speaks protocol version {version}, this client speaks {PROTOCOL_VERSION}; reload the page"
                    ));
                }
                let params = HoldParams {
                    block_count,
                    reads: hold.reads,
                    macro_steps: hold.macro_steps,
                    mini_steps: hold.mini_steps,
                };
                params.validate()?;
                self.seed = seed;
                self.params = Some(params);
                self.fill = Some(Client::new(&seed, block_count));
                self.send(&ClientMessage::Ready {
                    version: PROTOCOL_VERSION,
                });
                Ok(DriverOutcome::Idle)
            }
            ServerMessage::Challenge(round) => {
                self.compute_round(&round)?;
                Ok(self.state())
            }
            ServerMessage::ChecksAndNext { round, checks, next } => {
                let client = self.fill.as_mut().ok_or("fill checks outside the fill phase")?;
                let answer = client.answer(&checks);
                self.send(&ClientMessage::Answer { round, answer });
                self.next_round = next;
                Ok(self.state())
            }
            ServerMessage::Mini { index, challenge, .. } => {
                let expected = self.hold.as_ref().map_or(0, HoldClient::next_mini) + self.minis.len() as u64;
                if index != expected || self.params.is_none() {
                    return Err(format!("mini-round {index} out of order, expected {expected}"));
                }
                self.minis.push_back((index, challenge));
                Ok(self.state())
            }
            ServerMessage::MacroChecks { index, checks } => {
                if self.checks.is_some() || self.hold.as_ref().and_then(HoldClient::awaiting_answer) != Some(index as u64) {
                    return Err(format!("unexpected checks for macro-round {index}"));
                }
                self.checks = Some((index as u64, checks.steps));
                Ok(self.state())
            }
            ServerMessage::Done { accepted, detail } => {
                self.fill = None;
                self.hold = None;
                self.next_round = None;
                self.minis.clear();
                self.checks = None;
                Ok(DriverOutcome::Finished { accepted, detail })
            }
        }
    }
}
