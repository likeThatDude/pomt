use std::collections::VecDeque;

use crate::{Seed, SessionId};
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
    seed: Option<SessionId>,
    params: Option<HoldParams>,
    fill: Option<Client>,
    hold: Option<HoldClient>,
    next_round: Option<RoundChallenge>,
    minis: VecDeque<(u64, Seed)>,
    checks: Option<(u64, Vec<u32>)>,
    outgoing: VecDeque<Vec<u8>>,
    sink: Option<crate::feed::HashSink>,
    pending_fill_commit: Option<(u32, f64)>,
    force_commit: bool,
    lag_strikes: u32,
    pub hasher_failures: u32,
    pub hasher_lagging: bool,
    pub last_wait_ms: f64,
    pub last_feed: crate::feed::FeedStats,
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

    pub fn set_sink(&mut self, sink: Option<crate::feed::HashSink>) {
        self.sink = sink;
        if sink.is_none() {
            self.force_commit = true;
            if let Some(fill) = self.fill.as_mut() {
                fill.set_sink(None);
            }
            if let Some(hold) = self.hold.as_mut() {
                hold.drop_sink();
            }
        }
    }

    pub fn force_commit(&mut self) {
        self.force_commit = true;
    }

    pub fn waiting_for_hashes(&self) -> bool {
        (self.pending_fill_commit.is_some() || self.hold.as_ref().is_some_and(|h| h.macro_complete() && h.awaiting_answer().is_none()))
            && self.hashes_pending()
    }

    pub fn continue_ready(&self) -> bool {
        self.has_work()
    }

    pub fn deliver_roots(&mut self, epoch: u32, first_group: u64, roots: &[crate::merkle::Hash]) -> DriverOutcome {
        if let Some(fill) = self.fill.as_mut() {
            fill.deliver_roots(epoch, first_group, roots);
        } else if let Some(hold) = self.hold.as_mut() {
            hold.deliver_roots(epoch, first_group, roots);
        }
        if self.fill.as_ref().is_some_and(Client::hasher_failed) || self.hold.as_ref().is_some_and(HoldClient::hasher_failed) {
            self.hasher_failures += 1;
            self.set_sink(None);
        }
        self.state()
    }

    fn hashes_pending(&self) -> bool {
        !self.force_commit
            && (self.fill.as_ref().is_some_and(Client::hashes_pending) || self.hold.as_ref().is_some_and(HoldClient::hashes_pending))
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
        self.last_steps_ms = t1 - t0;
        self.pending_fill_commit = Some((round.round, t1));
        if !self.hashes_pending() {
            self.commit_fill()?;
        }
        Ok(())
    }

    fn commit_fill(&mut self) -> Result<(), String> {
        let Some((round, steps_done)) = self.pending_fill_commit.take() else {
            return Ok(());
        };
        let t1 = self.now();
        let fill = self.fill.as_mut().ok_or("fill round outside the fill phase")?;
        let commitment = fill.commit();
        self.last_feed = fill.last_feed;
        let t2 = self.now();
        self.last_wait_ms = t1 - steps_done;
        self.last_commit_ms = t2 - t1;
        if self.sink.is_some() {
            self.force_commit = false;
            self.count_lag();
        }
        self.send(&ClientMessage::Commit { round, commitment });
        Ok(())
    }

    pub fn hasher_restarted(&mut self) {
        self.lag_strikes = 0;
    }

    fn count_lag(&mut self) {
        let feed = self.last_feed;
        let lagging = feed.groups > 0 && feed.delivered * 5 < feed.groups * 4;
        self.lag_strikes = if lagging { self.lag_strikes + 1 } else { 0 };
        if self.lag_strikes >= 2 {
            self.hasher_lagging = true;
            self.set_sink(None);
        }
    }

    fn hold_client(&mut self) -> Result<&mut HoldClient, String> {
        if self.hold.is_none() {
            let fill = self.fill.take().ok_or("mini-round before hello")?;
            let params = self.params.ok_or("mini-round before hello")?;
            let seed = self.seed.ok_or("mini-round before hello")?;
            self.hold = Some(HoldClient::from_fill(fill, &seed, params)?);
        }
        Ok(self.hold.as_mut().unwrap())
    }

    fn can_answer(&self) -> bool {
        self.checks.is_some()
    }

    fn can_commit(&self) -> bool {
        self.hold.as_ref().is_some_and(|h| h.macro_complete() && h.awaiting_answer().is_none())
            && (!self.hashes_pending() || !self.minis.is_empty())
    }

    fn can_commit_fill(&self) -> bool {
        self.pending_fill_commit.is_some() && !self.hashes_pending()
    }

    fn can_compute_mini(&self) -> bool {
        !self.minis.is_empty() && !self.hold.as_ref().is_some_and(HoldClient::macro_complete)
    }

    fn has_work(&self) -> bool {
        self.next_round.is_some() || self.can_commit_fill() || self.can_answer() || self.can_commit() || self.can_compute_mini()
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
        let hold = self.hold_client()?;
        let (index, commitment) = hold.commit()?;
        self.last_feed = hold.last_feed;
        self.last_commit_ms = self.now() - t0;
        if self.sink.is_some() {
            self.force_commit = false;
        }
        self.send(&ClientMessage::MacroCommit {
            index: index as u32,
            commitment,
        });
        Ok(())
    }

    pub fn continue_work(&mut self) -> Result<DriverOutcome, String> {
        if self.pending_fill_commit.is_some() {
            if self.can_commit_fill() {
                self.commit_fill()?;
            }
            return Ok(self.state());
        }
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
                self.seed = Some(seed);
                self.params = Some(params);
                let mut fill = Client::new(&seed, block_count);
                fill.set_sink(self.sink);
                self.fill = Some(fill);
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
                self.pending_fill_commit = None;
                Ok(DriverOutcome::Finished { accepted, detail })
            }
        }
    }
}
