use std::collections::VecDeque;

use proto::Seed;
use proto::hold::HoldClient;
use proto::pipeline::{PipelineConfig, PipelineServer, ToClient};
use proto::protocol::Client;
use proto::wire::{ClientMessage, PROTOCOL_VERSION};

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn uniform(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    pub fn normal(&mut self) -> f64 {
        let u1 = self.uniform().max(1e-12);
        let u2 = self.uniform();
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct NetModel {
    pub one_way_ms: f64,
    pub sigma: f64,
    pub rho: f64,
    pub stall_rate: f64,
    pub stall_lo_ms: f64,
    pub stall_hi_ms: f64,
}

#[derive(Clone, Copy, Debug)]
pub struct DeviceModel {
    pub step_us: f64,
    pub fill_step_us: f64,
    pub jitter: f64,
    pub thermal: f64,
    pub commit_ms: f64,
    pub answer_ms: f64,
    pub stall_p: f64,
    pub stall_lo_ms: f64,
    pub stall_hi_ms: f64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Policy {
    pub batch_ms: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct SimResult {
    pub accepted: bool,
    pub detail: String,
    pub fee: f64,
    pub window_ms: f64,
    pub overdue_s: f64,
    pub hold_s: f64,
    pub answered_with_next_in_progress: u64,
}

struct Pipe<T> {
    queue: VecDeque<(f64, T)>,
    last: f64,
    net: NetModel,
    rng: Rng,
    x: f64,
    next_stall: f64,
    stall_end: f64,
}

impl<T> Pipe<T> {
    fn new(net: NetModel, seed: u64) -> Pipe<T> {
        let mut rng = Rng::new(seed);
        let first = Self::exp_gap(&mut rng, net.stall_rate);
        Pipe {
            queue: VecDeque::new(),
            last: 0.0,
            net,
            rng,
            x: 0.0,
            next_stall: first,
            stall_end: f64::NEG_INFINITY,
        }
    }

    fn exp_gap(rng: &mut Rng, rate: f64) -> f64 {
        if rate <= 0.0 { f64::INFINITY } else { -1000.0 * (1.0 - rng.uniform()).ln() / rate }
    }

    fn send(&mut self, now: f64, item: T) {
        let n = self.net;
        while now >= self.next_stall {
            let len = n.stall_lo_ms + (n.stall_hi_ms - n.stall_lo_ms) * self.rng.uniform();
            self.stall_end = self.stall_end.max(self.next_stall + len);
            self.next_stall += Self::exp_gap(&mut self.rng, n.stall_rate);
        }
        self.x = n.rho * self.x + (1.0 - n.rho * n.rho).sqrt() * self.rng.normal();
        let delay = n.one_way_ms * (n.sigma * self.x).exp();
        let mut at = now + delay;
        if now < self.stall_end {
            at = at.max(self.stall_end + delay);
        }
        let at = at.max(self.last);
        self.last = at;
        self.queue.push_back((at, item));
    }

    fn next_time(&self) -> Option<f64> {
        self.queue.front().map(|(t, _)| *t)
    }
}

enum ClientCore {
    Fill(Client),
    Hold(HoldClient),
    Moving,
}

pub fn challenge_source(tag: u64) -> Box<dyn FnMut() -> Seed + Send> {
    let mut counter = 0u64;
    Box::new(move || {
        counter += 1;
        let mut input = [0u8; 16];
        input[..8].copy_from_slice(&tag.to_le_bytes());
        input[8..].copy_from_slice(&counter.to_le_bytes());
        *blake3::hash(&input).as_bytes()
    })
}

fn is_macro_checks(message: &ToClient) -> bool {
    matches!(message, ToClient::MacroChecks { .. })
}

pub fn simulate(config: PipelineConfig, device: DeviceModel, net: NetModel, policy: Policy, seed: u64) -> SimResult {
    let mut server = PipelineServer::new(config, challenge_source(seed)).unwrap();
    let params = config.hold.params(config.block_count);
    let session_seed = server.seed();
    let mut core = ClientCore::Fill(Client::new(&session_seed, config.block_count));
    let mut rng = Rng::new(seed);
    let mut down: Pipe<ToClient> = Pipe::new(net, seed ^ 0x1111);
    let mut up: Pipe<ClientMessage> = Pipe::new(net, seed ^ 0x2222);
    let mut inbox: VecDeque<ToClient> = VecDeque::new();
    let mut busy_until = 0.0f64;
    let mut now = 0.0f64;
    let mut answered_with_next = 0u64;
    let mut done = false;
    let mut hold_started: Option<f64> = None;
    let mut in_burst = false;
    up.send(0.0, ClientMessage::Ready { version: PROTOCOL_VERSION });
    let mut guard = 0u64;
    while server.outcome().is_none() {
        guard += 1;
        assert!(guard < 5_000_000, "simulation runaway");
        let blocked = match (&core, inbox.front()) {
            (ClientCore::Hold(c), Some(ToClient::Mini { .. })) => {
                c.macro_complete() && c.awaiting_answer().is_some() && !inbox.iter().any(is_macro_checks)
            }
            _ => false,
        };
        let client_time = if !done && !inbox.is_empty() && !blocked {
            let mut t = busy_until.max(now);
            if let (Some(cycle), Some(_)) = (policy.batch_ms, hold_started) {
                if !in_burst && matches!(inbox.front(), Some(ToClient::Mini { .. })) {
                    let phase = t % cycle;
                    if phase > 0.5 {
                        t += cycle - phase;
                    }
                }
            }
            Some(t)
        } else {
            None
        };
        let candidates = [up.next_time(), down.next_time(), client_time, server.next_wakeup()];
        let Some(t) = candidates.iter().flatten().copied().reduce(f64::min) else {
            break;
        };
        now = t.max(now);
        if up.next_time() == Some(t) {
            let (_, message) = up.queue.pop_front().unwrap();
            for reply in server.handle(message, now) {
                down.send(now, reply);
            }
            continue;
        }
        if down.next_time() == Some(t) {
            let (_, message) = down.queue.pop_front().unwrap();
            if let ToClient::Mini { .. } = message {
                hold_started.get_or_insert(now);
            }
            inbox.push_back(message);
            continue;
        }
        if client_time == Some(t) {
            let message = inbox.pop_front().unwrap();
            if policy.batch_ms.is_some() && matches!(message, ToClient::Mini { .. }) {
                in_burst = true;
            }
            let elapsed_hold = hold_started.map_or(0.0, |h| now - h);
            let thermal = 1.0 + device.thermal * (elapsed_hold / 20_000.0).min(1.0);
            let jitter = (device.jitter * rng.normal()).exp();
            let mut duration = 0.0;
            if rng.uniform() < device.stall_p {
                duration = device.stall_lo_ms + (device.stall_hi_ms - device.stall_lo_ms) * rng.uniform();
            }
            let mut outgoing: Vec<ClientMessage> = Vec::new();
            match message {
                ToClient::Start(next) => {
                    let ClientCore::Fill(c) = &mut core else { panic!("fill after hold") };
                    c.run_round(&next.plan, &next.challenge);
                    duration += device.fill_step_us * next.plan.steps as f64 / 1000.0 * jitter;
                    outgoing.push(ClientMessage::Commit { round: next.round, commitment: c.commit() });
                }
                ToClient::ChecksAndNext { round, checks, next } => {
                    let ClientCore::Fill(c) = &mut core else { panic!("fill checks after hold") };
                    outgoing.push(ClientMessage::Answer { round, answer: c.answer(&checks) });
                    duration += device.answer_ms;
                    if let Some(next) = next {
                        c.run_round(&next.plan, &next.challenge);
                        duration += device.fill_step_us * next.plan.steps as f64 / 1000.0 * jitter;
                        outgoing.push(ClientMessage::Commit { round: next.round, commitment: c.commit() });
                    }
                }
                ToClient::Mini { index, challenge, .. } => {
                    if let ClientCore::Fill(_) = core {
                        let ClientCore::Fill(c) = std::mem::replace(&mut core, ClientCore::Moving) else { unreachable!() };
                        core = ClientCore::Hold(HoldClient::from_fill(c, &session_seed, params).unwrap());
                    }
                    let ClientCore::Hold(c) = &mut core else { unreachable!() };
                    assert_eq!(c.next_mini(), index, "mini-rounds out of order");
                    if c.macro_complete() {
                        while c.awaiting_answer().is_some() {
                            let Some(position) = inbox.iter().position(is_macro_checks) else { break };
                            let ToClient::MacroChecks { index: m, steps } = inbox.remove(position).unwrap() else { unreachable!() };
                            outgoing.push(ClientMessage::MacroAnswer { index: m as u32, answer: c.answer(m, &steps).unwrap() });
                            duration += device.answer_ms;
                        }
                        let (m, commitment) = c.commit().unwrap();
                        duration += device.commit_ms;
                        outgoing.push(ClientMessage::MacroCommit { index: m as u32, commitment });
                    }
                    let (g, tag) = c.run_mini(&challenge).unwrap();
                    duration += device.step_us * params.mini_steps as f64 / 1000.0 * jitter * thermal;
                    outgoing.push(ClientMessage::Tag { index: g, tag });
                    if c.macro_complete() && c.awaiting_answer().is_none() {
                        let (m, commitment) = c.commit().unwrap();
                        duration += device.commit_ms;
                        outgoing.push(ClientMessage::MacroCommit { index: m as u32, commitment });
                    }
                }
                ToClient::MacroChecks { index, steps } => {
                    let ClientCore::Hold(c) = &mut core else { panic!("checks before hold") };
                    if c.macro_complete() || c.next_mini() % params.minis_per_macro() != 0 {
                        answered_with_next += 1;
                    }
                    outgoing.push(ClientMessage::MacroAnswer { index: index as u32, answer: c.answer(index, &steps).unwrap() });
                    duration += device.answer_ms;
                    if c.macro_complete() {
                        let (m, commitment) = c.commit().unwrap();
                        duration += device.commit_ms;
                        outgoing.push(ClientMessage::MacroCommit { index: m as u32, commitment });
                    }
                }
                ToClient::Done { .. } => done = true,
            }
            busy_until = busy_until.max(now) + duration;
            if !inbox.iter().any(|m| matches!(m, ToClient::Mini { .. })) {
                in_burst = false;
            }
            for m in outgoing {
                up.send(busy_until, m);
            }
            continue;
        }
        for reply in server.tick(now) {
            down.send(now, reply);
        }
    }
    let outcome = server.outcome().cloned().unwrap_or(Err("no outcome".to_string()));
    let hold = server.hold().expect("hold never started");
    SimResult {
        accepted: outcome.is_ok(),
        detail: match outcome {
            Ok(s) | Err(s) => s,
        },
        fee: hold.fee(),
        window_ms: hold.window_ms(),
        overdue_s: hold.overdue_ms(now) / 1000.0,
        hold_s: (now - hold.hold_start()) / 1000.0,
        answered_with_next_in_progress: answered_with_next,
    }
}
