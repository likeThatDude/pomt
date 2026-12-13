mod hold_sim;

use std::collections::VecDeque;

use hold_sim::{DeviceModel, NetModel, Policy, challenge_source, simulate};
use proto::Seed;
use proto::driver::{ClientDriver, DriverOutcome};
use proto::hold::HoldClient;
use proto::hold_server::{HoldConfig, HoldServer};
use proto::pipeline::{PipelineConfig, PipelineServer, ToClient};
use proto::protocol::{Client, SweepPlan};
use proto::wire::{ClientMessage, PROTOCOL_VERSION, ServerMessage, decode_client, decode_server, encode_server};

const PERIOD: f64 = 10.0;

fn config() -> PipelineConfig {
    PipelineConfig {
        block_count: 1 << 13,
        sweep: SweepPlan {
            chunk_steps: 512,
            first_refs: 8,
            second_refs: 4,
        },
        checks: 3,
        slack_ms: 1000.0,
        sweep_step_ns: 12000.0,
        answer_ms: 2000.0,
        schedule: None,
        fill_round_ms: None,
        hold: HoldConfig {
            reads: 8,
            macro_steps: 1024,
            mini_steps: 128,
            random_checks: 3,
            boundary_checks: 7,
            period_ms: PERIOD,
            max_in_flight: 64,
            max_unverified_macros: 3,
            window_min_ms: 60.0,
            window_max_ms: 600.0,
            median_factor: 1.5,
            warmup_tags: 16,
            fee_per_s: 1.0,
            fee_base_ms: 60.0,
            stretch_max: 11.0,
            hard_ms: 3000.0,
            answer_ms: 2000.0,
            hold_ms: 1500.0,
        },
    }
}

struct H {
    s: PipelineServer,
    fill: Option<Client>,
    c: Option<HoldClient>,
    now: f64,
    inbox: VecDeque<ToClient>,
    released: Vec<u64>,
}

impl H {
    fn new(cfg: PipelineConfig, tag: u64) -> H {
        let s = PipelineServer::new(cfg, challenge_source(tag)).unwrap();
        let fill = Client::new(&s.seed(), cfg.block_count);
        H {
            s,
            fill: Some(fill),
            c: None,
            now: 0.0,
            inbox: VecDeque::new(),
            released: Vec::new(),
        }
    }

    fn push(&mut self, replies: Vec<ToClient>) {
        for r in replies {
            if let ToClient::Mini { index, .. } = r {
                self.released.push(index);
            }
            self.inbox.push_back(r);
        }
    }

    fn send(&mut self, m: ClientMessage) {
        let r = self.s.handle(m, self.now);
        self.push(r);
    }

    fn advance(&mut self, t: f64) {
        self.now = self.now.max(t);
        let r = self.s.tick(self.now);
        self.push(r);
    }

    fn over(&self) -> bool {
        self.s.outcome().is_some()
    }

    fn hold(&self) -> &HoldServer {
        self.s.hold().expect("hold not started")
    }

    fn finish_fill(&mut self) {
        self.send(ClientMessage::Ready { version: PROTOCOL_VERSION });
        loop {
            let message = self.inbox.pop_front().expect("fill stalled");
            match message {
                ToClient::Start(next) => {
                    let c = self.fill.as_mut().unwrap();
                    c.run_round(&next.plan, &next.challenge);
                    let commitment = c.commit();
                    self.send(ClientMessage::Commit { round: next.round, commitment });
                }
                ToClient::ChecksAndNext { round, checks, next } => {
                    let answer = self.fill.as_mut().unwrap().answer(&checks);
                    self.send(ClientMessage::Answer { round, answer });
                    if let Some(next) = next {
                        let c = self.fill.as_mut().unwrap();
                        c.run_round(&next.plan, &next.challenge);
                        let commitment = c.commit();
                        self.send(ClientMessage::Commit { round: next.round, commitment });
                    }
                }
                mini @ ToClient::Mini { .. } => {
                    self.inbox.push_front(mini);
                    let params = self.s.config().hold.params(self.s.config().block_count);
                    self.c = Some(HoldClient::from_fill(self.fill.take().unwrap(), &self.s.seed(), params).unwrap());
                    return;
                }
                ToClient::Done { detail, .. } => panic!("fill failed: {detail}"),
                ToClient::MacroChecks { .. } => unreachable!(),
            }
        }
    }

    fn client(&mut self) -> &mut HoldClient {
        self.c.as_mut().unwrap()
    }

    fn outcome(&self) -> Option<Result<String, String>> {
        self.s.outcome().cloned()
    }
}

fn commit_message(c: &mut HoldClient) -> ClientMessage {
    let (index, commitment) = c.commit().unwrap();
    ClientMessage::MacroCommit { index: index as u32, commitment }
}

fn honest_mini(h: &mut H, index: u64, challenge: &Seed) -> Vec<ClientMessage> {
    let mut out = Vec::new();
    answer_pending(h, &mut out);
    let c = h.client();
    if c.macro_complete() || c.next_mini() != index {
        return out;
    }
    let (g, tag) = c.run_mini(challenge).unwrap();
    out.push(ClientMessage::Tag { index: g, tag });
    if c.macro_complete() && c.awaiting_answer().is_none() {
        out.push(commit_message(c));
    }
    out
}

fn answer_pending(h: &mut H, out: &mut Vec<ClientMessage>) {
    if h.client().macro_complete() {
        if let Some(position) = h.inbox.iter().position(|m| matches!(m, ToClient::MacroChecks { .. })) {
            let ToClient::MacroChecks { index, steps } = h.inbox.remove(position).unwrap() else { unreachable!() };
            let answer = h.client().answer(index, &steps).unwrap();
            out.push(ClientMessage::MacroAnswer { index: index as u32, answer });
        }
        let c = h.client();
        if c.awaiting_answer().is_none() {
            out.push(commit_message(c));
        }
    }
}

enum Act {
    Honest,
    Send(Vec<ClientMessage>),
    Idle,
}

fn play(
    h: &mut H,
    compute_ms: f64,
    mini_hook: &mut dyn FnMut(&mut H, u64, &Seed) -> Act,
    answer_hook: &mut dyn FnMut(&mut H, u64, Vec<u32>) -> Act,
) -> Option<Result<String, String>> {
    let mut busy = h.now;
    let mut guard = 0;
    while !h.over() {
        guard += 1;
        assert!(guard < 1_000_000, "runaway");
        if let Some(message) = h.inbox.pop_front() {
            h.advance(busy);
            if h.over() {
                break;
            }
            match message {
                ToClient::Mini { index, challenge, .. } => {
                    let out = match mini_hook(h, index, &challenge) {
                        Act::Honest => honest_mini(h, index, &challenge),
                        Act::Send(v) => v,
                        Act::Idle => Vec::new(),
                    };
                    h.now += compute_ms;
                    busy = h.now;
                    for m in out {
                        h.send(m);
                    }
                }
                ToClient::MacroChecks { index, steps } => {
                    let out = match answer_hook(h, index, steps.clone()) {
                        Act::Honest => {
                            let answer = h.client().answer(index, &steps).unwrap();
                            let mut v = vec![ClientMessage::MacroAnswer { index: index as u32, answer }];
                            let c = h.client();
                            if c.macro_complete() {
                                v.push(commit_message(c));
                            }
                            v
                        }
                        Act::Send(v) => v,
                        Act::Idle => Vec::new(),
                    };
                    for m in out {
                        h.send(m);
                    }
                }
                ToClient::Done { .. } => break,
                ToClient::Start(_) | ToClient::ChecksAndNext { .. } => panic!("fill message during hold"),
            }
        } else {
            match h.s.next_wakeup() {
                Some(t) => h.advance(t.max(busy)),
                None => break,
            }
        }
    }
    h.outcome()
}

fn honest_play(h: &mut H) -> Option<Result<String, String>> {
    play(h, 3.0, &mut |_, _, _| Act::Honest, &mut |_, _, _| Act::Honest)
}

fn garbage(i: u64) -> [u8; 32] {
    *blake3::hash(&i.to_le_bytes()).as_bytes()
}

fn rejected_with(outcome: &Option<Result<String, String>>, needle: &str) -> bool {
    matches!(outcome, Some(Err(e)) if e.contains(needle))
}

#[test]
fn honest_client_without_delay_is_accepted_without_fee() {
    let mut h = H::new(config(), 1);
    h.finish_fill();
    let outcome = honest_play(&mut h);
    assert!(matches!(outcome, Some(Ok(_))), "{outcome:?}");
    assert_eq!(h.hold().fee(), 0.0);
    assert!(h.now - h.hold().hold_start() >= 1500.0);
    let per = (config().hold.macro_steps / config().hold.mini_steps) as u64;
    assert_eq!(h.hold().released(), h.hold().verified_macros() * per, "challenges released beyond the needed time");
}

fn lte(one_way: f64) -> NetModel {
    NetModel {
        one_way_ms: one_way,
        sigma: 0.4,
        rho: 0.95,
        stall_rate: 0.2,
        stall_lo_ms: 100.0,
        stall_hi_ms: 500.0,
    }
}

fn slow_phone() -> DeviceModel {
    DeviceModel {
        step_us: 0.055,
        fill_step_us: 1.0,
        jitter: 0.1,
        thermal: 0.1,
        commit_ms: 3.0,
        answer_ms: 5.0,
        stall_p: 0.01,
        stall_lo_ms: 20.0,
        stall_hi_ms: 100.0,
    }
}

#[test]
fn honest_phone_on_noisy_lte_is_accepted_and_answers_while_computing_the_next_macro_round() {
    let mut cfg = config();
    cfg.hold.period_ms = 40.0;
    cfg.hold.hold_ms = 6000.0;
    cfg.hold.stretch_max = 3.0;
    for seed in 0..4 {
        let r = simulate(cfg, slow_phone(), lte(60.0), Policy::default(), 50 + seed);
        assert!(r.accepted, "seed {seed}: {}", r.detail);
        assert!(r.answered_with_next_in_progress > 0);
        assert!(r.hold_s * 1000.0 - r.overdue_s * 1000.0 >= cfg.hold.hold_ms * (1.0 + r.fee) - 1.0);
    }
}

#[test]
fn forged_tag_is_rejected_when_its_boundary_is_checked() {
    let mut h = H::new(config(), 2);
    h.finish_fill();
    let outcome = play(
        &mut h,
        3.0,
        &mut |h, index, challenge| {
            if index != 3 {
                return Act::Honest;
            }
            let mut out = honest_mini(h, index, challenge);
            if let ClientMessage::Tag { tag, .. } = &mut out[0] {
                *tag = garbage(index);
            }
            Act::Send(out)
        },
        &mut |_, _, _| Act::Honest,
    );
    assert!(rejected_with(&outcome, "tag does not match"), "{outcome:?}");
}

#[test]
fn mini_round_precomputed_with_a_guessed_challenge_is_rejected() {
    let mut h = H::new(config(), 3);
    h.finish_fill();
    let outcome = play(
        &mut h,
        3.0,
        &mut |h, index, _| {
            if index != 5 {
                return Act::Honest;
            }
            Act::Send(honest_mini(h, index, &[0u8; 32]))
        },
        &mut |_, _, _| Act::Honest,
    );
    assert!(matches!(outcome, Some(Err(_))), "{outcome:?}");
}

#[test]
fn forged_tag_is_detected_whether_or_not_its_boundary_is_sampled() {
    let mut cfg = config();
    cfg.hold.boundary_checks = 2;
    cfg.hold.hold_ms = 1.0;
    cfg.hold.stretch_max = 1e9;
    let runs = 120;
    let mut detected = 0;
    for run in 0..runs {
        let mut h = H::new(cfg, 1000 + run);
        h.finish_fill();
        let outcome = play(
            &mut h,
            3.0,
            &mut |h, index, challenge| {
                let mut out = honest_mini(h, index, challenge);
                if index == 2 {
                    if let ClientMessage::Tag { tag, .. } = &mut out[0] {
                        *tag = garbage(index);
                    }
                }
                Act::Send(out)
            },
            &mut |_, _, _| Act::Honest,
        );
        if matches!(outcome, Some(Err(_))) {
            detected += 1;
        }
    }
    let rate = detected as f64 / runs as f64;
    assert_eq!(rate, 1.0, "every tag is checked against its mini-round subtree root");
}

#[test]
fn tag_out_of_order_is_rejected() {
    let mut h = H::new(config(), 4);
    h.finish_fill();
    let outcome = play(
        &mut h,
        3.0,
        &mut |h, index, challenge| {
            let mut out = honest_mini(h, index, challenge);
            if index == 2 {
                if let ClientMessage::Tag { index, .. } = &mut out[0] {
                    *index = 3;
                }
            }
            Act::Send(out)
        },
        &mut |_, _, _| Act::Honest,
    );
    assert!(rejected_with(&outcome, "expected"), "{outcome:?}");
}

#[test]
fn replayed_tag_is_rejected() {
    let mut h = H::new(config(), 5);
    h.finish_fill();
    let outcome = play(
        &mut h,
        3.0,
        &mut |h, index, challenge| {
            let mut out = honest_mini(h, index, challenge);
            if index == 2 {
                let ClientMessage::Tag { index, tag } = &out[0] else { unreachable!() };
                out.push(ClientMessage::Tag { index: *index, tag: *tag });
            }
            Act::Send(out)
        },
        &mut |_, _, _| Act::Honest,
    );
    assert!(matches!(outcome, Some(Err(_))), "{outcome:?}");
}

#[test]
fn tag_for_unreleased_mini_round_is_rejected_even_if_in_order() {
    let mut h = H::new(config(), 6);
    h.finish_fill();
    let outcome = play(
        &mut h,
        3.0,
        &mut |h, index, challenge| {
            let mut out = honest_mini(h, index, challenge);
            if index == 4 {
                out.push(ClientMessage::Tag { index: 5, tag: garbage(5) });
            }
            Act::Send(out)
        },
        &mut |_, _, _| Act::Honest,
    );
    assert!(rejected_with(&outcome, "unreleased"), "{outcome:?}");
}

#[test]
fn silent_client_fails_at_the_hard_latency_limit() {
    let mut h = H::new(config(), 7);
    h.finish_fill();
    let outcome = play(&mut h, 3.0, &mut |_, index, _| if index < 10 { Act::Honest } else { Act::Idle }, &mut |_, _, _| Act::Honest);
    assert!(rejected_with(&outcome, "no tag"), "{outcome:?}");
    assert!(h.now - h.hold().nominal_release(10) <= 3000.0 + 1.0);
}

#[test]
fn late_tag_without_ticks_is_rejected_on_arrival() {
    let mut cfg = config();
    cfg.hold.hard_ms = 200.0;
    let mut h = H::new(cfg, 9);
    h.finish_fill();
    let outcome = play(
        &mut h,
        3.0,
        &mut |h, index, challenge| {
            let out = honest_mini(h, index, challenge);
            if index == 6 {
                let t = h.hold().nominal_release(6) + 250.0;
                h.now = t;
                let mut replies = Vec::new();
                for m in out {
                    replies.extend(h.s.handle(m, t));
                }
                h.push(replies);
                return Act::Idle;
            }
            Act::Send(out)
        },
        &mut |_, _, _| Act::Honest,
    );
    assert!(rejected_with(&outcome, "after release"), "{outcome:?}");
}

#[test]
fn commitment_before_all_tags_is_rejected() {
    let mut h = H::new(config(), 10);
    h.finish_fill();
    let outcome = play(
        &mut h,
        3.0,
        &mut |h, index, challenge| {
            let mut out = honest_mini(h, index, challenge);
            if index == 7 {
                out.swap(0, 1);
            }
            Act::Send(out)
        },
        &mut |_, _, _| Act::Honest,
    );
    assert!(rejected_with(&outcome, "before all tags"), "{outcome:?}");
}

#[test]
fn commitment_while_previous_answer_is_pending_is_rejected() {
    let mut h = H::new(config(), 11);
    h.finish_fill();
    let outcome = play(
        &mut h,
        3.0,
        &mut |h, index, challenge| {
            let mut out = honest_mini(h, index, challenge);
            if index == 7 {
                if let Some(ClientMessage::MacroCommit { index, commitment }) = out.get(1) {
                    out.push(ClientMessage::MacroCommit { index: index + 1, commitment: *commitment });
                }
            }
            Act::Send(out)
        },
        &mut |_, _, _| Act::Honest,
    );
    assert!(matches!(outcome, Some(Err(_))), "{outcome:?}");
}

#[test]
fn missing_answer_fails_at_the_answer_deadline() {
    let mut h = H::new(config(), 12);
    h.finish_fill();
    let outcome = play(&mut h, 3.0, &mut |_, _, _| Act::Honest, &mut |_, _, _| Act::Idle);
    assert!(rejected_with(&outcome, "answer deadline"), "{outcome:?}");
}

#[test]
fn answer_for_another_macro_round_is_rejected() {
    let mut h = H::new(config(), 13);
    h.finish_fill();
    let outcome = play(
        &mut h,
        3.0,
        &mut |_, _, _| Act::Honest,
        &mut |h, index, steps| {
            let answer = h.client().answer(index, &steps).unwrap();
            Act::Send(vec![ClientMessage::MacroAnswer { index: index as u32 + 1, answer }])
        },
    );
    assert!(matches!(outcome, Some(Err(_))), "{outcome:?}");
}

#[test]
fn tampered_opening_is_rejected() {
    let mut h = H::new(config(), 14);
    h.finish_fill();
    let outcome = play(
        &mut h,
        3.0,
        &mut |_, _, _| Act::Honest,
        &mut |h, index, steps| {
            let mut answer = h.client().answer(index, &steps).unwrap();
            answer.steps[1].after.blocks[0][0] ^= 1;
            Act::Send(vec![ClientMessage::MacroAnswer { index: index as u32, answer }])
        },
    );
    assert!(matches!(outcome, Some(Err(_))), "{outcome:?}");
}

#[test]
fn no_more_than_four_macro_rounds_of_challenges_before_the_first_is_verified() {
    let mut cfg = config();
    cfg.hold.answer_ms = 1500.0;
    let mut h = H::new(cfg, 15);
    h.finish_fill();
    let _ = play(&mut h, 3.0, &mut |_, _, _| Act::Honest, &mut |_, _, _| Act::Idle);
    let per = cfg.hold.macro_steps as u64 / cfg.hold.mini_steps as u64;
    let max = h.released.iter().copied().max().unwrap();
    assert!(max < 4 * per, "released mini-round {max} while macro-round 0 unverified");
}

#[test]
fn messages_after_failure_never_accept() {
    let mut h = H::new(config(), 16);
    h.finish_fill();
    h.send(ClientMessage::Tag { index: 7, tag: garbage(7) });
    assert!(h.over());
    let r = h.s.handle(ClientMessage::Ready { version: PROTOCOL_VERSION }, h.now);
    assert!(matches!(r.as_slice(), [ToClient::Done { accepted: false, .. }]));
    assert!(!h.s.accepted());
}

fn fast_attacker() -> DeviceModel {
    DeviceModel {
        step_us: 0.02,
        fill_step_us: 0.2,
        jitter: 0.0,
        thermal: 0.0,
        commit_ms: 1.0,
        answer_ms: 1.0,
        stall_p: 0.0,
        stall_lo_ms: 0.0,
        stall_hi_ms: 0.0,
    }
}

fn near_net() -> NetModel {
    NetModel {
        one_way_ms: 5.0,
        sigma: 0.0,
        rho: 0.0,
        stall_rate: 0.0,
        stall_lo_ms: 0.0,
        stall_hi_ms: 0.0,
    }
}

#[test]
fn batching_attacker_pays_for_its_bound_and_its_overdue_time() {
    let mut cfg = config();
    cfg.hold.hold_ms = 3000.0;
    cfg.hold.window_max_ms = 200.0;
    let r = simulate(cfg, fast_attacker(), near_net(), Policy { batch_ms: Some(300.0) }, 77);
    assert!(r.accepted, "{}", r.detail);
    assert!(r.window_ms > cfg.hold.fee_base_ms && r.fee > 0.05, "window {} fee {}", r.window_ms, r.fee);
    assert!(r.overdue_s > 0.1, "overdue {}", r.overdue_s);
    let credited = r.hold_s * 1000.0 - r.overdue_s * 1000.0;
    assert!(credited >= cfg.hold.hold_ms * (1.0 + r.fee) - 1.0);
    assert!(r.hold_s * 1000.0 > cfg.hold.hold_ms * 1.3, "hold {}", r.hold_s);
}

#[test]
fn stalled_releases_still_count_from_the_nominal_schedule() {
    let mut cfg = config();
    cfg.hold.max_in_flight = 4;
    cfg.hold.hold_ms = 3000.0;
    let r = simulate(cfg, fast_attacker(), near_net(), Policy { batch_ms: Some(400.0) }, 78);
    assert!(r.overdue_s >= 0.15 * r.hold_s, "overdue {} of {}", r.overdue_s, r.hold_s);
}

#[test]
fn long_idles_are_never_credited_and_the_session_fails() {
    let mut cfg = config();
    cfg.hold.hold_ms = 3000.0;
    cfg.hold.stretch_max = 2.0;
    let r = simulate(cfg, fast_attacker(), near_net(), Policy { batch_ms: Some(1500.0) }, 79);
    assert!(!r.accepted && r.detail.contains("not credited"), "{}", r.detail);
}

#[test]
fn acceptance_waits_for_the_answer_of_a_macro_round_after_the_hold_time() {
    let mut h = H::new(config(), 17);
    h.finish_fill();
    let mut answers_after_hold = 0;
    let outcome = play(&mut h, 3.0, &mut |_, _, _| Act::Honest, &mut |h, index, steps| {
        if h.now - h.hold().hold_start() >= 1500.0 {
            answers_after_hold += 1;
            assert!(h.s.outcome().is_none(), "accepted before the answer");
            if answers_after_hold == 1 {
                let mut answer = h.client().answer(index, &steps).unwrap();
                answer.steps[0].reads[0].blocks[0][0] ^= 1;
                return Act::Send(vec![ClientMessage::MacroAnswer { index: index as u32, answer }]);
            }
        }
        Act::Honest
    });
    assert!(matches!(outcome, Some(Err(_))), "{outcome:?}");
    assert_eq!(answers_after_hold, 1);
}

fn wire_hello(server: &PipelineServer) -> Vec<u8> {
    encode_server(&ServerMessage::Hello {
        version: PROTOCOL_VERSION,
        seed: server.seed(),
        block_count: server.config().block_count,
        hold: server.config().hold_shape(),
    })
}

fn scramble_status(bytes: &[u8], salt: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if out[0] == 6 {
        for (i, b) in out[41..].iter_mut().enumerate() {
            *b ^= salt.wrapping_mul(i as u8 + 1) | 1;
        }
    }
    out
}

fn drain(driver: &mut ClientDriver) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| driver.take_outgoing()).collect()
}

#[test]
fn mini_status_fields_are_informational_and_change_nothing_the_client_sends() {
    let mut server = PipelineServer::new(config(), challenge_source(18)).unwrap();
    let mut honest = ClientDriver::default();
    let mut misled = ClientDriver::default();
    let mut inbox: VecDeque<Vec<u8>> = VecDeque::from([wire_hello(&server)]);
    let mut now = 0.0;
    let mut statuses = 0;
    let mut finished = None;
    while server.outcome().is_none() || !inbox.is_empty() {
        let Some(bytes) = inbox.pop_front() else {
            now = server.next_wakeup().unwrap().max(now);
            let replies = server.tick(now);
            assert!(!replies.is_empty() || server.outcome().is_some(), "wake-up at {now} changed nothing");
            inbox.extend(replies.iter().map(|m| encode_server(&m.to_wire(now))));
            continue;
        };
        let outcome = honest.handle_server_bytes(&bytes).unwrap();
        let other = misled.handle_server_bytes(&scramble_status(&bytes, statuses as u8 + 7)).unwrap();
        assert_eq!(outcome, other);
        if let Ok(ServerMessage::Mini { status, .. }) = decode_server(&bytes) {
            statuses += 1;
            let hold = server.hold().unwrap();
            assert_eq!(status.window_ms as f64, hold.window_ms().round());
            assert_eq!(status.tags_received as u64, hold.tags_received());
        }
        if let DriverOutcome::Finished { accepted, .. } = outcome {
            finished = Some(accepted);
            break;
        }
        let mut state = outcome;
        loop {
            let sent = drain(&mut honest);
            assert_eq!(sent, drain(&mut misled));
            for reply in sent {
                now += 1.0;
                for out in server.handle(decode_client(&reply).unwrap(), now) {
                    inbox.push_back(encode_server(&out.to_wire(now)));
                }
            }
            if state != DriverOutcome::Busy || server.outcome().is_some() {
                break;
            }
            state = honest.continue_work().unwrap();
            assert_eq!(state, misled.continue_work().unwrap());
            now += 3.0;
        }
    }
    assert_eq!(finished, Some(true), "{:?}", server.outcome());
    assert!(statuses > 100);
}

#[test]
fn late_tag_is_rejected_by_the_hold_server_itself_without_a_tick() {
    let settings = config();
    let mut fresh = challenge_source(19);
    let mut hold = HoldServer::new(settings.hold, settings.block_count, &[1u8; 32], [2u8; 32], [3u8; 64], 0.0);
    let released = hold.release_due(0.0, &mut fresh);
    assert!(matches!(released.as_slice(), [ToClient::Mini { index: 0, .. }]));
    let reply = hold.on_tag(0, garbage(0), settings.hold.hard_ms + 1.0, &mut fresh);
    assert!(matches!(reply.as_slice(), [ToClient::Done { accepted: false, .. }]));
    assert_eq!(hold.outcome(), Some(&Err("mini-round 0: tag 3001 ms after release".to_string())));
}

fn tag_everything_and_withhold_commits(h: &mut H, until: f64) -> Vec<ClientMessage> {
    let mut withheld = Vec::new();
    loop {
        if let Some(message) = h.inbox.pop_front() {
            let ToClient::Mini { index, challenge, .. } = message else { return withheld };
            h.now += 1.0;
            for m in honest_mini(h, index, &challenge) {
                if matches!(m, ClientMessage::MacroCommit { .. }) {
                    withheld.push(m);
                } else {
                    h.send(m);
                }
            }
            continue;
        }
        let wake = h.s.next_wakeup().unwrap();
        if wake >= until || h.over() {
            return withheld;
        }
        h.advance(wake);
    }
}

fn sleep_with_withheld_commit(sleep_ms: f64, seed: u64) -> (H, f64, f64) {
    let mut cfg = config();
    cfg.hold.max_unverified_macros = 1;
    let mut h = H::new(cfg, seed);
    h.finish_fill();
    let wake_at = h.hold().hold_start() + sleep_ms;
    let withheld = tag_everything_and_withhold_commits(&mut h, wake_at);
    assert_eq!(h.hold().tags_received(), h.hold().released(), "attacker left a challenge untagged");
    let credited = h.hold().credited_ms(wake_at);
    let overdue = h.hold().overdue_ms(wake_at);
    if !h.over() {
        h.advance(wake_at);
        for m in withheld {
            h.send(m);
        }
        let _ = honest_play(&mut h);
    }
    (h, credited, overdue)
}

#[test]
fn attacker_who_stops_committing_and_sleeps_gets_no_credit_for_the_sleep() {
    let (h, credited, overdue) = sleep_with_withheld_commit(1600.0, 21);
    assert!(credited < 200.0, "credited {credited} ms while sleeping");
    assert!(overdue > 1000.0, "overdue {overdue} ms after sleeping 1600 ms with all released challenges tagged");
    if h.s.accepted() {
        assert!(h.now - h.hold().hold_start() >= 1500.0 + 1400.0, "accepted after {} ms", h.now - h.hold().hold_start());
    }
}

#[test]
fn macro_commitment_later_than_the_hard_limit_after_its_last_mini_round_fails() {
    let (h, _, _) = sleep_with_withheld_commit(3200.0, 22);
    assert!(rejected_with(&h.outcome(), "macro-round 0: commitment deadline missed"), "{:?}", h.outcome());
}

#[test]
fn acceptance_counts_only_time_covered_by_verified_macro_rounds() {
    let mut h = H::new(config(), 23);
    h.finish_fill();
    let start = h.hold().hold_start();
    let mut faking = false;
    let mut held_answer: Option<ClientMessage> = None;
    let mut guard = 0;
    while !h.over() {
        guard += 1;
        assert!(guard < 100_000, "runaway");
        if let Some(message) = h.inbox.pop_front() {
            match message {
                ToClient::Mini { index, challenge, .. } => {
                    let out = if faking { vec![ClientMessage::Tag { index, tag: garbage(index) }] } else { honest_mini(&mut h, index, &challenge) };
                    h.now += 1.0;
                    for m in out {
                        h.send(m);
                    }
                }
                ToClient::MacroChecks { index, steps } => {
                    let answer = ClientMessage::MacroAnswer {
                        index: index as u32,
                        answer: h.client().answer(index, &steps).unwrap(),
                    };
                    if !faking && h.now - start >= 400.0 {
                        faking = true;
                        held_answer = Some(answer);
                        continue;
                    }
                    h.send(answer);
                    let c = h.client();
                    if c.macro_complete() {
                        let m = commit_message(c);
                        h.send(m);
                    }
                }
                ToClient::Done { .. } => break,
                _ => panic!("fill message during hold"),
            }
            continue;
        }
        let wake = h.s.next_wakeup().unwrap();
        let send_at = start + 1510.0;
        if held_answer.is_some() && wake > send_at {
            h.advance(send_at);
            let answer = held_answer.take().unwrap();
            h.send(answer);
            continue;
        }
        h.advance(wake);
    }
    assert!(!h.s.accepted(), "accepted with unverified tags: {:?}", h.outcome());
}

#[test]
fn running_overdue_of_an_outstanding_late_tag_counts_before_it_arrives() {
    let mut h = H::new(config(), 24);
    h.finish_fill();
    let mut growth = None;
    let _ = play(
        &mut h,
        3.0,
        &mut |h, index, challenge| {
            if index == 30 && growth.is_none() {
                let hold = h.hold();
                let late = hold.nominal_release(30) + hold.window_ms() + 300.0;
                growth = Some(hold.overdue_ms(late) - hold.overdue_ms(h.now));
            }
            Act::Send(honest_mini(h, index, challenge))
        },
        &mut |_, _, _| Act::Honest,
    );
    let growth = growth.unwrap();
    assert!(growth >= 299.0, "overdue grew by {growth} ms while mini-round 30 was 300 ms past its window");
}

#[test]
fn late_macro_commitment_is_rejected_by_the_hold_server_itself_without_a_tick() {
    let settings = config();
    let per = (settings.hold.macro_steps / settings.hold.mini_steps) as u64;
    let mut fresh = challenge_source(25);
    let mut hold = HoldServer::new(settings.hold, settings.block_count, &[1u8; 32], [2u8; 32], [3u8; 64], 0.0);
    for index in 0..per {
        let now = index as f64 * settings.hold.period_ms;
        hold.release_due(now, &mut fresh);
        hold.on_tag(index, garbage(index), now + 1.0, &mut fresh);
    }
    assert!(hold.outcome().is_none());
    let late = (per - 1) as f64 * settings.hold.period_ms + settings.hold.hard_ms + 1.0;
    let reply = hold.on_commit(0, proto::protocol::Commitment { final_state: [0u8; 64], arena_root: [0u8; 32] }, late, &mut fresh);
    assert!(matches!(reply.as_slice(), [ToClient::Done { accepted: false, .. }]));
    assert_eq!(hold.outcome(), Some(&Err("macro-round 0: commitment deadline missed".to_string())));
}

#[test]
fn honest_client_whose_last_answer_comes_before_the_hold_time_is_accepted_by_the_timer() {
    for (hold_ms, seed) in [(1513.7, 26), (1519.9, 27), (2077.7, 28)] {
        let mut cfg = config();
        cfg.hold.hold_ms = hold_ms;
        let mut h = H::new(cfg, seed);
        h.now = 1234.5678 * seed as f64 + 0.1;
        h.finish_fill();
        let mut last_answer_at = 0.0;
        let outcome = play(&mut h, 3.0, &mut |_, _, _| Act::Honest, &mut |h, _, _| {
            last_answer_at = h.now;
            Act::Honest
        });
        assert!(matches!(outcome, Some(Ok(_))), "hold {hold_ms}: {outcome:?}");
        let start = h.hold().hold_start();
        assert!(last_answer_at - start < hold_ms, "hold {hold_ms}: the last answer came after the hold time");
        assert!((h.now - start - hold_ms).abs() < 0.01, "hold {hold_ms}: accepted after {} ms", h.now - start);
    }
}

#[test]
fn client_that_never_commits_fails_at_the_commitment_deadline_not_at_the_stretch_limit() {
    let mut h = H::new(config(), 29);
    h.finish_fill();
    let per = (config().hold.macro_steps / config().hold.mini_steps) as u64;
    let _ = tag_everything_and_withhold_commits(&mut h, f64::INFINITY);
    assert!(rejected_with(&h.outcome(), "macro-round 0: commitment deadline missed"), "{:?}", h.outcome());
    let deadline = h.hold().nominal_release(per - 1) + config().hold.hard_ms;
    assert!(h.now <= deadline + 1.0, "failed {} ms after the commitment deadline", h.now - deadline);
}

#[test]
fn honest_client_is_accepted_in_the_reply_to_its_last_answer() {
    let mut h = H::new(config(), 30);
    h.finish_fill();
    let mut accepted_on_answer = false;
    let outcome = play(&mut h, 3.0, &mut |_, _, _| Act::Honest, &mut |h, index, steps| {
        let answer = h.client().answer(index, &steps).unwrap();
        h.send(ClientMessage::MacroAnswer { index: index as u32, answer });
        if h.over() {
            accepted_on_answer = h.s.accepted();
            return Act::Send(Vec::new());
        }
        let c = h.client();
        Act::Send(if c.macro_complete() { vec![commit_message(c)] } else { Vec::new() })
    });
    assert!(matches!(outcome, Some(Ok(_))), "{outcome:?}");
    assert!(accepted_on_answer, "acceptance waited for a timer after the last answer");
}

fn tagged_server(macros: u64, seed: u64) -> (HoldServer, Box<dyn FnMut() -> Seed + Send>, f64, u64) {
    let settings = config();
    let per = (settings.hold.macro_steps / settings.hold.mini_steps) as u64;
    let mut fresh = challenge_source(seed);
    let mut hold = HoldServer::new(settings.hold, settings.block_count, &[1u8; 32], [2u8; 32], [3u8; 64], 0.0);
    let mut now = 0.0;
    for index in 0..per * macros {
        now = index as f64 * settings.hold.period_ms;
        hold.release_due(now, &mut fresh);
        hold.on_tag(index, garbage(index), now + 1.0, &mut fresh);
    }
    assert!(hold.outcome().is_none());
    (hold, fresh, now + 1.0, per)
}

fn zero_commitment() -> proto::protocol::Commitment {
    proto::protocol::Commitment { final_state: [0u8; 64], arena_root: [0u8; 32] }
}

#[test]
fn commitment_that_skips_a_macro_round_is_rejected() {
    let (mut hold, mut fresh, now, _) = tagged_server(2, 41);
    hold.on_commit(1, zero_commitment(), now, &mut fresh);
    assert_eq!(hold.outcome(), Some(&Err("commitment for macro-round 1, expected 0".to_string())));
}

#[test]
fn second_commitment_while_the_first_is_unanswered_is_rejected_even_with_all_its_tags() {
    let (mut hold, mut fresh, now, _) = tagged_server(2, 42);
    let reply = hold.on_commit(0, zero_commitment(), now, &mut fresh);
    assert!(matches!(reply.as_slice(), [ToClient::MacroChecks { index: 0, .. }]));
    hold.on_commit(1, zero_commitment(), now + 1.0, &mut fresh);
    assert_eq!(hold.outcome(), Some(&Err("commitment before previous macro-round was answered".to_string())));
}

#[test]
fn answer_naming_another_macro_round_is_rejected_for_that_reason() {
    let (mut hold, mut fresh, now, _) = tagged_server(2, 43);
    hold.on_commit(0, zero_commitment(), now, &mut fresh);
    let empty = proto::protocol::Answer { steps: Vec::new(), window: Default::default(), proofs: proto::protocol::TreeProofs { old_arena: Vec::new(), new_arena: Vec::new() } };
    hold.on_answer(1, &empty, now + 1.0, &mut fresh);
    assert_eq!(hold.outcome(), Some(&Err("answer for macro-round 1, expected 0".to_string())));
}

#[test]
fn late_answer_is_rejected_by_the_hold_server_itself_without_a_tick() {
    let (mut hold, mut fresh, now, _) = tagged_server(1, 44);
    hold.on_commit(0, zero_commitment(), now, &mut fresh);
    let empty = proto::protocol::Answer { steps: Vec::new(), window: Default::default(), proofs: proto::protocol::TreeProofs { old_arena: Vec::new(), new_arena: Vec::new() } };
    hold.on_answer(0, &empty, now + config().hold.answer_ms + 1.0, &mut fresh);
    assert_eq!(hold.outcome(), Some(&Err("macro-round 0: answer deadline missed".to_string())));
}
