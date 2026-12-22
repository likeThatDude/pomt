use std::collections::{HashMap, HashSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use proto::{ReadRange, Seed, SessionId, StepKind};
use proto::driver::{ClientDriver, DriverOutcome};
use proto::hold::HoldClient;
use proto::hold_server::HoldConfig;
use proto::pipeline::{ClientOverrides, NextRound, PipelineConfig, PipelineServer, Schedule, ToClient};
use proto::protocol::{Checks, Client, SweepPlan};
use proto::wire::{ClientMessage, HoldStatus, PROTOCOL_VERSION, ServerMessage, decode_client, decode_server, encode_client, encode_server};

const BLOCKS: u64 = 3072;
const FILL_ROUNDS: u32 = 6;
const SLACK_MS: f64 = 300.0;
const ANSWER_MS: f64 = 2000.0;
const PERIOD_MS: f64 = 10.0;
const WINDOW_MIN_MS: f64 = 60.0;
const WINDOW_MAX_MS: f64 = 600.0;
const WARMUP_TAGS: u64 = 16;

fn hold_config(hold_ms: f64) -> HoldConfig {
    HoldConfig {
        reads: 8,
        macro_steps: 512,
        mini_steps: 128,
        random_checks: 3,
        period_ms: PERIOD_MS,
        max_in_flight: 64,
        max_unverified_macros: 3,
        window_min_ms: WINDOW_MIN_MS,
        window_max_ms: WINDOW_MAX_MS,
        median_factor: 1.5,
        warmup_tags: WARMUP_TAGS,
        fee_per_s: 1.0,
        fee_base_ms: WINDOW_MIN_MS,
        stretch_max: 11.0,
        hard_ms: 3000.0,
        answer_ms: ANSWER_MS,
        hold_ms,
    }
}

fn config(hold_ms: f64, schedule: Option<Schedule>) -> PipelineConfig {
    PipelineConfig {
        block_count: BLOCKS,
        sweep: SweepPlan {
            chunk_steps: 256,
            first_refs: 8,
            second_refs: 4,
        },
        checks: 8,
        slack_ms: SLACK_MS,
        sweep_step_ns: 8000.0,
        first_round_step_ns: 8000.0,
        answer_ms: ANSWER_MS,
        schedule,
        fill_round_ms: None,
        hold: hold_config(hold_ms),
    }
}

fn challenges(tag: u8) -> Box<dyn FnMut() -> Seed + Send> {
    let mut counter = 0u64;
    Box::new(move || {
        counter += 1;
        let mut input = [0u8; 9];
        input[0] = tag;
        input[1..].copy_from_slice(&counter.to_le_bytes());
        *blake3::hash(&input).as_bytes()
    })
}

fn new_pair(hold_ms: f64, schedule: Option<Schedule>, tag: u8) -> (PipelineServer, PipelineClient) {
    pair_from(config(hold_ms, schedule), tag)
}

fn pair_from(settings: PipelineConfig, tag: u8) -> (PipelineServer, PipelineClient) {
    let server = PipelineServer::new(settings, challenges(tag)).unwrap();
    let client = PipelineClient::new(&server);
    (server, client)
}

struct PipelineClient {
    fill: Option<Client>,
    seed: SessionId,
    settings: PipelineConfig,
    hold: Option<HoldClient>,
    minis: VecDeque<Seed>,
    checks: Option<(u64, Vec<u32>)>,
}

impl PipelineClient {
    fn new(server: &PipelineServer) -> PipelineClient {
        PipelineClient {
            fill: Some(Client::new(&server.seed(), BLOCKS)),
            seed: server.seed(),
            settings: *server.config(),
            hold: None,
            minis: VecDeque::new(),
            checks: None,
        }
    }

    fn fill(&mut self) -> &mut Client {
        self.fill.as_mut().expect("fill client already moved to the hold")
    }

    fn hold_client(&mut self) -> &mut HoldClient {
        if self.hold.is_none() {
            let fill = self.fill.take().unwrap();
            let params = self.settings.hold.params(BLOCKS);
            self.hold = Some(HoldClient::from_fill(fill, &self.seed, params).unwrap());
        }
        self.hold.as_mut().unwrap()
    }

    fn hold_work(&mut self) -> Vec<ClientMessage> {
        let mut out = Vec::new();
        loop {
            if let Some((index, steps)) = self.checks.take() {
                let answer = self.hold_client().answer(index, &steps).unwrap();
                out.push(ClientMessage::MacroAnswer { index: index as u32, answer });
                continue;
            }
            let hold = self.hold_client();
            if hold.macro_complete() && hold.awaiting_answer().is_none() {
                let (index, commitment) = hold.commit().unwrap();
                out.push(ClientMessage::MacroCommit { index: index as u32, commitment });
                continue;
            }
            if hold.macro_complete() {
                return out;
            }
            let Some(challenge) = self.minis.pop_front() else { return out };
            let (index, tag) = self.hold_client().run_mini(&challenge).unwrap();
            out.push(ClientMessage::Tag { index, tag });
        }
    }

    fn on_message(&mut self, message: &ToClient) -> Vec<ClientMessage> {
        match message {
            ToClient::Start(next) => vec![commit_for(self, next)],
            ToClient::ChecksAndNext { round, checks, next } => {
                let mut out = vec![ClientMessage::Answer {
                    round: *round,
                    answer: self.fill().answer(checks),
                }];
                if let Some(next) = next {
                    out.push(commit_for(self, next));
                }
                out
            }
            ToClient::Mini { challenge, .. } => {
                self.minis.push_back(*challenge);
                self.hold_work()
            }
            ToClient::MacroChecks { index, steps } => {
                self.checks = Some((*index, steps.clone()));
                self.hold_work()
            }
            ToClient::Done { .. } => Vec::new(),
        }
    }
}

fn ready() -> ClientMessage {
    ClientMessage::Ready {
        version: PROTOCOL_VERSION,
    }
}

fn done_accepted(messages: &[ToClient]) -> Option<bool> {
    messages.iter().find_map(|m| match m {
        ToClient::Done { accepted, .. } => Some(*accepted),
        _ => None,
    })
}

fn run_honest(server: &mut PipelineServer, client: &mut PipelineClient, mut delay: impl FnMut(&ClientMessage, u32) -> f64) -> f64 {
    let mut now = 0.0;
    let mut inbox: VecDeque<ToClient> = server.handle(ready(), now).into();
    let mut sent = 0u32;
    loop {
        let Some(message) = inbox.pop_front() else {
            if server.outcome().is_some() {
                return now;
            }
            let (at, replies) = wake_up(server, now);
            now = at;
            inbox.extend(replies);
            continue;
        };
        if matches!(message, ToClient::Done { .. }) {
            return now;
        }
        for reply in client.on_message(&message) {
            now += delay(&reply, sent);
            sent += 1;
            inbox.extend(server.handle(reply, now));
        }
    }
}

fn wake_up(server: &mut PipelineServer, now: f64) -> (f64, Vec<ToClient>) {
    let at = server.next_wakeup().expect("server went silent").max(now);
    let replies = server.tick(at);
    assert!(!replies.is_empty() || server.outcome().is_some(), "wake-up at {at} changed nothing");
    (at, replies)
}

fn play_until_checks(server: &mut PipelineServer, client: &mut PipelineClient, round: u32) -> (ToClient, f64) {
    let mut now = 0.0;
    let mut inbox: VecDeque<ToClient> = server.handle(ready(), now).into();
    loop {
        let message = inbox.pop_front().expect("server went silent");
        if let ToClient::ChecksAndNext { round: r, .. } = &message {
            if *r == round {
                return (message, now);
            }
        }
        assert!(!matches!(message, ToClient::Done { .. }), "session ended before round {round}");
        for reply in client.on_message(&message) {
            now += 1.0;
            inbox.extend(server.handle(reply, now));
        }
    }
}

fn split(message: ToClient) -> (u32, Checks, Option<NextRound>) {
    match message {
        ToClient::ChecksAndNext { round, checks, next } => (round, checks, next),
        _ => panic!("expected checks"),
    }
}

fn commit_for(client: &mut PipelineClient, next: &NextRound) -> ClientMessage {
    client.fill().run_round(&next.plan, &next.challenge);
    ClientMessage::Commit {
        round: next.round,
        commitment: client.fill().commit(),
    }
}

fn answer_bytes(client: &mut PipelineClient, checks: &Checks) -> Vec<u8> {
    encode_client(&ClientMessage::Answer {
        round: 0,
        answer: client.fill().answer(checks),
    })
}

fn answer_from(bytes: &[u8], round: u32) -> ClientMessage {
    match decode_client(bytes).unwrap() {
        ClientMessage::Answer { answer, .. } => ClientMessage::Answer { round, answer },
        _ => unreachable!(),
    }
}

fn verified_macros(server: &PipelineServer) -> u64 {
    server.hold().map_or(0, |h| h.verified_macros())
}

const ROUND: u32 = FILL_ROUNDS - 3;

#[test]
fn honest_pipelined_client_passes_fill_and_hold() {
    let (mut server, mut client) = new_pair(50.0, None, 1);
    run_honest(&mut server, &mut client, |_, _| 1.0);
    assert!(server.accepted(), "{:?}", server.outcome());
    assert_eq!(server.rounds_verified(), FILL_ROUNDS);
    assert!(verified_macros(&server) >= 2);
}

#[test]
fn pipelined_commitments_match_the_sequential_reference() {
    let (mut server, mut client) = new_pair(20.0, None, 2);
    let mut now = 0.0;
    let mut issued: Vec<NextRound> = Vec::new();
    let mut commits = Vec::new();
    let mut inbox: VecDeque<ToClient> = server.handle(ready(), now).into();
    while let Some(message) = inbox.pop_front() {
        match &message {
            ToClient::Start(n) | ToClient::ChecksAndNext { next: Some(n), .. } => issued.push(*n),
            ToClient::Mini { .. } => break,
            _ => {}
        }
        for reply in client.on_message(&message) {
            if let ClientMessage::Commit { commitment, .. } = &reply {
                commits.push(commitment.arena_root);
            }
            now += 1.0;
            inbox.extend(server.handle(reply, now));
        }
    }
    assert!(server.hold_started_at().is_some(), "{:?}", server.outcome());
    assert_eq!(issued.len(), FILL_ROUNDS as usize);
    assert_eq!(issued.len(), commits.len());
    let mut reference = Client::new(&server.seed(), BLOCKS);
    for (k, (n, commit)) in issued.iter().zip(&commits).enumerate() {
        assert_eq!(n.round as usize, k);
        reference.run_round(&n.plan, &n.challenge);
        let c = reference.commit();
        assert_eq!(c.arena_root, *commit, "round {k}");
        let _ = reference.answer(&Checks { steps: vec![0] });
    }
}

#[test]
fn every_round_number_is_two_consecutive_fresh_generator_outputs() {
    let outputs: Arc<Mutex<Vec<Seed>>> = Arc::default();
    let log = outputs.clone();
    let mut counter = 0u64;
    let fresh = Box::new(move || {
        counter += 1;
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&counter.to_le_bytes());
        log.lock().unwrap().push(out);
        out
    });
    let mut server = PipelineServer::new(config(20.0, None), fresh).unwrap();
    let mut client = PipelineClient::new(&server);
    let mut now = 0.0;
    let mut issued: Vec<NextRound> = Vec::new();
    let mut inbox: VecDeque<ToClient> = server.handle(ready(), now).into();
    while let Some(message) = inbox.pop_front() {
        match &message {
            ToClient::Start(n) | ToClient::ChecksAndNext { next: Some(n), .. } => issued.push(*n),
            ToClient::Mini { .. } => break,
            _ => {}
        }
        for reply in client.on_message(&message) {
            now += 1.0;
            inbox.extend(server.handle(reply, now));
        }
    }
    assert_eq!(issued.len(), FILL_ROUNDS as usize, "{:?}", server.outcome());
    let outputs = outputs.lock().unwrap();
    let mut halves = HashSet::new();
    for n in &issued {
        let (first, second) = n.challenge.split_at(32);
        let at = outputs.iter().position(|o| o[..] == *first).unwrap_or_else(|| panic!("round {}: first half not generated", n.round));
        assert_eq!(outputs.get(at + 1).map(|o| &o[..]), Some(second), "round {}", n.round);
        assert_ne!(first, second, "round {}", n.round);
        assert!(halves.insert(first.to_vec()), "round {}: first half repeated", n.round);
        assert!(halves.insert(second.to_vec()), "round {}: second half repeated", n.round);
    }
}

#[test]
fn commit_for_next_round_before_answer_is_rejected() {
    let (mut server, mut client) = new_pair(1000.0, None, 3);
    let (message, now) = play_until_checks(&mut server, &mut client, ROUND);
    let (round, checks, next) = split(message);
    let answer = answer_bytes(&mut client, &checks);
    let commit = commit_for(&mut client, &next.unwrap());
    let reply = server.handle(commit, now + 1.0);
    assert_eq!(done_accepted(&reply), Some(false));
    let reply = server.handle(answer_from(&answer, round), now + 2.0);
    assert_eq!(done_accepted(&reply), Some(false));
    assert!(!server.accepted());
}

#[test]
fn forged_answer_fails_session_and_next_commit_gets_no_checks() {
    let (mut server, mut client) = new_pair(1000.0, None, 4);
    let (message, now) = play_until_checks(&mut server, &mut client, ROUND);
    let (round, checks, next) = split(message);
    let mut answer = client.fill().answer(&checks);
    answer.steps[1].after.blocks[0][5] ^= 1;
    let reply = server.handle(ClientMessage::Answer { round, answer }, now + 1.0);
    assert_eq!(done_accepted(&reply), Some(false));
    let reply = server.handle(commit_for(&mut client, &next.unwrap()), now + 2.0);
    assert!(reply.iter().all(|m| !matches!(m, ToClient::ChecksAndNext { .. })));
    assert!(!server.accepted());
}

#[test]
fn next_commit_deadline_counts_from_checks_message_not_from_answer() {
    let (mut server, mut client) = new_pair(1000.0, None, 5);
    let (message, sent_at) = play_until_checks(&mut server, &mut client, ROUND);
    let (round, checks, next) = split(message);
    let next = next.unwrap();
    let deadline = next.deadline_at;
    assert!(deadline > sent_at + SLACK_MS && deadline < sent_at + SLACK_MS + 10.0);
    let answer = answer_bytes(&mut client, &checks);
    assert!(server.handle(answer_from(&answer, round), deadline - 1.0).is_empty());
    let reply = server.handle(commit_for(&mut client, &next), deadline + 1.0);
    assert_eq!(done_accepted(&reply), Some(false));
}

#[test]
fn honest_commit_just_before_the_deadline_is_accepted() {
    let (mut server, mut client) = new_pair(1000.0, None, 6);
    let (message, _) = play_until_checks(&mut server, &mut client, ROUND);
    let (round, checks, next) = split(message);
    let next = next.unwrap();
    let answer = answer_bytes(&mut client, &checks);
    assert!(server.handle(answer_from(&answer, round), next.deadline_at - 2.0).is_empty());
    let reply = server.handle(commit_for(&mut client, &next), next.deadline_at - 1.0);
    assert!(matches!(reply.as_slice(), [ToClient::ChecksAndNext { .. }]));
}

#[test]
fn answer_after_next_commit_deadline_is_rejected() {
    let (mut server, mut client) = new_pair(1000.0, None, 7);
    let (message, _) = play_until_checks(&mut server, &mut client, ROUND);
    let (round, checks, next) = split(message);
    let answer = answer_bytes(&mut client, &checks);
    let reply = server.handle(answer_from(&answer, round), next.unwrap().deadline_at + 1.0);
    assert_eq!(done_accepted(&reply), Some(false));
}

#[test]
fn replayed_answer_is_rejected() {
    let (mut server, mut client) = new_pair(1000.0, None, 8);
    let (message, now) = play_until_checks(&mut server, &mut client, ROUND);
    let (round, checks, _) = split(message);
    let answer = answer_bytes(&mut client, &checks);
    assert!(server.handle(answer_from(&answer, round), now + 1.0).is_empty());
    let reply = server.handle(answer_from(&answer, round), now + 2.0);
    assert_eq!(done_accepted(&reply), Some(false));
}

#[test]
fn answer_before_checks_is_rejected() {
    let (mut server, mut client) = new_pair(1000.0, None, 9);
    let (message, now) = play_until_checks(&mut server, &mut client, ROUND);
    let (round, checks, next) = split(message);
    let answer = answer_bytes(&mut client, &checks);
    assert!(server.handle(answer_from(&answer, round), now + 1.0).is_empty());
    let reply = server.handle(answer_from(&answer, round + 1), now + 2.0);
    assert_eq!(done_accepted(&reply), Some(false));
    let _ = next;
}

#[test]
fn answer_labelled_with_another_round_is_rejected() {
    let (mut server, mut client) = new_pair(1000.0, None, 10);
    let (message, now) = play_until_checks(&mut server, &mut client, ROUND);
    let (round, checks, _) = split(message);
    let answer = answer_bytes(&mut client, &checks);
    let reply = server.handle(answer_from(&answer, round + 1), now + 1.0);
    assert_eq!(done_accepted(&reply), Some(false));
}

#[test]
fn commit_labelled_with_another_round_is_rejected() {
    let (mut server, mut client) = new_pair(1000.0, None, 30);
    let (message, now) = play_until_checks(&mut server, &mut client, ROUND);
    let (round, checks, next) = split(message);
    let answer = answer_bytes(&mut client, &checks);
    assert!(server.handle(answer_from(&answer, round), now + 1.0).is_empty());
    let ClientMessage::Commit { commitment, .. } = commit_for(&mut client, &next.unwrap()) else {
        unreachable!()
    };
    let reply = server.handle(ClientMessage::Commit { round: round + 2, commitment }, now + 2.0);
    assert_eq!(done_accepted(&reply), Some(false));
    assert!(!server.accepted());
}

#[test]
fn answer_from_arena_already_advanced_to_next_round_is_rejected() {
    let (mut server, mut client) = new_pair(1000.0, None, 11);
    let (message, now) = play_until_checks(&mut server, &mut client, ROUND);
    let (round, checks, next) = split(message);
    let next = next.unwrap();
    client.fill().run_round(&next.plan, &next.challenge);
    let lazy = catch_unwind(AssertUnwindSafe(|| client.fill().answer(&checks)));
    match lazy {
        Err(_) => {}
        Ok(answer) => {
            let reply = server.handle(ClientMessage::Answer { round, answer }, now + 1.0);
            assert_eq!(done_accepted(&reply), Some(false));
        }
    }
    assert!(!server.accepted());
}

#[test]
fn commit_computed_with_the_previous_challenge_is_rejected() {
    let (mut server, mut client) = new_pair(1000.0, None, 12);
    let (message, now) = play_until_checks(&mut server, &mut client, ROUND - 1);
    let (round, checks, next) = split(message);
    let current = next.unwrap();
    let answer = client.fill().answer(&checks);
    assert!(server.handle(ClientMessage::Answer { round, answer }, now + 1.0).is_empty());
    let (round, checks, next) = split(server.handle(commit_for(&mut client, &current), now + 2.0).pop().unwrap());
    let answer = client.fill().answer(&checks);
    assert!(server.handle(ClientMessage::Answer { round, answer }, now + 3.0).is_empty());
    let mut forged = next.unwrap();
    forged.challenge = current.challenge;
    let (_, checks, _) = split(server.handle(commit_for(&mut client, &forged), now + 4.0).pop().unwrap());
    let answer = client.fill().answer(&checks);
    let reply = server.handle(ClientMessage::Answer { round: forged.round, answer }, now + 5.0);
    assert_eq!(done_accepted(&reply), Some(false));
}

#[test]
fn commit_computed_with_another_sessions_challenge_is_rejected() {
    let (mut other, mut other_client) = new_pair(1000.0, None, 14);
    let (other_message, _) = play_until_checks(&mut other, &mut other_client, ROUND);
    let (_, _, other_next) = split(other_message);
    let (mut server, mut client) = new_pair(1000.0, None, 15);
    let (message, now) = play_until_checks(&mut server, &mut client, ROUND);
    let (round, checks, next) = split(message);
    let answer = client.fill().answer(&checks);
    assert!(server.handle(ClientMessage::Answer { round, answer }, now + 1.0).is_empty());
    let mut forged = next.unwrap();
    forged.challenge = other_next.unwrap().challenge;
    let (_, checks, _) = split(server.handle(commit_for(&mut client, &forged), now + 2.0).pop().unwrap());
    let answer = client.fill().answer(&checks);
    let reply = server.handle(ClientMessage::Answer { round: forged.round, answer }, now + 3.0);
    assert_eq!(done_accepted(&reply), Some(false));
}

fn play_until_final_checks(server: &mut PipelineServer, client: &mut PipelineClient) -> (ToClient, f64) {
    let mut now = 0.0;
    let mut inbox: VecDeque<ToClient> = server.handle(ready(), now).into();
    loop {
        let message = inbox.pop_front().expect("server went silent");
        if let ToClient::ChecksAndNext { next: None, .. } = &message {
            return (message, now);
        }
        assert!(!matches!(message, ToClient::Done { .. }), "session ended early");
        for reply in client.on_message(&message) {
            now += 1.0;
            inbox.extend(server.handle(reply, now));
        }
    }
}

#[test]
fn hold_starts_only_after_the_last_fill_answer_verifies() {
    let (mut server, mut client) = new_pair(10.0, None, 16);
    let (message, now) = play_until_final_checks(&mut server, &mut client);
    assert!(server.outcome().is_none() && server.hold_started_at().is_none(), "hold started before the last fill answer");
    let (round, checks, _) = split(message);
    let answer = client.fill().answer(&checks);
    let reply = server.handle(ClientMessage::Answer { round, answer }, now + 1.0);
    assert!(matches!(reply.as_slice(), [ToClient::Mini { index: 0, .. }]), "{:?}", server.outcome());
    assert_eq!(server.hold_started_at(), Some(now + 1.0));
    assert_eq!(server.rounds_verified(), FILL_ROUNDS);
}

#[test]
fn forged_last_answer_is_rejected() {
    let (mut server, mut client) = new_pair(10.0, None, 17);
    let (message, now) = play_until_final_checks(&mut server, &mut client);
    let (round, checks, _) = split(message);
    let mut answer = client.fill().answer(&checks);
    answer.steps[0].reads[0].blocks[0][0] ^= 1;
    let reply = server.handle(ClientMessage::Answer { round, answer }, now + 1.0);
    assert_eq!(done_accepted(&reply), Some(false));
}

#[test]
fn missing_last_answer_times_out() {
    let (mut server, mut client) = new_pair(10.0, None, 18);
    let (_, now) = play_until_final_checks(&mut server, &mut client);
    let reply = server.tick(now + ANSWER_MS + 1.0);
    assert_eq!(done_accepted(&reply), Some(false));
}

#[test]
fn late_last_answer_is_rejected() {
    let (mut server, mut client) = new_pair(10.0, None, 19);
    let (message, now) = play_until_final_checks(&mut server, &mut client);
    let (round, checks, _) = split(message);
    let answer = client.fill().answer(&checks);
    let reply = server.handle(ClientMessage::Answer { round, answer }, now + ANSWER_MS + 1.0);
    assert_eq!(done_accepted(&reply), Some(false));
}

#[test]
fn commit_after_the_last_round_is_rejected() {
    let (mut server, mut client) = new_pair(10.0, None, 20);
    let (message, now) = play_until_final_checks(&mut server, &mut client);
    let (_, checks, _) = split(message);
    let _ = client.fill().answer(&checks);
    let reply = server.handle(
        ClientMessage::Commit {
            round: 99,
            commitment: client.fill().commit(),
        },
        now + 1.0,
    );
    assert_eq!(done_accepted(&reply), Some(false));
}

#[test]
fn session_includes_whole_fill_and_a_macro_round_even_with_a_short_hold_time() {
    let mut settings = config(1.0, None);
    settings.hold.stretch_max = 1e6;
    let (mut server, mut client) = pair_from(settings, 21);
    run_honest(&mut server, &mut client, |_, _| 1.0);
    assert!(server.accepted());
    assert_eq!(server.rounds_verified(), FILL_ROUNDS);
    assert_eq!(verified_macros(&server), 1);
}

#[test]
fn hold_time_starts_when_the_first_mini_round_challenge_is_sent() {
    let (mut server, mut client) = new_pair(300.0, None, 22);
    let mut first_mini_at: Option<f64> = None;
    let mut now = 0.0;
    let mut inbox: VecDeque<ToClient> = server.handle(ready(), now).into();
    loop {
        let Some(message) = inbox.pop_front() else {
            if server.outcome().is_some() {
                break;
            }
            let (at, released) = wake_up(&mut server, now);
            now = at;
            if first_mini_at.is_none() && released.iter().any(|m| matches!(m, ToClient::Mini { .. })) {
                first_mini_at = Some(now);
            }
            inbox.extend(released);
            continue;
        };
        for reply in client.on_message(&message) {
            now += 1.0;
            let replies = server.handle(reply, now);
            if first_mini_at.is_none() && replies.iter().any(|m| matches!(m, ToClient::Mini { .. })) {
                first_mini_at = Some(now);
            }
            inbox.extend(replies);
        }
    }
    assert!(server.accepted(), "{:?}", server.outcome());
    assert_eq!(server.hold_started_at(), first_mini_at);
    assert!(now - first_mini_at.unwrap() >= 300.0);
}

#[test]
fn messages_after_failure_never_accept() {
    let (mut server, mut client) = new_pair(10.0, None, 23);
    let (message, now) = play_until_checks(&mut server, &mut client, ROUND);
    let (round, checks, next) = split(message);
    let answer = answer_bytes(&mut client, &checks);
    let reply = server.handle(answer_from(&answer, round + 5), now + 1.0);
    assert_eq!(done_accepted(&reply), Some(false));
    assert_eq!(done_accepted(&server.handle(answer_from(&answer, round), now + 2.0)), Some(false));
    assert_eq!(done_accepted(&server.handle(commit_for(&mut client, &next.unwrap()), now + 3.0)), Some(false));
    assert!(!server.accepted());
}

const SCHEDULE: Schedule = Schedule {
    sweep_step_ns: 8000.0,
    pace_factor: 1.0,
    round_ms: 5.0,
    budget_ms: 60.0,
};

#[test]
fn cumulative_schedule_passes_honest_client_with_one_stall() {
    let (mut server, mut client) = new_pair(200.0, Some(SCHEDULE), 24);
    run_honest(&mut server, &mut client, |m, _| match m {
        ClientMessage::Commit { round: 3, .. } => 50.0,
        ClientMessage::Commit { .. } => 3.0,
        _ => 0.5,
    });
    assert!(server.accepted(), "{:?}", server.outcome());
}

#[test]
fn cumulative_schedule_stops_attacker_who_waits_for_every_per_round_deadline() {
    let (mut server, mut client) = new_pair(2000.0, Some(SCHEDULE), 25);
    let mut now = 0.0;
    let mut inbox: VecDeque<ToClient> = server.handle(ready(), now).into();
    let mut deadline = 0.0;
    while let Some(message) = inbox.pop_front() {
        match &message {
            ToClient::Start(n) => deadline = now + SLACK_MS + n.plan.steps as f64 * 0.002 - 1.0,
            ToClient::ChecksAndNext { next: Some(n), .. } => deadline = now + SLACK_MS + n.plan.steps as f64 * 0.002 - 1.0,
            _ => {}
        }
        for reply in client.on_message(&message) {
            now = if matches!(reply, ClientMessage::Commit { .. }) { deadline } else { now + 0.5 };
            inbox.extend(server.handle(reply, now));
        }
    }
    assert!(!server.accepted(), "attacker idled {now} ms in {} rounds", server.rounds_verified());
}

#[test]
fn missing_commit_times_out_without_any_message() {
    let (mut server, mut client) = new_pair(1000.0, None, 26);
    let (message, now) = play_until_checks(&mut server, &mut client, ROUND);
    let (round, checks, next) = split(message);
    let next = next.unwrap();
    let answer = answer_bytes(&mut client, &checks);
    assert!(server.handle(answer_from(&answer, round), now + 1.0).is_empty());
    assert!(server.tick(next.deadline_at).is_empty());
    assert_eq!(done_accepted(&server.tick(next.deadline_at + 1.0)), Some(false));
    assert!(!server.accepted());
}

#[test]
fn server_rejects_another_protocol_version() {
    let (mut server, _) = new_pair(10.0, None, 27);
    let reply = server.handle(ClientMessage::Ready { version: PROTOCOL_VERSION + 1 }, 0.0);
    assert_eq!(done_accepted(&reply), Some(false));
    assert!(server.outcome().unwrap().as_ref().unwrap_err().contains("protocol version"));
    let (mut server, _) = new_pair(10.0, None, 28);
    let reply = server.handle(decode_client(&[3]).unwrap(), 0.0);
    assert_eq!(done_accepted(&reply), Some(false));
    let (mut server, _) = new_pair(10.0, None, 29);
    let reply = server.handle(ClientMessage::Ready { version: PROTOCOL_VERSION - 1 }, 0.0);
    assert_eq!(done_accepted(&reply), Some(false));
}

#[test]
fn client_rejects_another_protocol_version() {
    let hello = |version| {
        encode_server(&ServerMessage::Hello {
            version,
            seed: [7u8; 64],
            block_count: BLOCKS,
            hold: config(10.0, None).hold_shape(),
        })
    };
    let error = ClientDriver::default().handle_server_bytes(&hello(PROTOCOL_VERSION + 1)).err().unwrap();
    assert!(error.contains("protocol version"), "{error}");
    let error = ClientDriver::default().handle_server_bytes(&hello(PROTOCOL_VERSION - 1)).err().unwrap();
    assert!(error.contains("protocol version"), "{error}");
    let legacy = &hello(PROTOCOL_VERSION)[..73];
    assert!(ClientDriver::default().handle_server_bytes(legacy).is_err());
    let mut broken = hello(PROTOCOL_VERSION);
    broken[81..85].copy_from_slice(&7u32.to_le_bytes());
    assert!(ClientDriver::default().handle_server_bytes(&broken).is_err());
    assert!(ClientDriver::default().handle_server_bytes(&hello(PROTOCOL_VERSION)).is_ok());
}


fn deliver(replies: Vec<ToClient>, now: f64, inbox: &mut VecDeque<Vec<u8>>) {
    for out in replies {
        let bytes = encode_server(&out.to_wire(now + 1.0));
        if let (ToClient::Start(issued) | ToClient::ChecksAndNext { next: Some(issued), .. }, Ok(ServerMessage::Challenge(sent) | ServerMessage::ChecksAndNext { next: Some(sent), .. })) = (&out, decode_server(&bytes)) {
            assert_eq!(sent.deadline_ms, (issued.deadline_at - now - 1.0) as u32);
            assert!(sent.deadline_ms as f64 > SLACK_MS - 2.0);
        }
        inbox.push_back(bytes);
    }
}

#[test]
fn honest_driver_over_the_wire_is_accepted_and_sees_deadlines_from_sending() {
    let mut server = PipelineServer::new(config(10.0, None), challenges(29)).unwrap();
    let mut driver = ClientDriver::default();
    let mut inbox: VecDeque<Vec<u8>> = VecDeque::from([encode_server(&ServerMessage::Hello {
        version: PROTOCOL_VERSION,
        seed: server.seed(),
        block_count: BLOCKS,
        hold: server.config().hold_shape(),
    })]);
    let mut now = 0.0;
    let mut answers = 0;
    let mut finished = None;
    while finished.is_none() {
        let Some(bytes) = inbox.pop_front() else {
            let (at, replies) = wake_up(&mut server, now);
            now = at;
            deliver(replies, now, &mut inbox);
            continue;
        };
        let mut outcome = driver.handle_server_bytes(&bytes).unwrap();
        loop {
            if let DriverOutcome::Finished { accepted, .. } = outcome {
                finished = Some(accepted);
                break;
            }
            while let Some(reply) = driver.take_outgoing() {
                let message = decode_client(&reply).unwrap();
                answers += u32::from(matches!(message, ClientMessage::Answer { .. } | ClientMessage::MacroAnswer { .. }));
                now += 1.0;
                deliver(server.handle(message, now), now, &mut inbox);
            }
            if outcome != DriverOutcome::Busy {
                break;
            }
            outcome = driver.continue_work().unwrap();
        }
    }
    assert_eq!(finished, Some(true));
    assert!(server.accepted());
    assert_eq!(answers as u64, server.rounds_verified() as u64 + verified_macros(&server));
}

struct Timed {
    now: f64,
    statuses: Vec<HoldStatus>,
}

fn play_timed(server: &mut PipelineServer, client: &mut PipelineClient, uplink_ms: f64, mut extra_ms: impl FnMut(u64) -> f64) -> Timed {
    let mut timed = Timed { now: 0.0, statuses: Vec::new() };
    let mut inbox: VecDeque<ToClient> = server.handle(ready(), 0.0).into();
    let mut uplink: VecDeque<(f64, ClientMessage)> = VecDeque::new();
    let mut free_at = 0.0f64;
    while server.outcome().is_none() {
        let client_at = if inbox.is_empty() { f64::INFINITY } else { free_at.max(timed.now) };
        let uplink_at = uplink.front().map_or(f64::INFINITY, |(at, _)| *at);
        let wake_at = server.next_wakeup().unwrap_or(f64::INFINITY);
        if client_at <= uplink_at && client_at <= wake_at {
            timed.now = client_at;
            let message = inbox.pop_front().unwrap();
            let mut busy_ms = 0.01;
            if let ToClient::Mini { index, status, .. } = &message {
                timed.statuses.push(*status);
                busy_ms = 1.0 + extra_ms(*index);
            }
            free_at = timed.now + busy_ms;
            for reply in client.on_message(&message) {
                uplink.push_back((free_at + uplink_ms, reply));
            }
        } else if uplink_at <= wake_at {
            timed.now = uplink_at;
            let (_, message) = uplink.pop_front().unwrap();
            inbox.extend(server.handle(message, timed.now));
        } else {
            let (at, replies) = wake_up(server, timed.now);
            timed.now = at;
            inbox.extend(replies);
        }
    }
    timed
}

fn failure(server: &PipelineServer) -> String {
    server.outcome().unwrap().clone().unwrap_err()
}

fn hold_seconds(server: &PipelineServer, timed: &Timed) -> f64 {
    timed.now - server.hold_started_at().unwrap()
}

#[test]
fn a_late_tag_within_the_hard_limit_is_not_credited_and_stretches_the_hold() {
    let (mut server, mut client) = new_pair(1000.0, None, 30);
    let timed = play_timed(&mut server, &mut client, 0.0, |index| if index == 30 { 400.0 } else { 0.0 });
    assert!(server.accepted(), "{:?}", server.outcome());
    let hold = server.hold().unwrap();
    let overdue = hold.overdue_ms(timed.now);
    assert!(overdue > 300.0 && overdue < 400.0, "overdue {overdue}");
    assert!(hold_seconds(&server, &timed) >= 1000.0 + overdue);
    assert_eq!(hold.fee(), 0.0);
}

#[test]
fn tags_always_later_than_the_window_are_never_credited_and_fail_at_the_stretch_limit() {
    let mut settings = config(1000.0, None);
    settings.hold.window_min_ms = 60.0;
    settings.hold.window_max_ms = 60.0;
    settings.hold.stretch_max = 2.0;
    settings.hold.period_ms = 40.0;
    let (mut server, mut client) = pair_from(settings, 31);
    let timed = play_timed(&mut server, &mut client, 100.0, |_| 0.0);
    assert!(!server.accepted());
    assert!(failure(&server).contains("hold not credited in time"), "{}", failure(&server));
    assert!(hold_seconds(&server, &timed) <= 2000.0 + 1.0);
}

#[test]
fn a_tag_after_the_hard_limit_fails_whatever_the_window_and_stretch_allow() {
    for (window_min, window_max, stretch) in [(60.0, 600.0, 11.0), (2000.0, 2000.0, 5.0)] {
        let mut settings = config(5000.0, None);
        settings.hold.window_min_ms = window_min;
        settings.hold.window_max_ms = window_max;
        settings.hold.stretch_max = stretch;
        let (mut server, mut client) = pair_from(settings, 32);
        play_timed(&mut server, &mut client, 0.0, |index| if index == 5 { 3001.0 } else { 0.0 });
        assert!(!server.accepted());
        assert_eq!(failure(&server), "mini-round 5: no tag 3000 ms after release");
    }
}

#[test]
fn window_is_the_maximum_during_warm_up_then_one_and_a_half_median_with_a_fee_above_the_base() {
    let (mut server, mut client) = new_pair(1000.0, None, 33);
    let timed = play_timed(&mut server, &mut client, 0.0, |_| 0.0);
    assert!(server.accepted(), "{:?}", server.outcome());
    assert!(timed.statuses.iter().filter(|s| (s.tags_received as u64) < WARMUP_TAGS).all(|s| s.window_ms == WINDOW_MAX_MS as u16));
    assert!(timed.statuses.iter().filter(|s| s.tags_received as u64 >= WARMUP_TAGS).all(|s| s.window_ms == WINDOW_MIN_MS as u16 && s.fee_permille == 0));
    let mut settings = config(1000.0, None);
    settings.hold.period_ms = 40.0;
    let (mut server, mut client) = pair_from(settings, 34);
    let timed = play_timed(&mut server, &mut client, 100.0, |_| 0.0);
    assert!(server.accepted(), "{:?}", server.outcome());
    let hold = server.hold().unwrap();
    let median = 1.0 + 100.0;
    assert!((hold.window_ms() - 1.5 * median).abs() < 2.0, "window {}", hold.window_ms());
    assert!((hold.fee() - (hold.window_ms() - WINDOW_MIN_MS) / 1000.0).abs() < 1e-9);
    assert!(hold.fee() > 0.08);
    assert_eq!(hold.overdue_ms(timed.now), 0.0);
    assert!(hold_seconds(&server, &timed) >= 1000.0 * (1.0 + hold.fee()));
    assert_eq!(timed.statuses.last().unwrap().fee_permille, (hold.fee() * 1000.0).round() as u16);
}

#[test]
fn page_window_and_fee_reach_the_hold_and_page_fill_deadlines_replace_the_schedule() {
    let overrides = ClientOverrides {
        fill_round_ms: Some(5000),
        window_min_ms: Some(300),
        window_max_ms: Some(300),
        fee: Some(1.0),
        ..ClientOverrides::default()
    };
    let mut settings = config(1000.0, Some(SCHEDULE));
    overrides.apply(&mut settings);
    let (mut server, mut client) = pair_from(settings, 35);
    let mut deadlines = Vec::new();
    let mut now = 0.0;
    let mut inbox: VecDeque<ToClient> = server.handle(ready(), now).into();
    while let Some(message) = inbox.pop_front() {
        if let ToClient::Start(n) | ToClient::ChecksAndNext { next: Some(n), .. } = &message {
            deadlines.push(n.deadline_at - now);
        }
        if matches!(message, ToClient::Mini { .. }) {
            break;
        }
        for reply in client.on_message(&message) {
            now += 1.0;
            inbox.extend(server.handle(reply, now));
        }
    }
    assert_eq!(deadlines.len(), FILL_ROUNDS as usize);
    assert!(deadlines.iter().all(|d| *d == 5000.0), "{deadlines:?}");
    let (mut server, mut client) = pair_from(settings, 36);
    let timed = play_timed(&mut server, &mut client, 0.0, |_| 0.0);
    assert!(server.accepted(), "{:?}", server.outcome());
    assert!(timed.statuses.iter().all(|s| s.window_ms == 300 && s.fee_permille == 240));
    assert!(hold_seconds(&server, &timed) >= 1240.0);
}

#[test]
fn macro_answer_just_before_the_deadline_passes_and_just_after_fails() {
    for (late_ms, accepted) in [(-1.0, true), (1.0, false)] {
        let mut settings = config(1.0, None);
        settings.hold.stretch_max = 1e6;
        let (mut server, mut client) = pair_from(settings, 37);
        let mut now = 0.0;
        let mut inbox: VecDeque<ToClient> = server.handle(ready(), now).into();
        let mut checks_at = None;
        while server.outcome().is_none() {
            let Some(message) = inbox.pop_front() else {
                let (at, replies) = wake_up(&mut server, now);
                now = at;
                inbox.extend(replies);
                continue;
            };
            if matches!(message, ToClient::MacroChecks { .. }) {
                checks_at = Some(now);
            }
            for reply in client.on_message(&message) {
                now = match (&reply, checks_at) {
                    (ClientMessage::MacroAnswer { .. }, Some(at)) => at + ANSWER_MS + late_ms,
                    _ => now + 0.01,
                };
                inbox.extend(server.handle(reply, now));
            }
        }
        assert_eq!(server.accepted(), accepted, "{:?}", server.outcome());
        if !accepted {
            assert_eq!(failure(&server), "macro-round 0: answer deadline missed");
        }
    }
}

#[test]
fn without_page_parameters_the_server_settings_stay() {
    let mut settings = config(1000.0, None);
    ClientOverrides::default().apply(&mut settings);
    assert_eq!(settings.hold, hold_config(1000.0));
    assert_eq!(settings.fill_round_ms, None);
    let (mut server, mut client) = pair_from(settings, 38);
    let (message, now) = play_until_checks(&mut server, &mut client, ROUND);
    let next = split(message).2.unwrap();
    assert!(next.deadline_at > now + SLACK_MS && next.deadline_at < now + SLACK_MS + 10.0);
    let (mut server, mut client) = pair_from(settings, 39);
    let timed = play_timed(&mut server, &mut client, 0.0, |_| 0.0);
    assert!(server.accepted(), "{:?}", server.outcome());
    assert!(timed.statuses.iter().all(|s| s.window_ms == WINDOW_MAX_MS as u16 || s.window_ms == WINDOW_MIN_MS as u16));
}

const FIRST_ROUND_STEP_NS: f64 = 1_000_000.0;
const ORDINARY_STEP_NS: f64 = 100_000.0;
const FIRST_ROUND_DEADLINE_MS: f64 = SLACK_MS + 256.0;
const ORDINARY_DEADLINE_MS: f64 = SLACK_MS + 25.6;

fn first_round_config() -> PipelineConfig {
    let mut settings = config(1000.0, None);
    settings.first_round_step_ns = FIRST_ROUND_STEP_NS;
    settings.sweep_step_ns = ORDINARY_STEP_NS;
    settings
}

fn issued_fill_rounds(settings: PipelineConfig, tag: u8) -> Vec<(NextRound, f64)> {
    let (mut server, mut client) = pair_from(settings, tag);
    let mut issued = Vec::new();
    let mut now = 0.0;
    let mut inbox: VecDeque<ToClient> = server.handle(ready(), now).into();
    while let Some(message) = inbox.pop_front() {
        if let ToClient::Start(n) | ToClient::ChecksAndNext { next: Some(n), .. } = &message {
            issued.push((*n, n.deadline_at - now));
        }
        if matches!(message, ToClient::Mini { .. }) {
            break;
        }
        for reply in client.on_message(&message) {
            now += 1.0;
            inbox.extend(server.handle(reply, now));
        }
    }
    assert_eq!(issued.len(), FILL_ROUNDS as usize, "{:?}", server.outcome());
    assert!(issued.iter().all(|(n, _)| n.plan.steps == 256));
    issued
}

#[test]
fn only_the_first_fill_round_gets_the_first_round_step() {
    let issued = issued_fill_rounds(first_round_config(), 40);
    let first_pass = &issued[..FILL_ROUNDS as usize / 2];
    assert!(matches!(first_pass[0].0.plan.kind, StepKind::Sweep { start: 0, read_range: ReadRange::EarlierNodes, .. }));
    assert!((first_pass[0].1 - FIRST_ROUND_DEADLINE_MS).abs() < 1e-6, "round 0 deadline {} ms", first_pass[0].1);
    for (n, deadline) in &first_pass[1..] {
        assert!((deadline - ORDINARY_DEADLINE_MS).abs() < 1e-6, "round {} deadline {deadline} ms", n.round);
    }
}

#[test]
fn first_round_of_the_second_pass_gets_the_ordinary_step() {
    let issued = issued_fill_rounds(first_round_config(), 41);
    let second_pass = &issued[FILL_ROUNDS as usize / 2..];
    assert!(matches!(second_pass[0].0.plan.kind, StepKind::Sweep { start: 0, read_range: ReadRange::AllNodes, .. }));
    for (n, deadline) in second_pass {
        assert!((deadline - ORDINARY_DEADLINE_MS).abs() < 1e-6, "round {} deadline {deadline} ms", n.round);
    }
}

#[test]
fn first_round_commit_after_the_ordinary_deadline_passes_and_the_second_round_as_late_fails() {
    let late_ms = ORDINARY_DEADLINE_MS + 10.0;
    let (mut server, mut client) = pair_from(first_round_config(), 42);
    let Some(ToClient::Start(first)) = server.handle(ready(), 0.0).pop() else { panic!("no first round") };
    let reply = server.handle(commit_for(&mut client, &first), late_ms);
    let Some(ToClient::ChecksAndNext { round: 0, checks, next: Some(second) }) = reply.into_iter().next() else {
        panic!("first round commit refused: {:?}", server.outcome())
    };
    let answer = client.fill().answer(&checks);
    assert!(server.handle(ClientMessage::Answer { round: 0, answer }, late_ms + 1.0).is_empty());
    let reply = server.handle(commit_for(&mut client, &second), late_ms + late_ms);
    assert_eq!(done_accepted(&reply), Some(false));
    assert_eq!(failure(&server), "round 1: commitment deadline missed");
}

fn query(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[test]
fn page_parameters_are_clamped_to_their_bounds_and_garbage_is_ignored() {
    assert_eq!(ClientOverrides::from_query(&query(&[])), ClientOverrides::default());
    let low = ClientOverrides::from_query(&query(&[("hold_s", "1"), ("fill_ms", "0"), ("window_min_ms", "1"), ("window_max_ms", "5"), ("fee", "-2"), ("stretch_max", "0.5")]));
    assert_eq!(
        low,
        ClientOverrides {
            hold_seconds: Some(5),
            fill_round_ms: Some(50),
            window_min_ms: Some(20),
            window_max_ms: Some(20),
            fee: Some(0.0),
            stretch_max: Some(1.0),
        }
    );
    let high = ClientOverrides::from_query(&query(&[("hold_s", "99999"), ("fill_ms", "20000"), ("window_min_ms", "5000"), ("window_max_ms", "2001"), ("fee", "11"), ("stretch_max", "6")]));
    assert_eq!(
        high,
        ClientOverrides {
            hold_seconds: Some(300),
            fill_round_ms: Some(10_000),
            window_min_ms: Some(2000),
            window_max_ms: Some(2000),
            fee: Some(10.0),
            stretch_max: Some(5.0),
        }
    );
    let garbage = ClientOverrides::from_query(&query(&[("hold_s", "-3"), ("fill_ms", ""), ("window_min_ms", "1e3"), ("window_max_ms", "x"), ("fee", "NaN"), ("stretch_max", "inf")]));
    assert_eq!(garbage, ClientOverrides::default());
    assert!(ClientOverrides::from_query(&query(&[("hold_ms", "300"), ("misses", "3")])) == ClientOverrides::default());
    let inside = ClientOverrides::from_query(&query(&[("hold_s", "30"), ("fill_ms", "300"), ("window_min_ms", "150"), ("window_max_ms", "250"), ("fee", "0.5"), ("stretch_max", "3")]));
    let mut settings = config(1.0, Some(SCHEDULE));
    inside.apply(&mut settings);
    assert_eq!(settings.hold.hold_ms, 30_000.0);
    assert_eq!(settings.fill_round_ms, Some(300.0));
    assert_eq!((settings.hold.window_min_ms, settings.hold.window_max_ms), (150.0, 250.0));
    assert_eq!((settings.hold.fee_per_s, settings.hold.stretch_max), (0.5, 3.0));
    assert_eq!(settings.hold.fee_base_ms, WINDOW_MIN_MS);
    for (pairs, expected) in [
        (vec![("window_min_ms", "900")], (900.0, 900.0)),
        (vec![("window_max_ms", "30")], (30.0, 30.0)),
        (vec![("window_min_ms", "400"), ("window_max_ms", "200")], (400.0, 400.0)),
    ] {
        let mut settings = config(1.0, None);
        ClientOverrides::from_query(&query(&pairs)).apply(&mut settings);
        assert_eq!((settings.hold.window_min_ms, settings.hold.window_max_ms), expected, "{pairs:?}");
        assert!(PipelineServer::new(settings, challenges(40)).is_ok());
    }
}
