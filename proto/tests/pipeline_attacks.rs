use std::collections::{HashMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};

use proto::Seed;
use proto::StepKind;
use proto::driver::{ClientDriver, DriverOutcome};
use proto::pipeline::{ClientOverrides, NextRound, PipelineConfig, PipelineServer, Schedule, ToClient};
use proto::protocol::{Checks, Client, SweepPlan};
use proto::wire::{ClientMessage, PROTOCOL_VERSION, ServerMessage, decode_client, decode_server, encode_client, encode_server};

const BLOCKS: u64 = 3000;
const STEPS: u32 = 500;
const FILL_ROUNDS: u32 = 6;
const SLACK_MS: f64 = 300.0;
const ANSWER_MS: f64 = 2000.0;

fn config(session_ms: f64, schedule: Option<Schedule>) -> PipelineConfig {
    PipelineConfig {
        block_count: BLOCKS,
        session_reads: 8,
        session_steps: STEPS,
        sweep: SweepPlan {
            chunk_steps: 1024,
            first_refs: 8,
            second_refs: 4,
        },
        checks: 8,
        slack_ms: SLACK_MS,
        session_step_ns: 3200.0,
        sweep_step_ns: 2000.0,
        answer_ms: ANSWER_MS,
        session_ms,
        schedule,
        fill_round_ms: None,
        hold_round_ms: None,
        allowed_misses: 0,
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

fn new_pair(session_ms: f64, schedule: Option<Schedule>, tag: u8) -> (PipelineServer, PipelineClient) {
    let server = PipelineServer::new(config(session_ms, schedule), challenges(tag)).unwrap();
    let client = PipelineClient::new(&server.seed(), BLOCKS);
    (server, client)
}

struct PipelineClient {
    client: Client,
}

impl PipelineClient {
    fn new(seed: &Seed, block_count: u64) -> PipelineClient {
        PipelineClient {
            client: Client::new(seed, block_count),
        }
    }

    fn on_message(&mut self, message: &ToClient) -> Vec<ClientMessage> {
        match message {
            ToClient::Start(next) => vec![commit_for(self, next)],
            ToClient::ChecksAndNext { round, checks, next } => {
                let mut out = vec![ClientMessage::Answer {
                    round: *round,
                    answer: self.client.answer(checks),
                }];
                if let Some(next) = next {
                    out.push(commit_for(self, next));
                }
                out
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

fn run_honest(server: &mut PipelineServer, client: &mut PipelineClient, mut delay: impl FnMut(&ClientMessage, u32) -> f64) {
    let mut now = 0.0;
    let mut inbox: VecDeque<ToClient> = server.handle(ready(), now).into();
    let mut sent = 0u32;
    while let Some(message) = inbox.pop_front() {
        if matches!(message, ToClient::Done { .. }) {
            break;
        }
        for reply in client.on_message(&message) {
            now += delay(&reply, sent);
            sent += 1;
            inbox.extend(server.handle(reply, now));
        }
    }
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
    client.client.run_round(&next.plan, &next.challenge);
    ClientMessage::Commit {
        round: next.round,
        commitment: client.client.commit(),
    }
}

fn answer_bytes(client: &mut PipelineClient, checks: &Checks) -> Vec<u8> {
    encode_client(&ClientMessage::Answer {
        round: 0,
        answer: client.client.answer(checks),
    })
}

fn answer_from(bytes: &[u8], round: u32) -> ClientMessage {
    match decode_client(bytes).unwrap() {
        ClientMessage::Answer { answer, .. } => ClientMessage::Answer { round, answer },
        _ => unreachable!(),
    }
}

const ROUND: u32 = FILL_ROUNDS + 2;

#[test]
fn honest_pipelined_client_passes_fill_and_session_rounds() {
    let (mut server, mut client) = new_pair(50.0, None, 1);
    run_honest(&mut server, &mut client, |_, _| 1.0);
    assert!(server.accepted(), "{:?}", server.outcome());
    assert!(server.rounds_verified() > FILL_ROUNDS);
    assert!(server.session_rounds_verified() >= 2);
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
            _ => {}
        }
        for reply in client.on_message(&message) {
            if let ClientMessage::Commit { commitment, .. } = &reply {
                commits.push((commitment.final_state, commitment.arena_root));
            }
            now += 1.0;
            inbox.extend(server.handle(reply, now));
        }
    }
    assert!(server.accepted());
    assert_eq!(issued.len(), commits.len());
    let mut reference = Client::new(&server.seed(), BLOCKS);
    for (k, (n, commit)) in issued.iter().zip(&commits).enumerate() {
        assert_eq!(n.round as usize, k);
        reference.run_round(&n.plan, &n.challenge);
        let c = reference.commit();
        assert_eq!((c.final_state, c.arena_root), *commit, "round {k}");
        let _ = reference.answer(&Checks { steps: vec![0] });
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
    let mut answer = client.client.answer(&checks);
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
    client.client.run_round(&next.plan, &next.challenge);
    let lazy = catch_unwind(AssertUnwindSafe(|| client.client.answer(&checks)));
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
    let answer = client.client.answer(&checks);
    assert!(server.handle(ClientMessage::Answer { round, answer }, now + 1.0).is_empty());
    let (round, checks, next) = split(server.handle(commit_for(&mut client, &current), now + 2.0).pop().unwrap());
    let answer = client.client.answer(&checks);
    assert!(server.handle(ClientMessage::Answer { round, answer }, now + 3.0).is_empty());
    let mut forged = next.unwrap();
    forged.challenge = current.challenge;
    let (_, checks, _) = split(server.handle(commit_for(&mut client, &forged), now + 4.0).pop().unwrap());
    let answer = client.client.answer(&checks);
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
    let answer = client.client.answer(&checks);
    assert!(server.handle(ClientMessage::Answer { round, answer }, now + 1.0).is_empty());
    let mut forged = next.unwrap();
    forged.challenge = other_next.unwrap().challenge;
    let (_, checks, _) = split(server.handle(commit_for(&mut client, &forged), now + 2.0).pop().unwrap());
    let answer = client.client.answer(&checks);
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
fn last_round_is_accepted_only_after_its_answer_verifies() {
    let (mut server, mut client) = new_pair(10.0, None, 16);
    let (message, now) = play_until_final_checks(&mut server, &mut client);
    assert!(server.outcome().is_none(), "accepted before the last answer");
    let (round, checks, _) = split(message);
    let answer = client.client.answer(&checks);
    let reply = server.handle(ClientMessage::Answer { round, answer }, now + 1.0);
    assert_eq!(done_accepted(&reply), Some(true));
}

#[test]
fn forged_last_answer_is_rejected() {
    let (mut server, mut client) = new_pair(10.0, None, 17);
    let (message, now) = play_until_final_checks(&mut server, &mut client);
    let (round, checks, _) = split(message);
    let mut answer = client.client.answer(&checks);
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
    let answer = client.client.answer(&checks);
    let reply = server.handle(ClientMessage::Answer { round, answer }, now + ANSWER_MS + 1.0);
    assert_eq!(done_accepted(&reply), Some(false));
}

#[test]
fn commit_after_the_last_round_is_rejected() {
    let (mut server, mut client) = new_pair(10.0, None, 20);
    let (message, now) = play_until_final_checks(&mut server, &mut client);
    let (_, checks, _) = split(message);
    let _ = client.client.answer(&checks);
    let reply = server.handle(
        ClientMessage::Commit {
            round: 99,
            commitment: client.client.commit(),
        },
        now + 1.0,
    );
    assert_eq!(done_accepted(&reply), Some(false));
}

#[test]
fn session_includes_whole_fill_and_a_session_round_even_with_zero_hold_time() {
    let (mut server, mut client) = new_pair(0.0, None, 21);
    run_honest(&mut server, &mut client, |_, _| 1.0);
    assert!(server.accepted());
    assert_eq!(server.rounds_verified(), FILL_ROUNDS + 1);
    assert_eq!(server.session_rounds_verified(), 1);
}

#[test]
fn hold_time_starts_when_first_session_challenge_is_sent() {
    let (mut server, mut client) = new_pair(30.0, None, 22);
    let mut fill_end: Option<f64> = None;
    let mut last_commit = 0.0;
    let mut now = 0.0;
    let mut inbox: VecDeque<ToClient> = server.handle(ready(), now).into();
    while let Some(message) = inbox.pop_front() {
        if let ToClient::ChecksAndNext { next: Some(n), .. } = &message {
            if fill_end.is_none() && matches!(n.plan.kind, StepKind::Session { .. }) {
                fill_end = Some(now);
            }
        }
        for reply in client.on_message(&message) {
            now += 1.0;
            if matches!(reply, ClientMessage::Commit { .. }) {
                last_commit = now;
            }
            inbox.extend(server.handle(reply, now));
        }
    }
    assert!(server.accepted());
    assert!(last_commit - fill_end.unwrap() >= 30.0);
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
    session_step_ns: 3200.0,
    sweep_step_ns: 2000.0,
    pace_factor: 1.0,
    round_ms: 5.0,
    budget_ms: 60.0,
};

#[test]
fn cumulative_schedule_passes_honest_client_with_one_stall() {
    let (mut server, mut client) = new_pair(200.0, Some(SCHEDULE), 24);
    run_honest(&mut server, &mut client, |m, i| match m {
        ClientMessage::Commit { .. } if i == 40 => 50.0,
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
            ToClient::ChecksAndNext { next: Some(n), .. } => {
                let per_step = if matches!(n.plan.kind, StepKind::Session { .. }) { 0.0032 } else { 0.002 };
                deadline = now + SLACK_MS + n.plan.steps as f64 * per_step - 1.0;
            }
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
}

#[test]
fn client_rejects_another_protocol_version() {
    let hello = |version| {
        encode_server(&ServerMessage::Hello {
            version,
            seed: [7u8; 32],
            block_count: BLOCKS,
        })
    };
    let error = ClientDriver::default().handle_server_bytes(&hello(PROTOCOL_VERSION + 1)).err().unwrap();
    assert!(error.contains("protocol version"), "{error}");
    let legacy = &hello(PROTOCOL_VERSION)[..41];
    assert!(ClientDriver::default().handle_server_bytes(legacy).is_err());
    assert!(ClientDriver::default().handle_server_bytes(&hello(PROTOCOL_VERSION)).is_ok());
}

#[test]
fn honest_driver_over_the_wire_is_accepted_and_sees_deadlines_from_sending() {
    let mut server = PipelineServer::new(config(10.0, None), challenges(29)).unwrap();
    let mut driver = ClientDriver::default();
    let mut inbox: VecDeque<Vec<u8>> = VecDeque::from([encode_server(&ServerMessage::Hello {
        version: PROTOCOL_VERSION,
        seed: server.seed(),
        block_count: BLOCKS,
    })]);
    let mut now = 0.0;
    let mut answers = 0;
    let mut finished = None;
    while let Some(bytes) = inbox.pop_front() {
        let mut outcome = driver.handle_server_bytes(&bytes).unwrap();
        loop {
            let (reply, more) = match outcome {
                DriverOutcome::Reply(reply) => (reply, false),
                DriverOutcome::ReplyThenContinue(reply) => (reply, true),
                DriverOutcome::Finished { accepted, .. } => {
                    finished = Some(accepted);
                    break;
                }
                DriverOutcome::Idle => break,
            };
            let message = decode_client(&reply).unwrap();
            answers += u32::from(matches!(message, ClientMessage::Answer { .. }));
            now += 1.0;
            for out in server.handle(message, now) {
                let bytes = encode_server(&out.to_wire(now + 1.0));
                if let (ToClient::Start(issued) | ToClient::ChecksAndNext { next: Some(issued), .. }, Ok(ServerMessage::Challenge(sent) | ServerMessage::ChecksAndNext { next: Some(sent), .. })) = (&out, decode_server(&bytes)) {
                    assert_eq!(sent.deadline_ms, (issued.deadline_at - now - 1.0) as u32);
                    assert!(sent.deadline_ms as f64 > SLACK_MS - 2.0);
                }
                inbox.push_back(bytes);
            }
            if !more {
                break;
            }
            outcome = driver.continue_round().unwrap();
        }
    }
    assert_eq!(finished, Some(true));
    assert!(server.accepted());
    assert_eq!(answers, server.rounds_verified());
}

fn pair_with(overrides: ClientOverrides, session_ms: f64, schedule: Option<Schedule>, tag: u8) -> (PipelineServer, PipelineClient) {
    let mut settings = config(session_ms, schedule);
    overrides.apply(&mut settings);
    let server = PipelineServer::new(settings, challenges(tag)).unwrap();
    let client = PipelineClient::new(&server.seed(), BLOCKS);
    (server, client)
}

const HOLD_ROUND_MS: u64 = 100;
const FIRST_HOLD_ROUND: u32 = FILL_ROUNDS;

fn tolerant(misses: u32) -> ClientOverrides {
    ClientOverrides {
        hold_round_ms: Some(HOLD_ROUND_MS),
        allowed_misses: Some(misses),
        ..ClientOverrides::default()
    }
}

fn run_with_slow_hold_commits(server: &mut PipelineServer, client: &mut PipelineClient, commit_ms: f64) {
    run_honest(server, client, |m, _| match m {
        ClientMessage::Commit { round, .. } if *round >= FIRST_HOLD_ROUND => commit_ms,
        _ => 1.0,
    });
}

fn failure(server: &PipelineServer) -> String {
    server.outcome().unwrap().clone().unwrap_err()
}

fn first_hold_round(server: &mut PipelineServer, client: &mut PipelineClient) -> (NextRound, f64) {
    let (message, now) = play_until_checks(server, client, FIRST_HOLD_ROUND - 1);
    let next = split(message).2.unwrap();
    assert!(matches!(next.plan.kind, StepKind::Session { .. }));
    (next, now)
}

#[test]
fn late_commits_within_allowed_misses_continue_and_are_counted() {
    let (mut server, mut client) = pair_with(tolerant(1000), 1000.0, None, 30);
    run_with_slow_hold_commits(&mut server, &mut client, HOLD_ROUND_MS as f64 + 50.0);
    assert!(server.accepted(), "{:?}", server.outcome());
    assert!(server.session_rounds_verified() >= 5);
    assert_eq!(server.late_rounds(), server.session_rounds_verified());
}

#[test]
fn more_late_commits_than_allowed_fail_the_session() {
    let (mut server, mut client) = pair_with(tolerant(2), 1000.0, None, 31);
    run_with_slow_hold_commits(&mut server, &mut client, HOLD_ROUND_MS as f64 + 50.0);
    assert!(!server.accepted());
    assert_eq!(server.late_rounds(), 3);
    assert_eq!(server.session_rounds_verified(), 2);
    assert_eq!(
        failure(&server),
        format!("round {}: commitment deadline missed (опозданий 3 из разрешённых 2)", FIRST_HOLD_ROUND + 2)
    );
}

#[test]
fn commit_after_the_hard_deadline_fails_whatever_misses_allow() {
    for misses in [0, 1, 1000] {
        let (mut server, mut client) = pair_with(tolerant(misses), 1000.0, None, 32);
        let hard_ms = if misses == 0 { HOLD_ROUND_MS as f64 } else { HOLD_ROUND_MS as f64 + 2000.0 };
        run_with_slow_hold_commits(&mut server, &mut client, hard_ms + 1.0);
        assert!(!server.accepted());
        assert_eq!(failure(&server), format!("round {FIRST_HOLD_ROUND}: commitment deadline missed"));
    }
}

#[test]
fn hard_deadline_is_four_soft_deadlines_but_at_least_two_seconds_more() {
    for (hold_ms, hard_ms) in [(100, 2100.0), (1000, 4000.0)] {
        let overrides = ClientOverrides {
            hold_round_ms: Some(hold_ms),
            allowed_misses: Some(1),
            ..ClientOverrides::default()
        };
        let (mut server, mut client) = pair_with(overrides, 1000.0, None, 33);
        let (next, now) = first_hold_round(&mut server, &mut client);
        assert_eq!(next.deadline_at, now + hold_ms as f64);
        assert_eq!(next.hard_deadline_at, now + hard_ms);
    }
}

#[test]
fn page_deadlines_replace_round_deadlines_and_the_cumulative_schedule() {
    let overrides = ClientOverrides {
        fill_round_ms: Some(5000),
        hold_round_ms: Some(4000),
        ..ClientOverrides::default()
    };
    let (mut server, mut client) = pair_with(overrides, 200.0, Some(SCHEDULE), 34);
    let mut deadlines = Vec::new();
    let mut now = 0.0;
    let mut inbox: VecDeque<ToClient> = server.handle(ready(), now).into();
    while let Some(message) = inbox.pop_front() {
        if let ToClient::Start(n) | ToClient::ChecksAndNext { next: Some(n), .. } = &message {
            let expected = if matches!(n.plan.kind, StepKind::Session { .. }) { 4000.0 } else { 5000.0 };
            deadlines.push((n.deadline_at - now, expected));
            assert_eq!(n.hard_deadline_at, n.deadline_at);
        }
        for reply in client.on_message(&message) {
            now += 1.0;
            inbox.extend(server.handle(reply, now));
        }
    }
    assert!(server.accepted(), "{:?}", server.outcome());
    assert!(deadlines.len() > FILL_ROUNDS as usize);
    assert!(deadlines.iter().all(|(got, expected)| got == expected), "{deadlines:?}");
}

#[test]
fn slow_answer_after_the_soft_deadline_survives_when_misses_are_allowed() {
    let (mut server, mut client) = pair_with(tolerant(5), 1000.0, None, 35);
    let (message, _) = play_until_checks(&mut server, &mut client, FIRST_HOLD_ROUND);
    let (round, checks, next) = split(message);
    let next = next.unwrap();
    let answer = answer_bytes(&mut client, &checks);
    assert!(server.handle(answer_from(&answer, round), next.deadline_at + 10.0).is_empty());
    let reply = server.handle(commit_for(&mut client, &next), next.deadline_at + 20.0);
    assert!(matches!(reply.as_slice(), [ToClient::ChecksAndNext { .. }]), "{:?}", server.outcome());
    assert_eq!(server.late_rounds(), 1);
}

#[test]
fn without_page_parameters_deadlines_and_failures_stay_as_before() {
    let (mut server, mut client) = pair_with(ClientOverrides::default(), 1000.0, None, 36);
    let (next, now) = first_hold_round(&mut server, &mut client);
    assert_eq!(next.hard_deadline_at, next.deadline_at);
    assert!(next.deadline_at > now + SLACK_MS && next.deadline_at < now + SLACK_MS + 10.0);
    let (mut server, mut client) = pair_with(ClientOverrides::default(), 1000.0, None, 37);
    run_with_slow_hold_commits(&mut server, &mut client, SLACK_MS + 10.0);
    assert_eq!(failure(&server), format!("round {FIRST_HOLD_ROUND}: commitment deadline missed"));
    assert_eq!(server.late_rounds(), 0);
}

fn query(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[test]
fn page_parameters_are_clamped_to_their_bounds_and_garbage_is_ignored() {
    assert_eq!(ClientOverrides::from_query(&query(&[])), ClientOverrides::default());
    let low = ClientOverrides::from_query(&query(&[("hold_s", "1"), ("fill_ms", "0"), ("hold_ms", "40"), ("misses", "0")]));
    assert_eq!(
        low,
        ClientOverrides {
            hold_seconds: Some(5),
            fill_round_ms: Some(50),
            hold_round_ms: Some(50),
            allowed_misses: Some(0),
        }
    );
    let high = ClientOverrides::from_query(&query(&[("hold_s", "99999"), ("fill_ms", "20000"), ("hold_ms", "10001"), ("misses", "5000")]));
    assert_eq!(
        high,
        ClientOverrides {
            hold_seconds: Some(300),
            fill_round_ms: Some(10_000),
            hold_round_ms: Some(10_000),
            allowed_misses: Some(1000),
        }
    );
    let garbage = ClientOverrides::from_query(&query(&[("hold_s", "-3"), ("fill_ms", ""), ("hold_ms", "1e3"), ("misses", "99999999999999999999999")]));
    assert_eq!(garbage, ClientOverrides::default());
    let inside = ClientOverrides::from_query(&query(&[("hold_s", "30"), ("fill_ms", "300"), ("hold_ms", "310"), ("misses", "3")]));
    let mut settings = config(1.0, Some(SCHEDULE));
    inside.apply(&mut settings);
    assert_eq!(settings.session_ms, 30_000.0);
    assert_eq!(settings.fill_round_ms, Some(300.0));
    assert_eq!(settings.hold_round_ms, Some(310.0));
    assert_eq!(settings.allowed_misses, 3);
}
