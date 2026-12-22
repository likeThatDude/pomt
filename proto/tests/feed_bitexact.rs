use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

use proto::driver::{ClientDriver, DriverOutcome};
use proto::feed::{FeedStats, GroupChunk};
use proto::hold::{HoldClient, HoldParams};
use proto::hold_server::HoldConfig;
use proto::merkle::{group_roots_from_bytes, Hash, LEAF_BLOCKS};
use proto::pipeline::{PipelineConfig, PipelineServer};
use proto::protocol::{Checks, Client, RoundPlan, SweepPlan};
use proto::wire::{ClientMessage, PROTOCOL_VERSION, ServerMessage, decode_client, decode_server, encode_client, encode_server};
use proto::{ReadRange, Seed, StepKind};

type Chunk = (u32, u64, u32, Vec<u8>);

thread_local! {
    static QUEUE: RefCell<Vec<Chunk>> = const { RefCell::new(Vec::new()) };
}

fn sink(c: &proto::feed::GroupChunk, bytes: &[u8]) -> bool {
    assert_eq!(c.base, 4);
    if c.first_group % 5 == 3 {
        return false;
    }
    QUEUE.with(|q| q.borrow_mut().push((c.epoch, c.first_group, c.groups, bytes.to_vec())));
    true
}

#[derive(Clone, Copy, Debug)]
enum Policy {
    Sync,
    All,
    None,
    Every(u64),
    WrongEpoch,
    Twice,
    Corrupt,
}

fn hasher(leaf_count: u64, chunk: &Chunk) -> Vec<Hash> {
    let mut out = Vec::new();
    group_roots_from_bytes(leaf_count, 4, chunk.1, &chunk.3, &mut out);
    assert_eq!(out.len(), chunk.2 as usize);
    out
}

fn deliver(policy: Policy, leaf_count: u64, mut put: impl FnMut(u32, u64, &[Hash]) -> bool) -> (usize, usize) {
    let chunks: Vec<Chunk> = QUEUE.with(|q| std::mem::take(&mut *q.borrow_mut()));
    let mut accepted = 0;
    for (k, chunk) in chunks.iter().enumerate() {
        let mut roots = hasher(leaf_count, chunk);
        let ok = match policy {
            Policy::Sync | Policy::None => continue,
            Policy::All => put(chunk.0, chunk.1, &roots),
            Policy::Every(n) => k as u64 % n == 0 && put(chunk.0, chunk.1, &roots),
            Policy::WrongEpoch => put(chunk.0 + 1, chunk.1, &roots),
            Policy::Corrupt => {
                for root in roots.iter_mut() {
                    root[5] ^= 0x40;
                }
                put(chunk.0, chunk.1, &roots)
            }
            Policy::Twice => {
                let first = put(chunk.0, chunk.1, &roots);
                roots[0][0] ^= 1;
                assert!(!put(chunk.0, chunk.1, &roots), "second delivery of a chunk must be rejected");
                assert!(!put(chunk.0, chunk.1 + 1_000_000, &roots), "roots for groups never sent must be rejected");
                first
            }
        };
        accepted += ok as usize;
    }
    (chunks.len(), accepted)
}

fn transcript(block_count: u64, plans: &[RoundPlan], policy: Policy) -> (Vec<Vec<u8>>, usize) {
    QUEUE.with(|q| q.borrow_mut().clear());
    let leaf_count = block_count / LEAF_BLOCKS as u64;
    let seed: [u8; 64] = std::array::from_fn(|b| b as u8 * 3 + 7);
    let mut client = Client::new(&seed, block_count);
    if !matches!(policy, Policy::Sync) {
        client.set_sink(Some(sink));
    }
    let mut out = Vec::new();
    let mut delivered = 0;
    for (r, plan) in plans.iter().enumerate() {
        let challenge = [r as u8 + 1; 64];
        client.run_round(plan, &challenge);
        let (_, ok) = deliver(policy, leaf_count, |e, g, roots| client.deliver_roots(e, g, roots));
        delivered += ok;
        let commitment = client.commit();
        out.push(encode_client(&ClientMessage::Commit { round: r as u32, commitment }));
        let last = plan.steps - 1;
        let answer = client.answer(&Checks { steps: vec![0, 1, last / 3, last / 2, last] });
        out.push(encode_client(&ClientMessage::Answer { round: r as u32, answer }));
    }
    let params = HoldParams { block_count, reads: 8, macro_steps: 2048, mini_steps: 512 };
    let mut hold = HoldClient::from_fill(client, &seed, params).unwrap();
    let per = params.minis_per_macro();
    for mini in 0..per * 7 {
        let (index, tag) = hold.run_mini(&[mini as u8 ^ 0x5a; 32]).unwrap();
        out.push([index.to_le_bytes().as_slice(), &tag].concat());
        if mini % 2 == 1 || hold.macro_complete() {
            let (_, ok) = deliver(policy, leaf_count, |e, g, roots| hold.deliver_roots(e, g, roots));
            delivered += ok;
        }
        if hold.macro_complete() {
            assert!(matches!(policy, Policy::None | Policy::Sync | Policy::WrongEpoch | Policy::Twice | Policy::Every(_)) || !hold.hashes_pending());
            let (index, commitment) = hold.commit().unwrap();
            out.push(encode_client(&ClientMessage::MacroCommit { index: index as u32, commitment }));
            let answer = hold.answer(index, &[0, 1, 511, 512, 1234, 2047]).unwrap();
            out.push(encode_client(&ClientMessage::MacroAnswer { index: index as u32, answer }));
        }
    }
    (out, delivered)
}

fn plans(block_count: u64) -> Vec<RoundPlan> {
    let nodes = block_count / 4;
    let chunk = nodes / 4;
    let mut plans: Vec<RoundPlan> = (0..8)
        .map(|r| {
            let (refs, read_range) = if r < 4 { (8, ReadRange::EarlierNodes) } else { (4, ReadRange::AllNodes) };
            RoundPlan { kind: StepKind::Sweep { refs, start: (r % 4) * chunk, read_range }, steps: chunk as u32 }
        })
        .collect();
    plans.push(RoundPlan { kind: StepKind::Session { reads: 8, start: block_count - 100 }, steps: 3000 });
    plans.push(RoundPlan { kind: StepKind::Session { reads: 8, start: 36 }, steps: block_count as u32 - 36 });
    plans.push(RoundPlan { kind: StepKind::Session { reads: 8, start: 44 }, steps: block_count as u32 });
    plans
}

#[test]
fn threaded_hashing_is_bit_exact_with_the_single_thread_path() {
    for block_count in [1u64 << 14, (1 << 14) + 2048 * 3] {
        let plans = plans(block_count);
        let (reference, _) = transcript(block_count, &plans, Policy::Sync);
        for policy in [Policy::All, Policy::None, Policy::Every(3), Policy::WrongEpoch, Policy::Twice, Policy::Corrupt] {
            let (got, delivered) = transcript(block_count, &plans, policy);
            assert_eq!(got.len(), reference.len());
            for (k, (a, b)) in got.iter().zip(&reference).enumerate() {
                assert!(a == b, "block_count {block_count} policy {policy:?} message {k} differs");
            }
            match policy {
                Policy::All | Policy::Every(_) | Policy::Twice => assert!(delivered > 0, "{policy:?} delivered nothing"),
                _ => assert_eq!(delivered, 0, "{policy:?} must be rejected"),
            }
            println!("block_count {block_count} {policy:?}: {} messages equal, {delivered} chunks used", got.len());
        }
    }
}

thread_local! {
    static SENT: RefCell<Vec<(u64, u32, usize)>> = const { RefCell::new(Vec::new()) };
}

fn record(c: &proto::feed::GroupChunk, bytes: &[u8]) -> bool {
    SENT.with(|s| s.borrow_mut().push((c.first_group, c.groups, bytes.len())));
    true
}

#[test]
fn feed_sends_a_group_only_after_every_window_block_in_it_is_written() {
    use proto::feed::HashFeed;
    use proto::merkle::BlockWindow;
    let mut rng = 0x9e3779b97f4a7c15u64;
    let mut next = move |n: u64| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng % n
    };
    for _ in 0..3000 {
        let block_count = 4 * (1 + next(3000));
        let start = next(block_count);
        let len = 1 + next(block_count);
        let window = BlockWindow { start, len, block_count };
        let arena = vec![0u8; block_count as usize * 64];
        let mut feed = HashFeed::new(&window, 4, record);
        let offset = |addr: u64| (addr + block_count - start) % block_count;
        let mut written = 0;
        let mut seen = std::collections::HashSet::new();
        while written < len {
            written = (written + 1 + next(300)).min(len);
            SENT.with(|s| s.borrow_mut().clear());
            feed.pump(written, &arena);
            for (first, groups, bytes) in SENT.with(|s| s.borrow().clone()) {
                let first_block = first * 64;
                let end_block = ((first + groups as u64) * 64).min(block_count);
                assert_eq!(bytes as u64, (end_block - first_block) * 64);
                for g in first..first + groups as u64 {
                    assert!(seen.insert(g), "group {g} sent twice");
                }
                for b in first_block..end_block {
                    if offset(b) < len {
                        assert!(offset(b) < written, "block {b} sent before written: window {start}+{len}/{block_count}, written {written}");
                    }
                }
            }
        }
        let expected: std::collections::HashSet<u64> = (0..len).map(|o| ((start + o) % block_count) / 64).collect();
        assert_eq!(seen, expected, "every touched group must be sent exactly once");
        assert!(feed.pending(), "nothing delivered yet");
    }
}

const BUDGET_MS: f64 = 40.0;
const WAIT_MS: f64 = 2.0;

thread_local! {
    static NOW: Cell<f64> = const { Cell::new(0.0) };
    static CHUNKS: RefCell<Vec<(GroupChunk, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
}

fn fake_now() -> f64 {
    NOW.with(Cell::get)
}

fn advance(ms: f64) {
    NOW.with(|now| now.set(now.get() + ms));
}

fn accept_all(c: &GroupChunk, bytes: &[u8]) -> bool {
    CHUNKS.with(|q| q.borrow_mut().push((*c, bytes.to_vec())));
    true
}

fn pipeline_config() -> PipelineConfig {
    PipelineConfig {
        block_count: 1 << 13,
        sweep: SweepPlan { chunk_steps: 512, first_refs: 8, second_refs: 4 },
        checks: 3,
        slack_ms: 1000.0,
        sweep_step_ns: 12000.0,
        first_round_step_ns: 12000.0,
        answer_ms: 2000.0,
        schedule: None,
        fill_round_ms: None,
        hold: HoldConfig {
            reads: 8,
            macro_steps: 1024,
            mini_steps: 128,
            random_checks: 3,
            period_ms: 10.0,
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

fn challenges() -> Box<dyn FnMut() -> Seed + Send> {
    let mut counter = 0u64;
    Box::new(move || {
        counter += 1;
        *blake3::hash(&counter.to_le_bytes()).as_bytes()
    })
}

struct Transcript {
    server: Vec<(usize, Vec<u8>)>,
    client: Vec<Vec<u8>>,
}

fn single_thread_transcript() -> Transcript {
    let mut server = PipelineServer::new(pipeline_config(), challenges()).unwrap();
    let hello = encode_server(&ServerMessage::Hello {
        version: PROTOCOL_VERSION,
        seed: server.seed(),
        block_count: server.config().block_count,
        hold: server.config().hold_shape(),
    });
    NOW.with(|now| now.set(0.0));
    let mut driver = ClientDriver::with_clock(fake_now);
    let mut inbox = VecDeque::from([(0, hello)]);
    let mut transcript = Transcript { server: Vec::new(), client: Vec::new() };
    let mut now = 0.0;
    loop {
        let Some((needs, bytes)) = inbox.pop_front() else {
            now = server.next_wakeup().unwrap().max(now);
            let sent = transcript.client.len();
            inbox.extend(server.tick(now).iter().map(|m| (sent, encode_server(&m.to_wire(now)))));
            continue;
        };
        let mut state = driver.handle_server_bytes(&bytes).unwrap();
        transcript.server.push((needs, bytes));
        if let DriverOutcome::Finished { accepted, detail } = state {
            assert!(accepted, "{detail}");
            return transcript;
        }
        loop {
            while let Some(reply) = driver.take_outgoing() {
                now += 1.0;
                let replies = server.handle(decode_client(&reply).unwrap(), now);
                transcript.client.push(reply);
                let sent = transcript.client.len();
                inbox.extend(replies.iter().map(|m| (sent, encode_server(&m.to_wire(now)))));
            }
            if state != DriverOutcome::Busy {
                break;
            }
            state = driver.continue_work().unwrap();
            now += 3.0;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Hasher {
    Prompt,
    Silent,
    EveryOtherFillRound,
    Corrupt,
    SilentInHold,
    SilentFirstFillRoundsRestarted,
    SilentRestarted,
}

#[derive(Default)]
struct Run {
    client: Vec<Vec<u8>>,
    fill: Vec<(FeedStats, f64)>,
    hold: Vec<FeedStats>,
    forced: u32,
    early_minis: u32,
    lagging: bool,
    restarts: u32,
    failures: u32,
}

fn deliver_queued(driver: &mut ClientDriver, corrupt: bool) -> DriverOutcome {
    let chunks: Vec<(GroupChunk, Vec<u8>)> = CHUNKS.with(|q| std::mem::take(&mut *q.borrow_mut()));
    assert!(!chunks.is_empty(), "driver waits for roots that were never handed to the hasher");
    let mut state = DriverOutcome::Idle;
    for (chunk, bytes) in chunks {
        let mut roots = Vec::new();
        group_roots_from_bytes(chunk.leaf_count, chunk.base as usize, chunk.first_group, &bytes, &mut roots);
        assert_eq!(roots.len(), chunk.groups as usize);
        if corrupt {
            for root in roots.iter_mut() {
                root[3] ^= 0x10;
            }
        }
        state = driver.deliver_roots(chunk.epoch, chunk.first_group, &roots);
    }
    state
}

fn force_by_budget(driver: &mut ClientDriver) -> DriverOutcome {
    CHUNKS.with(|q| q.borrow_mut().clear());
    advance(BUDGET_MS);
    driver.force_commit();
    assert!(driver.continue_ready(), "forced commit must be ready to run");
    DriverOutcome::Busy
}

fn threaded_run(transcript: &Transcript, hasher: Hasher) -> Run {
    NOW.with(|now| now.set(0.0));
    CHUNKS.with(|q| q.borrow_mut().clear());
    let mut driver = ClientDriver::with_clock(fake_now);
    driver.set_sink(Some(accept_all));
    let mut run = Run::default();
    let mut fed = vec![false; transcript.server.len()];
    let mut next = 0;
    let mut in_hold = false;
    let mut state = DriverOutcome::Idle;
    loop {
        while let Some(message) = driver.take_outgoing() {
            match decode_client(&message).unwrap() {
                ClientMessage::Commit { .. } => {
                    run.fill.push((driver.last_feed, driver.last_wait_ms));
                    let feed = driver.last_feed;
                    let restarting = matches!(hasher, Hasher::SilentFirstFillRoundsRestarted | Hasher::SilentRestarted);
                    if restarting && !driver.hasher_lagging && feed.delivered * 5 < feed.groups * 4 && run.restarts < 2 {
                        driver.hasher_restarted();
                        run.restarts += 1;
                    }
                }
                ClientMessage::MacroCommit { .. } => run.hold.push(driver.last_feed),
                _ => {}
            }
            run.client.push(message);
        }
        if state == DriverOutcome::Busy {
            state = driver.continue_work().unwrap();
            continue;
        }
        if driver.waiting_for_hashes() {
            advance(WAIT_MS);
            let next_mini = (next..transcript.server.len())
                .find(|&k| !fed[k] && matches!(decode_server(&transcript.server[k].1), Ok(ServerMessage::Mini { .. })));
            let deliver = match hasher {
                Hasher::Prompt | Hasher::Corrupt => true,
                Hasher::Silent => false,
                Hasher::EveryOtherFillRound => in_hold || run.fill.len() % 2 == 0,
                Hasher::SilentInHold => !in_hold,
                Hasher::SilentFirstFillRoundsRestarted => in_hold || run.fill.len() >= 2,
                Hasher::SilentRestarted => false,
            };
            state = if deliver {
                deliver_queued(&mut driver, hasher == Hasher::Corrupt)
            } else if let (Hasher::SilentInHold, Some(mini)) = (hasher, next_mini) {
                run.early_minis += 1;
                fed[mini] = true;
                driver.handle_server_bytes(&transcript.server[mini].1).unwrap()
            } else {
                run.forced += 1;
                force_by_budget(&mut driver)
            };
            continue;
        }
        while fed[next] {
            next += 1;
        }
        let (needs, bytes) = &transcript.server[next];
        assert!(run.client.len() >= *needs, "{hasher:?}: stuck before server message {next}: it needs {needs} client messages, sent {}", run.client.len());
        fed[next] = true;
        next += 1;
        in_hold |= matches!(decode_server(bytes), Ok(ServerMessage::Mini { .. }));
        state = driver.handle_server_bytes(bytes).unwrap();
        if let DriverOutcome::Finished { accepted, detail } = state {
            assert!(accepted, "{detail}");
            run.lagging = driver.hasher_lagging;
            run.failures = driver.hasher_failures;
            return run;
        }
    }
}

fn by_kind(messages: &[Vec<u8>]) -> Vec<Vec<&Vec<u8>>> {
    (0..=u8::MAX).map(|kind| messages.iter().filter(|m| m[0] == kind).collect()).collect()
}

fn assert_same_bytes(hasher: Hasher) -> Run {
    let reference = single_thread_transcript();
    let run = threaded_run(&reference, hasher);
    assert_eq!(run.client.len(), reference.client.len(), "{hasher:?}: message count differs");
    if hasher == Hasher::SilentInHold {
        assert!(by_kind(&run.client) == by_kind(&reference.client), "{hasher:?}: some client message differs from the single-thread driver");
    } else {
        for (k, (got, want)) in run.client.iter().zip(&reference.client).enumerate() {
            assert!(got == want, "{hasher:?}: client message {k} differs from the single-thread driver");
        }
    }
    assert!(run.fill.len() >= 4 && run.hold.len() >= 4, "{hasher:?}: {} fill rounds, {} macro-rounds", run.fill.len(), run.hold.len());
    run
}

#[test]
fn driver_waits_for_roots_before_committing_and_sends_the_single_thread_bytes() {
    let run = assert_same_bytes(Hasher::Prompt);
    for (feed, wait_ms) in &run.fill {
        assert!(feed.groups > 0 && feed.delivered == feed.groups, "{feed:?}");
        assert_eq!(*wait_ms, WAIT_MS);
    }
    assert!(run.hold.iter().all(|feed| feed.delivered == feed.groups));
    assert!(run.hold.iter().any(|feed| feed.delivered > 0));
    assert_eq!((run.forced, run.early_minis, run.lagging, run.failures), (0, 0, false, 0));
}

#[test]
fn silent_hasher_is_forced_by_budget_and_switched_off_after_two_lagging_fill_rounds() {
    let run = assert_same_bytes(Hasher::Silent);
    assert_eq!(run.forced, 2);
    assert!(run.lagging);
    for (feed, wait_ms) in &run.fill[..2] {
        assert!(feed.sent > 0 && feed.delivered == 0, "{feed:?}");
        assert_eq!(*wait_ms, WAIT_MS + BUDGET_MS);
    }
    for (feed, wait_ms) in &run.fill[2..] {
        assert_eq!((feed.groups, *wait_ms), (0, 0.0), "after the switch-off a round is committed at once");
    }
    assert!(run.hold.iter().all(|feed| feed.groups == 0), "switched-off hasher gets nothing in the hold");
}

#[test]
fn one_lagging_fill_round_between_good_ones_keeps_the_hasher() {
    let run = assert_same_bytes(Hasher::EveryOtherFillRound);
    assert!(!run.lagging);
    assert_eq!(run.forced as usize, run.fill.len() / 2);
    for (k, (feed, _)) in run.fill.iter().enumerate() {
        assert_eq!(feed.delivered == feed.groups, k % 2 == 0, "fill round {k}: {feed:?}");
    }
    assert!(run.hold.iter().any(|feed| feed.delivered > 0));
}

#[test]
fn corrupt_roots_switch_the_hasher_off_and_change_nothing_on_the_wire() {
    let run = assert_same_bytes(Hasher::Corrupt);
    assert_eq!(run.failures, 1);
    assert_eq!(run.fill[0].0.delivered, 0);
    assert!(run.fill[1..].iter().all(|(feed, _)| feed.groups == 0));
    assert!(run.hold.iter().all(|feed| feed.groups == 0));
}

#[test]
fn macro_commit_without_roots_goes_out_with_the_next_mini_and_hashes_the_rest_itself() {
    let run = assert_same_bytes(Hasher::SilentInHold);
    assert!(!run.lagging);
    assert!(run.fill.iter().all(|(feed, _)| feed.delivered == feed.groups));
    assert!(run.early_minis >= 3, "{} macro-rounds committed on the next mini", run.early_minis);
    let unhashed = run.hold.iter().filter(|feed| feed.sent > 0 && feed.delivered == 0).count();
    assert_eq!(unhashed, run.hold.len());
    assert_eq!(run.early_minis as usize + run.forced as usize, run.hold.len());
}

#[test]
fn restarted_hasher_after_lagging_rounds_is_kept_and_sends_the_single_thread_bytes() {
    let run = assert_same_bytes(Hasher::SilentFirstFillRoundsRestarted);
    assert!(!run.lagging);
    assert_eq!((run.restarts, run.forced), (2, 2));
    assert!(run.fill[..2].iter().all(|(feed, _)| feed.delivered == 0));
    assert!(run.fill[2..].iter().all(|(feed, _)| feed.groups > 0 && feed.delivered == feed.groups));
    assert!(run.hold.iter().any(|feed| feed.delivered > 0));
}

#[test]
fn hasher_silent_after_two_restarts_is_switched_off() {
    let run = assert_same_bytes(Hasher::SilentRestarted);
    assert!(run.lagging);
    assert_eq!((run.restarts, run.forced), (2, 4));
    assert!(run.fill[4..].iter().all(|(feed, _)| feed.groups == 0));
}
