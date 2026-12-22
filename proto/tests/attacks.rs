use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};

use proto::merkle::{
    HashTree, LEAF_BLOCKS, MAX_LEAF_INDEX, build_arena_tree, collect_multiproof, collect_window_proof, hash_node, leaf_blocks,
    multiproof_reaches_root,
};
use proto::protocol::{
    Answer, Checks, Client, Commitment, LeafOpening, RoundPlan, ServerSession, StepProof, SweepPlan, TreeProofs, TreeSide, collect_claims,
    write_window, written_before,
};
use proto::wire::{ClientMessage, decode_client, encode_client};
use proto::{Arena, Block, Node, ReadRange, RoundKeys, RoundNumber, SessionId, SessionLabels, State, StepKind, read_session_labels, generate_random_arena, plan_step_core, round_keys, round_start_state, state_after_node};
use proto::protocol::lines_to_node;

const BLOCKS: u64 = 3000;
const STEPS: u32 = 500;
const READS: u32 = 8;
const SWEEP: SweepPlan = SweepPlan {
    chunk_steps: 256,
    first_refs: 8,
    second_refs: 4,
};
const FILL_ROUNDS: u32 = 6;

fn challenge_for(round: u32) -> RoundNumber {
    let mut out = [0u8; 64];
    blake3::Hasher::new().update(&round.to_le_bytes()).finalize_xof().fill(&mut out);
    out
}

fn new_server() -> ServerSession {
    ServerSession::new(BLOCKS, READS, STEPS, SWEEP).unwrap()
}

fn start_session() -> (Client, ServerSession) {
    let server = new_server();
    let client = Client::new(&server.seed(), BLOCKS);
    (client, server)
}

fn run_client_round(client: &mut Client, server: &mut ServerSession, server_challenge: &RoundNumber, client_challenge: &RoundNumber) -> Result<(), String> {
    let plan = server.begin_round(server_challenge)?;
    client.run_round(&plan, client_challenge);
    let checks = server.accept_commitment(client.commit(), 16);
    let answer = client.answer(&checks);
    server.verify(&answer)
}

fn count_accepted_rounds(rounds: u32, mut play: impl FnMut(u32) -> Result<(), String>) -> u32 {
    let mut accepted = 0;
    for round in 0..rounds {
        if play(round).is_err() {
            break;
        }
        accepted += 1;
    }
    accepted
}

#[derive(Clone, Copy)]
struct Chain {
    cut: u32,
    end: u32,
    invented: Node,
    key: RoundKeys,
}

struct Attacker {
    arena: Arena,
    honest_reads: bool,
    publish_writes: bool,
    tamper_block: Option<u64>,
    garbage_window: bool,
    keep_first_step: bool,
    unlinked_step: Option<u32>,
    substitute_reads: bool,
    forge_line: Option<(u32, usize)>,
    chain: Option<Chain>,
    end_arena: Option<Arena>,
    final_state: State,
    start_state: State,
    key: RoundKeys,
    labels: SessionLabels,
    plan: RoundPlan,
    records: Vec<Block>,
}

impl Attacker {
    fn new(seed: &SessionId) -> Attacker {
        Attacker {
            arena: Arena::zeroed(BLOCKS),
            honest_reads: false,
            publish_writes: false,
            tamper_block: None,
            garbage_window: false,
            keep_first_step: false,
            unlinked_step: None,
            substitute_reads: false,
            forge_line: None,
            chain: None,
            end_arena: None,
            final_state: *seed,
            start_state: *seed,
            key: [0, 0],
            labels: read_session_labels(seed),
            plan: RoundPlan {
                kind: StepKind::Session { reads: READS, start: 0 },
                steps: STEPS,
            },
            records: Vec::new(),
        }
    }

    fn published(&self) -> &Arena {
        if self.publish_writes { self.end_arena.as_ref().unwrap() } else { &self.arena }
    }

    fn written_now(&self, addr: u64, step: u32) -> bool {
        self.honest_reads && written_before(addr, step, &self.plan, BLOCKS)
    }

    fn value_lines(&self, addr: u64, len: usize, step: u32) -> &[Block] {
        let source = if self.written_now(addr, step) { self.end_arena.as_ref().unwrap() } else { &self.arena };
        &source.blocks()[addr as usize..addr as usize + len]
    }

    fn lines(&self) -> usize {
        self.plan.kind.lines() as usize
    }

    fn record(&self, j: u32) -> &[Block] {
        let l = self.lines();
        &self.records[j as usize * l..(j as usize + 1) * l]
    }

    fn read_addr(&self, addr: u64) -> u64 {
        if self.substitute_reads { addr % LEAF_BLOCKS as u64 } else { addr }
    }

    fn read_lines(&self, addr: u64, len: usize, step: u32) -> &[Block] {
        let source = if self.written_now(addr, step) { self.end_arena.as_ref().unwrap() } else { &self.arena };
        let a = self.read_addr(addr) as usize;
        &source.blocks()[a..a + len]
    }

    fn compute_round(&mut self, plan: &RoundPlan, challenge: &RoundNumber) -> Commitment {
        self.plan = *plan;
        self.start_state = round_start_state(&self.final_state, challenge);
        self.key = round_keys(challenge);
        self.records.clear();
        let mut working = self.arena.clone();
        let mut state = self.start_state;
        for j in 0..plan.steps {
            let source = if self.honest_reads { &working } else { &self.arena };
            if let Some(chain) = self.chain.filter(|c| c.cut == j) {
                state = state_after_node(&chain.invented, self.labels.node);
            }
            let key = self.chain.filter(|c| (c.cut..=c.end).contains(&j)).map_or(self.key, |c| c.key);
            let written = plan_step_core(
                &plan.kind,
                j,
                &mut state,
                BLOCKS,
                key,
                &self.labels,
                |a, len| {
                    let read_source = if self.written_now(a, j) { &working } else { &self.arena };
                    let a = self.read_addr(a) as usize;
                    Some(&read_source.blocks()[a..a + len])
                },
                |w, len| Some(lines_to_node(&source.blocks()[w as usize..w as usize + len])),
            )
            .unwrap();
            let mut new = written.new;
            if let Some((_, line)) = self.forge_line.filter(|f| f.0 == j && f.1 < written.len) {
                new[line] = [0x5A; 64];
                state = plan.kind.state_after(&new[..written.len], &self.labels).unwrap();
            }
            for (k, line) in new[..written.len].iter().enumerate() {
                working.set_block(written.addr + k as u64, *line);
            }
            self.records.extend_from_slice(&new[..written.len]);
        }
        self.final_state = state;
        self.end_arena = Some(working);
        if self.garbage_window {
            self.publish_garbage_window();
        }
        let mut working = self.end_arena.take().unwrap();
        if let Some(block) = self.tamper_block {
            working.set_block(block, [0xAA; 64]);
        }
        self.end_arena = Some(working);
        Commitment {
            arena_root: build_arena_tree(self.published()).root(),
        }
    }

    fn publish_garbage_window(&mut self) {
        let last = self.plan.steps - 1;
        let l = self.lines();
        for j in self.keep_first_step as u32..last {
            let w = self.plan.kind.write_position(j, BLOCKS);
            for k in 0..l {
                let garbage = [((j as usize * l + k) % 251) as u8 + 1; 64];
                self.end_arena.as_mut().unwrap().set_block(w + k as u64, garbage);
                self.records[j as usize * l + k] = garbage;
            }
        }
        let mut state = self.plan.kind.state_after(self.record(last - 1), &self.labels).unwrap();
        let written = plan_step_core(
            &self.plan.kind,
            last,
            &mut state,
            BLOCKS,
            self.key,
            &self.labels,
            |a, len| Some(self.read_lines(a, len, last)),
            |w, len| Some(lines_to_node(self.value_lines(w, len, last))),
        )
        .unwrap();
        for (k, line) in written.new_lines().iter().enumerate() {
            self.end_arena.as_mut().unwrap().set_block(written.addr + k as u64, *line);
            self.records[last as usize * l + k] = *line;
        }
        self.final_state = state;
    }

    fn finish_round(&mut self) {
        if self.publish_writes {
            self.arena = self.end_arena.take().unwrap();
        }
    }

    fn opening(&self, side: TreeSide, leaf: u64) -> LeafOpening {
        let source = match side {
            TreeSide::Old => &self.arena,
            TreeSide::New => self.published(),
        };
        LeafOpening {
            side,
            leaf,
            blocks: leaf_blocks(source, leaf).to_vec(),
        }
    }

    fn answer(&self, checks: &Checks) -> Answer {
        let steps: Vec<StepProof> = checks
            .steps
            .iter()
            .map(|&j| {
                let w = self.plan.kind.write_position(j, BLOCKS);
                let mut state = if j == 0 { self.start_state } else { self.plan.kind.state_after(self.record(j - 1), &self.labels).unwrap() };
                let mut addrs = Vec::new();
                plan_step_core(
                    &self.plan.kind,
                    j,
                    &mut state,
                    BLOCKS,
                    self.key,
                    &self.labels,
                    |a, len| {
                        addrs.push(a);
                        Some(self.read_lines(a, len, j))
                    },
                    |w, len| Some(lines_to_node(self.value_lines(w, len, j))),
                );
                let previous = if j == 0 || self.unlinked_step == Some(j) { None } else { Some(self.plan.kind.write_position(j - 1, BLOCKS)) };
                StepProof {
                    index: j,
                    before: previous.map(|p| self.opening(TreeSide::New, p / LEAF_BLOCKS as u64)),
                    reads: addrs
                        .iter()
                        .map(|&a| {
                            let side = if self.written_now(a, j) { TreeSide::New } else { TreeSide::Old };
                            self.opening(side, self.read_addr(a) / LEAF_BLOCKS as u64)
                        })
                        .collect(),
                    old: self.opening(TreeSide::Old, w / LEAF_BLOCKS as u64),
                    after: self.opening(TreeSide::New, w / LEAF_BLOCKS as u64),
                }
            })
            .collect();
        let claims = collect_claims(&steps).unwrap();
        let keys = |m: &BTreeMap<u64, [u8; 32]>| -> BTreeSet<u64> { m.keys().copied().collect() };
        let old_tree = build_arena_tree(&self.arena);
        let new_tree = build_arena_tree(self.published());
        let leaf_count = BLOCKS / LEAF_BLOCKS as u64;
        let proofs = TreeProofs {
            old_arena: collect_multiproof(leaf_count, &keys(&claims.old_arena), |d, i| old_tree.node(d, i)),
            new_arena: collect_multiproof(leaf_count, &keys(&claims.new_arena), |d, i| new_tree.node(d, i)),
        };
        let window = collect_window_proof(
            &write_window(&self.plan, BLOCKS),
            |d, i| old_tree.node(d, i),
            |d, i| new_tree.node(d, i),
            |leaf| leaf_blocks(&self.arena, leaf).to_vec(),
            |leaf| leaf_blocks(self.published(), leaf).to_vec(),
        );
        Answer { steps, window, proofs }
    }
}

fn run_attacker_round(attacker: &mut Attacker, server: &mut ServerSession, challenge: &RoundNumber) -> Result<(), String> {
    let plan = server.begin_round(challenge)?;
    let checks = server.accept_commitment(attacker.compute_round(&plan, challenge), 16);
    let verdict = server.verify(&attacker.answer(&checks));
    attacker.finish_round();
    verdict
}

fn honest_attacker(seed: &SessionId) -> Attacker {
    let mut attacker = Attacker::new(seed);
    attacker.honest_reads = true;
    attacker.publish_writes = true;
    attacker
}

#[test]
fn honest_client_passes_fill_and_session_rounds() -> () {
    let (mut client, mut server) = start_session();
    let accepted = count_accepted_rounds(FILL_ROUNDS + 12, |round| {
        let challenge = challenge_for(round);
        run_client_round(&mut client, &mut server, &challenge, &challenge)
    });
    assert_eq!(accepted, FILL_ROUNDS + 12);
}

#[test]
fn honest_rounds_produce_the_reference_states_and_roots() -> () {
    let seed: SessionId = std::array::from_fn(|k| k as u8);
    let mut client = Client::new(&seed, BLOCKS);
    let chunk = SWEEP.chunk_steps as u64;
    let sweep_round = |start: u64, refs: u32, read_range: ReadRange| RoundPlan {
        kind: StepKind::Sweep { refs, start, read_range },
        steps: chunk.min(BLOCKS / 4 - start) as u32,
    };
    let mut plans: Vec<RoundPlan> =
        (0..(BLOCKS / 4).div_ceil(chunk)).map(|c| sweep_round(c * chunk, SWEEP.first_refs, ReadRange::EarlierNodes)).collect();
    plans.extend((0..(BLOCKS / 4).div_ceil(chunk)).map(|c| sweep_round(c * chunk, SWEEP.second_refs, ReadRange::AllNodes)));
    plans.extend((0..4u64).map(|r| RoundPlan {
        kind: StepKind::Session {
            reads: READS,
            start: (r * STEPS as u64) % BLOCKS,
        },
        steps: STEPS,
    }));
    let mut transcript = blake3::Hasher::new();
    for (round, plan) in plans.iter().enumerate() {
        client.run_round(plan, &challenge_for(round as u32));
        let commitment = client.commit();
        transcript.update(&commitment.arena_root);
    }
    assert_eq!(transcript.finalize().to_hex().as_str(), "645de7b4583262be07c6a3c895b9be56fef1c8bfbf2875fcb036fdeffdc0ca80");
}

#[test]
fn honest_attacker_model_matches_the_real_client() -> () {
    let mut server = new_server();
    let mut attacker = honest_attacker(&server.seed());
    let accepted = count_accepted_rounds(FILL_ROUNDS + 8, |round| run_attacker_round(&mut attacker, &mut server, &challenge_for(round)));
    assert_eq!(accepted, FILL_ROUNDS + 8);
}

#[test]
fn server_schedules_fill_then_a_sliding_session_window() -> () {
    let mut server = new_server();
    let mut client = Client::new(&server.seed(), BLOCKS);
    let mut plans = Vec::new();
    for round in 0..FILL_ROUNDS + 3 {
        let challenge = challenge_for(round);
        let plan = server.begin_round(&challenge).unwrap();
        plans.push((plan.kind, plan.steps));
        client.run_round(&plan, &challenge);
        let checks = server.accept_commitment(client.commit(), 4);
        server.verify(&client.answer(&checks)).unwrap();
    }
    let expected = vec![
        (StepKind::Sweep { refs: 8, start: 0, read_range: ReadRange::EarlierNodes }, 256),
        (StepKind::Sweep { refs: 8, start: 256, read_range: ReadRange::EarlierNodes }, 256),
        (StepKind::Sweep { refs: 8, start: 512, read_range: ReadRange::EarlierNodes }, 238),
        (StepKind::Sweep { refs: 4, start: 0, read_range: ReadRange::AllNodes }, 256),
        (StepKind::Sweep { refs: 4, start: 256, read_range: ReadRange::AllNodes }, 256),
        (StepKind::Sweep { refs: 4, start: 512, read_range: ReadRange::AllNodes }, 238),
        (StepKind::Session { reads: READS, start: 0 }, STEPS),
        (StepKind::Session { reads: READS, start: 500 }, STEPS),
        (StepKind::Session { reads: READS, start: 1000 }, STEPS),
    ];
    assert_eq!(plans, expected);
}

fn second_pass_round_verdict(round: u32, client_range: ReadRange) -> Result<(), String> {
    let (mut client, mut server) = start_session();
    let first_pass_rounds = FILL_ROUNDS / 2;
    for earlier in 0..first_pass_rounds + round {
        let challenge = challenge_for(earlier);
        assert_eq!(run_client_round(&mut client, &mut server, &challenge, &challenge), Ok(()), "round {earlier}");
    }
    let challenge = challenge_for(first_pass_rounds + round);
    let plan = server.begin_round(&challenge)?;
    let StepKind::Sweep { refs, start, .. } = plan.kind else {
        panic!("round {round} of the second pass is not a sweep");
    };
    client.run_round(&RoundPlan { kind: StepKind::Sweep { refs, start, read_range: client_range }, ..plan }, &challenge);
    let checks = server.accept_commitment(client.commit(), 16);
    let answer = client.answer(&checks);
    server.verify(&answer)
}

#[test]
fn second_pass_round_computed_with_reads_of_earlier_nodes_only_is_rejected() -> () {
    for round in 0..FILL_ROUNDS / 2 {
        assert_eq!(second_pass_round_verdict(round, ReadRange::AllNodes), Ok(()), "round {round}");
        let verdict = second_pass_round_verdict(round, ReadRange::EarlierNodes);
        let expected = if round == 0 { "step 0: wrong number of reads" } else { "step 0: " };
        assert!(verdict.as_ref().is_err_and(|e| e.starts_with(expected)), "round {round}: {verdict:?}");
    }
}

#[test]
fn next_round_cannot_start_before_previous_is_verified() -> () {
    let mut server = new_server();
    server.begin_round(&challenge_for(0)).unwrap();
    server.accept_commitment(
        Commitment {
            arena_root: [0u8; 32],
        },
        4,
    );
    assert!(server.begin_round(&challenge_for(1)).is_err());
}

#[test]
fn precomputed_arena_instead_of_fill_is_rejected() -> () {
    let mut server = new_server();
    let mut client = Client::from_arena(generate_random_arena(&[9u8; 32], 12), &server.seed());
    let challenge = challenge_for(0);
    assert!(run_client_round(&mut client, &mut server, &challenge, &challenge).is_err());
}

#[test]
fn frozen_arena_that_never_applies_writes_is_rejected() -> () {
    let mut server = new_server();
    let mut attacker = Attacker::new(&server.seed());
    let accepted = count_accepted_rounds(5, |round| run_attacker_round(&mut attacker, &mut server, &challenge_for(round)));
    assert_eq!(accepted, 0);
}

#[test]
fn freezing_after_honest_fill_is_rejected_in_first_session_round() -> () {
    let mut server = new_server();
    let mut attacker = honest_attacker(&server.seed());
    for round in 0..FILL_ROUNDS {
        assert_eq!(run_attacker_round(&mut attacker, &mut server, &challenge_for(round)), Ok(()));
    }
    attacker.honest_reads = false;
    attacker.publish_writes = false;
    assert!(run_attacker_round(&mut attacker, &mut server, &challenge_for(FILL_ROUNDS)).is_err());
}

#[test]
fn stale_reads_are_rejected_even_when_writes_are_published() -> () {
    let mut server = new_server();
    let mut attacker = Attacker::new(&server.seed());
    attacker.publish_writes = true;
    let accepted = count_accepted_rounds(5, |round| run_attacker_round(&mut attacker, &mut server, &challenge_for(round)));
    assert_eq!(accepted, 0);
}

#[test]
fn unchanged_arena_root_is_rejected() -> () {
    let mut server = new_server();
    let mut attacker = Attacker::new(&server.seed());
    attacker.honest_reads = true;
    assert!(run_attacker_round(&mut attacker, &mut server, &challenge_for(0)).is_err());
}

#[test]
fn round_started_from_an_invented_state_is_rejected_at_its_first_step() -> () {
    let mut server = new_server();
    let mut attacker = honest_attacker(&server.seed());
    for round in 0..2 {
        assert_eq!(run_attacker_round(&mut attacker, &mut server, &challenge_for(round)), Ok(()));
    }
    attacker.final_state[0] ^= 1;
    let verdict = run_attacker_round(&mut attacker, &mut server, &challenge_for(2));
    assert!(verdict.as_ref().is_err_and(|e| e.starts_with("step 0: ")), "{verdict:?}");
}

#[test]
fn fill_answer_carrying_a_mini_round_root_is_rejected() -> () {
    let honest = |client: &mut Client, server: &mut ServerSession| {
        let challenge = challenge_for(0);
        let plan = server.begin_round(&challenge).unwrap();
        client.run_round(&plan, &challenge);
        let checks = server.accept_commitment(client.commit(), 16);
        client.answer(&checks)
    };
    let (mut client, mut server) = start_session();
    let answer = honest(&mut client, &mut server);
    assert!(answer.window.minis.is_empty());
    assert_eq!(server.verify(&answer), Ok(()));
    let (mut client, mut server) = start_session();
    let mut answer = honest(&mut client, &mut server);
    answer.window.minis.push([7; 32]);
    assert_eq!(server.verify(&answer), Err("fill answer must not carry mini-round roots".to_string()));
}

#[test]
fn block_changed_outside_the_write_window_is_rejected() -> () {
    let mut server = new_server();
    let mut attacker = honest_attacker(&server.seed());
    for round in 0..FILL_ROUNDS {
        assert_eq!(run_attacker_round(&mut attacker, &mut server, &challenge_for(round)), Ok(()));
    }
    attacker.tamper_block = Some(510);
    assert!(run_attacker_round(&mut attacker, &mut server, &challenge_for(FILL_ROUNDS)).is_err());
}

fn verdict_after_tampering(session_steps: u32, honest_rounds: u32, tamper_block: Option<u64>) -> Result<(), String> {
    let mut server = ServerSession::new(BLOCKS, READS, session_steps, SWEEP).unwrap();
    let mut attacker = honest_attacker(&server.seed());
    for round in 0..honest_rounds {
        assert_eq!(run_attacker_round(&mut attacker, &mut server, &challenge_for(round)), Ok(()));
    }
    attacker.tamper_block = tamper_block;
    run_attacker_round(&mut attacker, &mut server, &challenge_for(honest_rounds))
}

#[test]
fn block_changed_in_leaf_far_from_the_write_window_is_rejected() -> () {
    assert_eq!(verdict_after_tampering(498, FILL_ROUNDS, None), Ok(()));
    assert!(verdict_after_tampering(498, FILL_ROUNDS, Some(2000)).is_err());
}

#[test]
fn block_outside_the_window_in_an_edge_leaf_is_rejected() -> () {
    assert!(verdict_after_tampering(498, FILL_ROUNDS, Some(498)).is_err());
    assert!(verdict_after_tampering(498, FILL_ROUNDS + 1, Some(497)).is_err());
}

#[test]
fn block_outside_a_wrapping_window_in_an_edge_leaf_is_rejected() -> () {
    assert_eq!(verdict_after_tampering(498, FILL_ROUNDS + 6, None), Ok(()));
    assert!(verdict_after_tampering(498, FILL_ROUNDS + 6, Some(486)).is_err());
}

#[test]
fn chain_computed_without_fresh_challenge_is_rejected() -> () {
    let (mut client, mut server) = start_session();
    let stale = challenge_for(1000);
    let accepted = count_accepted_rounds(5, |round| run_client_round(&mut client, &mut server, &challenge_for(round), &stale));
    assert_eq!(accepted, 0);
}

#[test]
fn step_zero_cannot_borrow_previous_state() -> () {
    let (mut client, mut server) = start_session();
    let challenge = challenge_for(0);
    let plan = server.begin_round(&challenge).unwrap();
    client.run_round(&plan, &challenge);
    let checks = server.accept_commitment(client.commit(), 16);
    let mut answer = client.answer(&checks);
    let zero = answer.steps.iter().position(|p| p.index == 0).unwrap();
    let last = answer.steps.iter().position(|p| p.index == plan.steps - 1).unwrap();
    answer.steps[zero].before = Some(answer.steps[last].after.clone());
    let verdict = catch_unwind(AssertUnwindSafe(|| server.verify(&answer)));
    assert!(matches!(verdict, Ok(Err(_))));
}

#[test]
fn malformed_proofs_are_rejected_without_crashing_server() -> () {
    for damage in 0..5 {
        let (mut client, mut server) = start_session();
        let challenge = challenge_for(0);
        let plan = server.begin_round(&challenge).unwrap();
        client.run_round(&plan, &challenge);
        let checks = server.accept_commitment(client.commit(), 16);
        let mut answer = client.answer(&checks);
        let with_reads = answer.steps.iter().position(|p| !p.reads.is_empty()).unwrap();
        match damage {
            0 => answer.steps[0].after.blocks.truncate(1),
            1 => answer.steps[with_reads].reads.truncate(1),
            2 => answer.proofs.old_arena.push([0u8; 32]),
            3 => answer.steps[0].after.side = TreeSide::Old,
            _ => {
                let opening = &mut answer.steps[with_reads].reads[0];
                opening.side = match opening.side {
                    TreeSide::Old => TreeSide::New,
                    TreeSide::New => TreeSide::Old,
                };
            }
        }
        let verdict = catch_unwind(AssertUnwindSafe(|| server.verify(&answer)));
        assert!(matches!(verdict, Ok(Err(_))), "damage {damage}");
    }
}

#[test]
fn server_rejects_bad_arena_and_round_sizes() -> () {
    assert!(ServerSession::new(3001, READS, STEPS, SWEEP).is_err());
    assert!(ServerSession::new(0, READS, STEPS, SWEEP).is_err());
    assert!(ServerSession::new(3000, READS, 0, SWEEP).is_err());
    assert!(ServerSession::new(3000, READS, 3001, SWEEP).is_err());
}

#[test]
fn server_rejects_arena_above_address_range() -> () {
    assert!(ServerSession::new((1u64 << 32) + 4, READS, STEPS, SWEEP).is_err());
}

#[test]
fn server_rejects_read_and_ref_counts_outside_limits() -> () {
    let refs = |first_refs: u32, second_refs: u32| SweepPlan {
        first_refs,
        second_refs,
        ..SWEEP
    };
    assert!(ServerSession::new(3000, 0, STEPS, SWEEP).is_err());
    assert!(ServerSession::new(3000, 17, STEPS, SWEEP).is_err());
    assert!(ServerSession::new(3000, 1, STEPS, SWEEP).is_ok());
    assert!(ServerSession::new(3000, 16, STEPS, SWEEP).is_ok());
    assert!(ServerSession::new(3000, READS, STEPS, refs(0, 4)).is_err());
    assert!(ServerSession::new(3000, READS, STEPS, refs(9, 4)).is_err());
    assert!(ServerSession::new(3000, READS, STEPS, refs(8, 0)).is_err());
    assert!(ServerSession::new(3000, READS, STEPS, refs(8, 9)).is_err());
    assert!(ServerSession::new(3000, READS, STEPS, refs(1, 1)).is_ok());
    assert!(ServerSession::new(3000, READS, STEPS, refs(8, 8)).is_ok());
}

fn run_wire_round(client: &mut Client, server: &mut ServerSession, challenge: &RoundNumber) -> Result<(), String> {
    let plan = server.begin_round(challenge)?;
    client.run_round(&plan, challenge);
    let checks = server.accept_commitment(client.commit(), 16);
    match decode_client(&encode_client(&ClientMessage::Answer {
        round: 0,
        answer: client.answer(&checks),
    }))? {
        ClientMessage::Answer { answer, .. } => server.verify(&answer),
        _ => Err("decoded a different message".to_string()),
    }
}

#[test]
fn honest_client_passes_at_boundary_read_and_ref_counts() -> () {
    let boundaries = [(16, 1, 1), (1, 8, 8)];
    for (reads, first_refs, second_refs) in boundaries {
        let sweep = SweepPlan {
            first_refs,
            second_refs,
            ..SWEEP
        };
        let mut server = ServerSession::new(BLOCKS, reads, STEPS, sweep).unwrap();
        let mut client = Client::new(&server.seed(), BLOCKS);
        let accepted = count_accepted_rounds(FILL_ROUNDS + 4, |round| run_wire_round(&mut client, &mut server, &challenge_for(round)));
        assert_eq!(accepted, FILL_ROUNDS + 4);
    }
}

#[test]
fn same_leaf_opened_with_two_contents_is_rejected() -> () {
    let opening = |first: u8| LeafOpening {
        side: TreeSide::Old,
        leaf: 7,
        blocks: vec![[first; 64], [0u8; 64], [0u8; 64], [0u8; 64]],
    };
    let proof = |read: LeafOpening| StepProof {
        index: 0,
        before: None,
        reads: vec![read],
        old: opening(1),
        after: LeafOpening {
            side: TreeSide::New,
            ..opening(1)
        },
    };
    assert!(collect_claims(&[proof(opening(1))]).is_some());
    assert!(collect_claims(&[proof(opening(2))]).is_none());
}

#[test]
fn multiproof_rejects_leaf_hidden_at_wrong_depth() -> () {
    let honest_one = [1u8; 32];
    let forged_one = [2u8; 32];
    let filler = [3u8; 32];
    let left = hash_node(&filler, &forged_one);
    let root = hash_node(&left, &honest_one);
    let claim = |h: [u8; 32]| BTreeMap::from([(1u64, h)]);
    assert!(multiproof_reaches_root(&root, 2, &claim(honest_one), &[left]));
    assert!(!multiproof_reaches_root(&root, 2, &claim(forged_one), &[filler, honest_one]));
    assert!(!multiproof_reaches_root(&root, 2, &BTreeMap::from([(3u64, forged_one)]), &[filler]));
}

#[test]
fn multiproof_rejects_index_beyond_leaf_count() -> () {
    let twin = [5u8; 32];
    let root = hash_node(&twin, &twin);
    assert!(multiproof_reaches_root(&root, 2, &BTreeMap::from([(0u64, twin)]), &[twin]));
    assert!(!multiproof_reaches_root(&root, 2, &BTreeMap::from([(2u64, twin)]), &[]));
}

#[test]
fn multiproof_matches_tree_for_many_index_sets() -> () {
    for leaf_count in [1u64, 2, 3, 5, 8, 13, 500] {
        let leaves: Vec<[u8; 32]> = (0..leaf_count).map(|i| *blake3::hash(&i.to_le_bytes()).as_bytes()).collect();
        let tree = HashTree::from_leaves(leaves.clone());
        for pick in [vec![0u64], vec![leaf_count - 1], (0..leaf_count).step_by(3).collect::<Vec<_>>(), (0..leaf_count).collect()] {
            let set: BTreeSet<u64> = pick.iter().copied().collect();
            let siblings = collect_multiproof(leaf_count, &set, |d, i| tree.node(d, i));
            let claims: BTreeMap<u64, [u8; 32]> = set.iter().map(|&i| (i, leaves[i as usize])).collect();
            assert!(multiproof_reaches_root(&tree.root(), leaf_count, &claims, &siblings), "n={leaf_count}");
            let mut tampered = claims.clone();
            let first = *set.iter().next().unwrap();
            tampered.insert(first, [0xEE; 32]);
            assert!(!multiproof_reaches_root(&tree.root(), leaf_count, &tampered, &siblings), "n={leaf_count}");
        }
    }
}

#[test]
fn garbage_in_write_window_with_honest_last_step_is_rejected() -> () {
    let mut server = new_server();
    let mut attacker = honest_attacker(&server.seed());
    for round in 0..FILL_ROUNDS {
        assert_eq!(run_attacker_round(&mut attacker, &mut server, &challenge_for(round)), Ok(()));
    }
    attacker.garbage_window = true;
    assert!(run_attacker_round(&mut attacker, &mut server, &challenge_for(FILL_ROUNDS)).is_err());
}

#[test]
fn reads_opened_from_a_different_leaf_are_rejected() -> () {
    let mut server = new_server();
    let mut attacker = honest_attacker(&server.seed());
    attacker.substitute_reads = true;
    let accepted = count_accepted_rounds(FILL_ROUNDS, |round| run_attacker_round(&mut attacker, &mut server, &challenge_for(round)));
    assert_eq!(accepted, 0);
}

fn garbage_round_answered_with(steps: impl Fn(&Checks, u32) -> Vec<u32>) -> Result<(), String> {
    let mut server = new_server();
    let mut attacker = honest_attacker(&server.seed());
    for round in 0..FILL_ROUNDS {
        assert_eq!(run_attacker_round(&mut attacker, &mut server, &challenge_for(round)), Ok(()));
    }
    attacker.garbage_window = true;
    let challenge = challenge_for(FILL_ROUNDS);
    let plan = server.begin_round(&challenge)?;
    let checks = server.accept_commitment(attacker.compute_round(&plan, &challenge), 16);
    let answer = attacker.answer(&Checks {
        steps: steps(&checks, plan.steps - 1),
    });
    server.verify(&answer)
}

#[test]
fn answer_repeating_one_step_for_all_checks_is_rejected() -> () {
    assert!(garbage_round_answered_with(|checks, last| vec![last; checks.steps.len()]).is_err());
}

#[test]
fn answer_with_fewer_steps_than_checks_is_rejected() -> () {
    assert!(garbage_round_answered_with(|_, _| Vec::new()).is_err());
}

#[test]
fn fill_answer_with_only_the_two_forced_steps_over_a_garbage_round_is_rejected() -> () {
    let mut server = new_server();
    let mut attacker = honest_attacker(&server.seed());
    attacker.garbage_window = true;
    attacker.keep_first_step = true;
    let challenge = challenge_for(0);
    let plan = server.begin_round(&challenge).unwrap();
    let checks = server.accept_commitment(attacker.compute_round(&plan, &challenge), 16);
    assert_eq!(&checks.steps[..2], &[0, plan.steps - 1]);
    let answer = attacker.answer(&Checks { steps: vec![0, plan.steps - 1] });
    assert_eq!(server.verify(&answer), Err("answer does not match checks".to_string()));
}

#[test]
fn fill_step_after_the_first_without_its_previous_node_is_rejected() -> () {
    let mut server = new_server();
    let mut attacker = honest_attacker(&server.seed());
    let challenge = challenge_for(0);
    let plan = server.begin_round(&challenge).unwrap();
    attacker.unlinked_step = Some(plan.steps - 1);
    let checks = server.accept_commitment(attacker.compute_round(&plan, &challenge), 16);
    let answer = attacker.answer(&checks);
    assert_eq!(server.verify(&answer), Err(format!("step {}: bad previous state", plan.steps - 1)));
}

fn fail_fill_round(client: &mut Client, server: &mut ServerSession, round: u32) -> Result<(), String> {
    let challenge = challenge_for(round);
    let plan = server.begin_round(&challenge).unwrap();
    client.run_round(&plan, &challenge);
    let checks = server.accept_commitment(client.commit(), 16);
    let mut answer = client.answer(&checks);
    answer.window.untouched.clear();
    server.verify(&answer)
}

#[test]
fn next_round_cannot_start_after_failed_verify() -> () {
    let (mut client, mut server) = start_session();
    assert!(fail_fill_round(&mut client, &mut server, 0).is_err());
    assert!(server.begin_round(&challenge_for(1)).is_err());
}

#[test]
fn session_cannot_continue_after_failed_fill_round() -> () {
    let (mut client, mut server) = start_session();
    assert!(fail_fill_round(&mut client, &mut server, 0).is_err());
    let mut attacker = honest_attacker(&server.seed());
    for round in 1..FILL_ROUNDS + 2 {
        let challenge = challenge_for(round);
        assert!(server.begin_round(&challenge).is_err(), "round {round}");
        let plan = RoundPlan {
            kind: StepKind::Session { reads: READS, start: 0 },
            steps: STEPS,
        };
        let checks = server.accept_commitment(attacker.compute_round(&plan, &challenge), 16);
        assert!(server.verify(&attacker.answer(&checks)).is_err(), "round {round}");
        attacker.finish_round();
    }
}

#[test]
fn round_plan_cannot_be_replayed_without_begin_round() -> () {
    let mut server = new_server();
    let seed = server.seed();
    let mut attacker = honest_attacker(&seed);
    let challenge = challenge_for(0);
    let plan = server.begin_round(&challenge).unwrap();
    let checks = server.accept_commitment(attacker.compute_round(&plan, &challenge), 16);
    server.verify(&attacker.answer(&checks)).unwrap();
    attacker.finish_round();
    attacker.final_state = seed;
    let checks = server.accept_commitment(attacker.compute_round(&plan, &challenge), 16);
    assert!(server.verify(&attacker.answer(&checks)).is_err());
}

#[test]
fn repeated_commitment_cannot_redraw_checks() -> () {
    for answered in 0..2 {
        let (mut client, mut server) = start_session();
        let challenge = challenge_for(0);
        let plan = server.begin_round(&challenge).unwrap();
        client.run_round(&plan, &challenge);
        let commitment = client.commit();
        let first = server.accept_commitment(commitment, 16);
        let second = server.accept_commitment(commitment, 16);
        let answer = client.answer(if answered == 0 { &first } else { &second });
        assert!(server.verify(&answer).is_err(), "set {answered}");
        assert!(server.begin_round(&challenge_for(1)).is_err(), "set {answered}");
    }
}

#[test]
fn verify_without_commitment_consumes_the_round() -> () {
    let (mut client, mut server) = start_session();
    let challenge = challenge_for(0);
    let plan = server.begin_round(&challenge).unwrap();
    let mut twin = Client::new(&server.seed(), BLOCKS);
    for c in [&mut client, &mut twin] {
        c.run_round(&plan, &challenge);
    }
    let commitment = client.commit();
    twin.commit();
    let early = twin.answer(&Checks { steps: vec![0, 1] });
    assert!(server.verify(&early).is_err());
    let checks = server.accept_commitment(commitment, 16);
    assert!(server.verify(&client.answer(&checks)).is_err());
}

#[test]
fn honest_client_passes_for_many_arena_and_window_sizes() -> () {
    let cases = [
        (3000u64, 3000u32, 750u32, 6u32),
        (3000, 1, 256, 10),
        (3000, 498, 256, 16),
        (3000, 499, 250, 16),
        (3000, 500, 750, 12),
        (3000, 2999, 749, 8),
        (8, 8, 2, 5),
        (8, 3, 1, 10),
        (4100, 1023, 256, 16),
    ];
    for (blocks, session_steps, chunk_steps, rounds) in cases {
        let sweep = SweepPlan { chunk_steps, ..SWEEP };
        let mut server = ServerSession::new(blocks, READS, session_steps, sweep).unwrap();
        let mut client = Client::new(&server.seed(), blocks);
        let accepted = count_accepted_rounds(rounds, |round| run_wire_round(&mut client, &mut server, &challenge_for(round)));
        assert_eq!(accepted, rounds, "blocks {blocks} steps {session_steps} chunk {chunk_steps}");
    }
}

#[test]
fn malformed_window_proofs_are_rejected_without_crashing_server() -> () {
    for damage in 0..9 {
        let mut server = ServerSession::new(BLOCKS, READS, 498, SWEEP).unwrap();
        let mut client = Client::new(&server.seed(), BLOCKS);
        for round in 0..FILL_ROUNDS {
            assert_eq!(run_wire_round(&mut client, &mut server, &challenge_for(round)), Ok(()));
        }
        let challenge = challenge_for(FILL_ROUNDS);
        let plan = server.begin_round(&challenge).unwrap();
        client.run_round(&plan, &challenge);
        let checks = server.accept_commitment(client.commit(), 16);
        let mut answer = client.answer(&checks);
        let window = &mut answer.window;
        assert_eq!(window.old_edges.len(), 1);
        match damage {
            0 => window.untouched[0][0] ^= 1,
            1 => window.old_rewritten[0][0] ^= 1,
            2 => window.new_rewritten[0][0] ^= 1,
            3 => window.untouched.push(window.untouched[0]),
            4 => {
                window.untouched.pop();
            }
            5 => window.new_rewritten.push(window.new_rewritten[0]),
            6 => {
                window.old_rewritten.pop();
            }
            7 => window.old_edges[0].truncate(3),
            _ => window.new_edges.push(window.new_edges[0].clone()),
        }
        let verdict = catch_unwind(AssertUnwindSafe(|| server.verify(&answer)));
        assert!(matches!(verdict, Ok(Err(_))), "damage {damage}");
    }
}

fn first_fill_round_with(configure: impl FnOnce(&mut Attacker)) -> Result<(), String> {
    let mut server = new_server();
    let mut attacker = honest_attacker(&server.seed());
    configure(&mut attacker);
    run_attacker_round(&mut attacker, &mut server, &challenge_for(0))
}

#[test]
fn honest_attacker_passes_the_first_fill_round() -> () {
    assert_eq!(first_fill_round_with(|_| ()), Ok(()));
}

#[test]
fn forged_line_in_a_checked_fill_node_is_rejected_even_with_a_consistent_chain() -> () {
    let last = SWEEP.chunk_steps - 1;
    for (step, line) in [(0, 0), (0, 3), (last, 1), (last, 3)] {
        let verdict = first_fill_round_with(|a| a.forge_line = Some((step, line)));
        assert!(verdict.is_err(), "step {step} line {line}");
    }
}

#[test]
fn fill_nodes_computed_with_labels_of_another_session_are_rejected() -> () {
    let other = read_session_labels(&new_server().seed());
    let last = SWEEP.chunk_steps - 1;
    assert_eq!(first_fill_round_with(|a| a.labels = other), Err("step 0: written block not in new arena root".to_string()));
    assert_eq!(
        first_fill_round_with(|a| a.labels.node = other.node),
        Err(format!("step {last}: bad read or old value"))
    );
}

#[test]
fn committed_last_line_differing_from_the_computed_node_is_rejected() -> () {
    let last_node = SWEEP.chunk_steps as u64 - 1;
    for line in 0..4 {
        let verdict = first_fill_round_with(|a| a.tamper_block = Some(last_node * 4 + line));
        assert!(verdict.is_err(), "line {line}");
    }
}

fn first_fill_answer() -> (ServerSession, Answer, RoundPlan) {
    let (mut client, mut server) = start_session();
    let challenge = challenge_for(0);
    let plan = server.begin_round(&challenge).unwrap();
    client.run_round(&plan, &challenge);
    let checks = server.accept_commitment(client.commit(), 16);
    (server, client.answer(&checks), plan)
}

fn verify_without_panic(server: &mut ServerSession, answer: &Answer) -> Result<(), String> {
    catch_unwind(AssertUnwindSafe(|| server.verify(answer))).expect("server panicked")
}

#[test]
fn fill_answer_is_accepted_before_tampering() -> () {
    let (mut server, answer, _) = first_fill_answer();
    assert_eq!(verify_without_panic(&mut server, &answer), Ok(()));
}

#[test]
fn leaf_indices_beyond_the_arena_are_rejected_without_panic() -> () {
    for leaf in [u64::MAX, 1 << 54, (1 << 54) - 1, 1 << 32, BLOCKS / 4] {
        let (mut server, mut answer, _) = first_fill_answer();
        let step = answer.steps.iter_mut().find(|p| !p.reads.is_empty()).unwrap();
        step.reads[0].leaf = leaf;
        assert!(verify_without_panic(&mut server, &answer).is_err(), "leaf {leaf}");
        let (mut server, mut answer, _) = first_fill_answer();
        answer.steps[0].after.leaf = leaf;
        assert!(verify_without_panic(&mut server, &answer).is_err(), "after leaf {leaf}");
    }
}

#[test]
fn leaf_indices_that_wrap_the_leaf_hash_counter_are_refused() -> () {
    let (_, answer, _) = first_fill_answer();
    assert!(collect_claims(&answer.steps).is_some());
    let leaf = answer.steps[0].after.leaf;
    for wrapped in [leaf + MAX_LEAF_INDEX, MAX_LEAF_INDEX, u64::MAX] {
        let (_, mut answer, _) = first_fill_answer();
        answer.steps[0].after.leaf = wrapped;
        assert!(collect_claims(&answer.steps).is_none(), "leaf {wrapped}");
    }
}

#[test]
fn written_node_opened_as_an_empty_leaf_is_rejected() -> () {
    let (mut server, mut answer, _) = first_fill_answer();
    let step = answer.steps.iter_mut().find(|p| !p.reads.is_empty()).unwrap();
    step.reads[0].blocks = vec![[0u8; 64]; 4];
    assert!(verify_without_panic(&mut server, &answer).is_err());
    let (mut server, mut answer, _) = first_fill_answer();
    answer.steps[1].after.blocks = vec![[0u8; 64]; 4];
    assert!(verify_without_panic(&mut server, &answer).is_err());
}

#[test]
fn read_node_with_a_line_taken_from_another_node_is_rejected() -> () {
    for line in 0..4 {
        let (mut server, mut answer, _) = first_fill_answer();
        let step = answer.steps.iter_mut().find(|p| p.reads.len() >= 2 && p.reads[0].leaf != p.reads[1].leaf).unwrap();
        step.reads[0].blocks[line] = step.reads[1].blocks[line];
        assert!(verify_without_panic(&mut server, &answer).is_err(), "line {line}");
    }
}

#[test]
fn previous_node_with_a_partial_or_foreign_opening_is_rejected() -> () {
    let (mut server, mut answer, _) = first_fill_answer();
    let step = answer.steps.iter_mut().find(|p| p.index > 1).unwrap();
    step.before.as_mut().unwrap().blocks.truncate(3);
    assert!(verify_without_panic(&mut server, &answer).is_err());
    let (mut server, mut answer, _) = first_fill_answer();
    let foreign = |p: &StepProof| p.index > 1 && p.reads.first().is_some_and(|r| r.leaf != p.before.as_ref().unwrap().leaf);
    let reads0 = answer.steps.iter().find(|p| foreign(p)).unwrap().reads[0].clone();
    let step = answer.steps.iter_mut().find(|p| foreign(p)).unwrap();
    step.before = Some(LeafOpening { side: TreeSide::New, ..reads0 });
    assert!(verify_without_panic(&mut server, &answer).is_err());
}

fn reprove(attacker: &Attacker, mut answer: Answer) -> Answer {
    let claims = collect_claims(&answer.steps).unwrap();
    let keys = |m: &BTreeMap<u64, [u8; 32]>| -> BTreeSet<u64> { m.keys().copied().collect() };
    let old_tree = build_arena_tree(&attacker.arena);
    let new_tree = build_arena_tree(attacker.published());
    let leaf_count = BLOCKS / LEAF_BLOCKS as u64;
    answer.proofs = TreeProofs {
        old_arena: collect_multiproof(leaf_count, &keys(&claims.old_arena), |d, i| old_tree.node(d, i)),
        new_arena: collect_multiproof(leaf_count, &keys(&claims.new_arena), |d, i| new_tree.node(d, i)),
    };
    answer
}

fn tweaked_honest_round(commit_unchanged: bool, tweak: impl Fn(&Attacker, &mut Answer, &Checks)) -> Result<(), String> {
    let mut server = new_server();
    let mut attacker = honest_attacker(&server.seed());
    for round in 0..FILL_ROUNDS {
        assert_eq!(run_attacker_round(&mut attacker, &mut server, &challenge_for(round)), Ok(()));
    }
    let challenge = challenge_for(FILL_ROUNDS);
    let plan = server.begin_round(&challenge)?;
    let mut commitment = attacker.compute_round(&plan, &challenge);
    let unchanged = build_arena_tree(&attacker.arena);
    if commit_unchanged {
        commitment.arena_root = unchanged.root();
    }
    let checks = server.accept_commitment(commitment, 16);
    let mut answer = attacker.answer(&checks);
    if commit_unchanged {
        let a = &attacker.arena;
        answer.window = collect_window_proof(
            &write_window(&attacker.plan, BLOCKS),
            |d, i| unchanged.node(d, i),
            |d, i| unchanged.node(d, i),
            |l| leaf_blocks(a, l).to_vec(),
            |l| leaf_blocks(a, l).to_vec(),
        );
    } else {
        tweak(&attacker, &mut answer, &checks);
        answer = reprove(&attacker, answer);
    }
    server.verify(&answer)
}

#[test]
fn fill_writes_opened_but_not_committed_are_rejected() -> () {
    let r = tweaked_honest_round(true, |_, _, _| {});
    assert_eq!(r, Err("new openings not in new arena root".to_string()));
}

#[test]
fn fill_previous_block_opened_on_the_old_side_is_rejected() -> () {
    let r = tweaked_honest_round(false, |attacker, answer, checks| {
        let k = checks.steps.iter().position(|&j| j > 0).unwrap();
        let leaf = answer.steps[k].before.as_ref().unwrap().leaf;
        answer.steps[k].before = Some(attacker.opening(TreeSide::Old, leaf));
    });
    assert!(r.as_ref().is_err_and(|e| e.contains("bad previous block")), "{r:?}");
}

#[test]
fn fill_old_value_opened_on_the_new_side_is_rejected() -> () {
    let r = tweaked_honest_round(false, |_, answer, checks| {
        let k = checks.steps.iter().position(|&j| j > 0).unwrap();
        answer.steps[k].old = answer.steps[k].after.clone();
    });
    assert!(r.as_ref().is_err_and(|e| e.contains("bad read or old value")), "{r:?}");
}

const SHORT_SWEEP: SweepPlan = SweepPlan {
    chunk_steps: 16,
    first_refs: 8,
    second_refs: 4,
};
const SHORT_LAST: u32 = SHORT_SWEEP.chunk_steps - 1;

fn chain_from_invented_node(cut: u32, end: u32, key: RoundKeys) -> Chain {
    Chain {
        cut,
        end,
        invented: [[0x33; 64]; 4],
        key,
    }
}

fn first_short_round_checked_at(steps: [u32; 3], chain: Option<Chain>) -> Result<(), String> {
    let wanted: BTreeSet<u32> = steps.into_iter().collect();
    for _ in 0..10_000 {
        let mut server = ServerSession::new(BLOCKS, READS, STEPS, SHORT_SWEEP).unwrap();
        let mut attacker = honest_attacker(&server.seed());
        attacker.chain = chain;
        let challenge = challenge_for(0);
        let plan = server.begin_round(&challenge)?;
        let checks = server.accept_commitment(attacker.compute_round(&plan, &challenge), 1);
        if checks.steps.iter().copied().collect::<BTreeSet<u32>>() == wanted {
            return server.verify(&attacker.answer(&checks));
        }
    }
    panic!("server never drew checks {steps:?}");
}

#[test]
fn honest_fill_round_is_accepted_with_exact_checks() -> () {
    for step in [1, 2, SHORT_LAST / 2, SHORT_LAST - 1] {
        assert_eq!(first_short_round_checked_at([0, step, SHORT_LAST], None), Ok(()), "step {step}");
    }
}

#[test]
fn fill_chain_prepared_with_another_round_number_is_rejected_at_every_checked_step() -> () {
    let other_key = round_keys(&challenge_for(1));
    let cases = [
        (1, SHORT_LAST - 1, 2, [0, 2, SHORT_LAST]),
        (1, SHORT_LAST - 1, SHORT_LAST / 2, [0, SHORT_LAST / 2, SHORT_LAST]),
        (1, SHORT_LAST - 1, SHORT_LAST - 1, [0, SHORT_LAST - 1, SHORT_LAST]),
        (2, SHORT_LAST, SHORT_LAST, [0, 1, SHORT_LAST]),
    ];
    for (cut, end, step, checks) in cases {
        let verdict = first_short_round_checked_at(checks, Some(chain_from_invented_node(cut, end, other_key)));
        assert_eq!(verdict, Err(format!("step {step}: written block not in new arena root")), "step {step}");
    }
}

#[test]
fn fill_chain_with_the_right_round_number_from_an_invented_node_is_rejected_at_the_cut() -> () {
    let key = round_keys(&challenge_for(0));
    let verdict = first_short_round_checked_at([0, 1, SHORT_LAST], Some(chain_from_invented_node(1, SHORT_LAST - 1, key)));
    assert_eq!(verdict, Err("step 1: written block not in new arena root".to_string()));
}
