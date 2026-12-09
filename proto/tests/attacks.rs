use std::panic::{AssertUnwindSafe, catch_unwind};

use std::collections::{BTreeMap, BTreeSet};

use proto::merkle::{HashTree, LEAF_BLOCKS, build_arena_tree, collect_multiproof, hash_node, leaf_blocks, multiproof_reaches_root};
use proto::protocol::{
    Answer, BlockHistory, Bracket, Checks, Client, Commitment, EntryKey, EntryOpening, LeafOpening, LeafProof, Provenance,
    RoundPlan, ServerSession, Source, StepLeaf, StepProof, SweepPlan, TreeProofs, collect_claims, hash_entry, hash_step,
    initial_state,
};
use proto::{Arena, Block, Seed, State, StepKind, absorb_challenge, fill_arena, plan_step_core, round_key};

const BLOCKS: u64 = 3000;
const STEPS: u32 = 500;
const READS: u32 = 8;
const SWEEP: SweepPlan = SweepPlan {
    chunk_steps: 1024,
    first_refs: 8,
    second_refs: 4,
};
const FILL_ROUNDS: u32 = 6;

fn challenge_for(round: u32) -> Seed {
    *blake3::hash(&round.to_le_bytes()).as_bytes()
}

fn new_server() -> ServerSession {
    ServerSession::new(BLOCKS, READS, STEPS, SWEEP).unwrap()
}

fn start_session() -> (Client, ServerSession) {
    let server = new_server();
    let client = Client::new(&server.seed(), BLOCKS);
    (client, server)
}

fn run_client_round(client: &mut Client, server: &mut ServerSession, server_challenge: &Seed, client_challenge: &Seed) -> Result<(), String> {
    let plan = server.begin_round(server_challenge)?;
    client.run_round(&plan, client_challenge);
    let checks = server.accept_commitment(client.commit(), 16, 16);
    let answer = client.answer(&checks);
    server.verify(&answer)
}

fn run_attacker_round(attacker: &mut FrozenAttacker, server: &mut ServerSession, challenge: &Seed, leaf_checks: usize) -> Result<(), String> {
    let plan = server.begin_round(challenge)?;
    let checks = server.accept_commitment(attacker.compute_round(&plan, challenge), 16, leaf_checks);
    let verdict = server.verify(&attacker.answer(&checks));
    attacker.finish_round();
    verdict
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

struct FrozenAttacker {
    arena: Arena,
    tree: HashTree,
    publish_writes: bool,
    honest_reads: bool,
    end_arena: Option<Arena>,
    end_tree: Option<HashTree>,
    final_state: State,
    start_state: State,
    key: u64,
    plan: RoundPlan,
    records: Vec<(State, u64, Block)>,
    sorted: Vec<EntryKey>,
    transcript: Option<HashTree>,
    sorted_tree: Option<HashTree>,
}

impl FrozenAttacker {
    fn new(arena: Arena, seed: &Seed) -> FrozenAttacker {
        let tree = build_arena_tree(&arena);
        FrozenAttacker {
            arena,
            tree,
            publish_writes: false,
            honest_reads: false,
            end_arena: None,
            end_tree: None,
            final_state: initial_state(seed),
            start_state: initial_state(seed),
            key: 0,
            plan: RoundPlan {
                kind: StepKind::Session { reads: READS },
                steps: STEPS,
            },
            records: Vec::new(),
            sorted: Vec::new(),
            transcript: None,
            sorted_tree: None,
        }
    }

    fn compute_round(&mut self, plan: &RoundPlan, challenge: &Seed) -> Commitment {
        self.plan = *plan;
        self.start_state = absorb_challenge(&self.final_state, challenge);
        self.key = round_key(challenge);
        self.records.clear();
        let mask = self.arena.block_count();
        let mut state = self.start_state;
        let mut working = self.arena.clone();
        for j in 0..plan.steps {
            let source = if self.honest_reads { &working } else { &self.arena };
            let (w, _, new) = plan_step_core(
                &plan.kind,
                j,
                &mut state,
                mask,
                self.key,
                |a| Some(source.blocks()[a as usize]),
                |w| Some(source.blocks()[w as usize]),
            )
            .unwrap();
            working.set_block(w, new);
            self.records.push((state, w, new));
        }
        self.final_state = state;
        self.transcript = Some(HashTree::from_leaves(
            self.records
                .iter()
                .enumerate()
                .map(|(j, (s, w, new))| hash_step(j as u32, s, *w, new))
                .collect(),
        ));
        self.sorted = self.records.iter().enumerate().map(|(j, r)| (r.1, j as u32)).collect();
        self.sorted.sort_unstable();
        self.sorted_tree = Some(HashTree::from_leaves(
            self.sorted
                .iter()
                .enumerate()
                .map(|(p, &(a, s))| hash_entry(p as u32, a, s))
                .collect(),
        ));
        let mut end_arena = self.arena.clone();
        for (_, w, new) in &self.records {
            end_arena.set_block(*w, *new);
        }
        let end_tree = build_arena_tree(&end_arena);
        let arena_root = if self.publish_writes { end_tree.root() } else { self.tree.root() };
        self.end_arena = Some(end_arena);
        self.end_tree = Some(end_tree);
        Commitment {
            final_state: self.final_state,
            transcript_root: self.transcript.as_ref().unwrap().root(),
            sorted_root: self.sorted_tree.as_ref().unwrap().root(),
            arena_root,
        }
    }

    fn finish_round(&mut self) {
        if self.publish_writes {
            self.arena = self.end_arena.take().unwrap();
            self.tree = self.end_tree.take().unwrap();
        }
    }

    fn end_opening(&self, addr: u64) -> LeafOpening {
        if !self.publish_writes {
            return self.static_opening(addr);
        }
        let leaf = addr / LEAF_BLOCKS as u64;
        LeafOpening {
            leaf,
            blocks: leaf_blocks(self.end_arena.as_ref().unwrap(), leaf).to_vec(),
        }
    }

    fn last_writer(&self, addr: u64) -> Option<StepLeaf> {
        let p = self.sorted.partition_point(|&k| k < (addr, self.plan.steps));
        if p > 0 && self.sorted[p - 1].0 == addr {
            Some(self.step_leaf(self.sorted[p - 1].1))
        } else {
            None
        }
    }

    fn step_leaf(&self, index: u32) -> StepLeaf {
        let (state_after, w, new) = self.records[index as usize];
        StepLeaf {
            index,
            state_after,
            w,
            new,
        }
    }

    fn entry(&self, position: usize) -> EntryOpening {
        let (addr, step) = self.sorted[position];
        EntryOpening {
            position: position as u32,
            addr,
            step,
        }
    }

    fn bracket(&self, target: EntryKey) -> Bracket {
        let p = self.sorted.partition_point(|&k| k < target);
        Bracket {
            below: if p > 0 { Some(self.entry(p - 1)) } else { None },
            above: if p < self.sorted.len() { Some(self.entry(p)) } else { None },
        }
    }

    fn static_opening(&self, addr: u64) -> LeafOpening {
        let leaf = addr / LEAF_BLOCKS as u64;
        LeafOpening {
            leaf,
            blocks: leaf_blocks(&self.arena, leaf).to_vec(),
        }
    }

    fn static_provenance(&self, addr: u64, step: u32) -> Provenance {
        let p = self.sorted.partition_point(|&k| k < (addr, step));
        let in_round = p > 0 && self.sorted[p - 1].0 == addr;
        Provenance {
            bracket: self.bracket((addr, step)),
            source: if self.honest_reads && in_round {
                Source::InRound(self.step_leaf(self.sorted[p - 1].1))
            } else {
                Source::Start(self.static_opening(addr))
            },
        }
    }

    fn value_at(&self, addr: u64, step: u32) -> Block {
        let p = self.sorted.partition_point(|&k| k < (addr, step));
        if self.honest_reads && p > 0 && self.sorted[p - 1].0 == addr {
            self.records[self.sorted[p - 1].1 as usize].2
        } else {
            self.arena.blocks()[addr as usize]
        }
    }

    fn answer(&self, checks: &Checks) -> Answer {
        let steps: Vec<StepProof> = checks
            .steps
            .iter()
            .map(|&j| {
                let mut state = if j == 0 { self.start_state } else { self.records[j as usize - 1].0 };
                let mut addrs = Vec::new();
                plan_step_core(
                    &self.plan.kind,
                    j,
                    &mut state,
                    self.arena.block_count(),
                    self.key,
                    |a| {
                        addrs.push(a);
                        Some(self.value_at(a, j))
                    },
                    |w| Some(self.value_at(w, j)),
                );
                let w = self.records[j as usize].1;
                StepProof {
                    index: j,
                    before: if j == 0 { None } else { Some(self.step_leaf(j - 1)) },
                    reads: addrs.iter().map(|&a| self.static_provenance(a, j)).collect(),
                    old: self.static_provenance(w, j),
                    after: self.step_leaf(j),
                    write_bracket: self.bracket((w, j + 1)),
                    final_leaf: Some(self.end_opening(w)),
                }
            })
            .collect();
        let leaves: Vec<LeafProof> = checks
            .leaves
            .iter()
            .map(|&leaf| LeafProof {
                leaf,
                old: self.static_opening(leaf * LEAF_BLOCKS as u64),
                new: self.end_opening(leaf * LEAF_BLOCKS as u64),
                history: (0..LEAF_BLOCKS as u64)
                    .map(|b| BlockHistory {
                        bracket: self.bracket((leaf * LEAF_BLOCKS as u64 + b, self.plan.steps)),
                        writer: if self.publish_writes { self.last_writer(leaf * LEAF_BLOCKS as u64 + b) } else { None },
                    })
                    .collect(),
            })
            .collect();
        let steps: Vec<StepProof> = steps;
        let leaves: Vec<LeafProof> = leaves;
        let claims = collect_claims(&steps, &leaves).unwrap();
        let keys = |m: &BTreeMap<u64, [u8; 32]>| -> BTreeSet<u64> { m.keys().copied().collect() };
        let transcript = self.transcript.as_ref().unwrap();
        let sorted_tree = self.sorted_tree.as_ref().unwrap();
        let end_tree = if self.publish_writes { self.end_tree.as_ref().unwrap() } else { &self.tree };
        let leaf_count = self.tree.leaf_count();
        let proofs = TreeProofs {
            transcript: collect_multiproof(self.plan.steps as u64, &keys(&claims.transcript), |d, i| transcript.node(d, i)),
            sorted: collect_multiproof(self.plan.steps as u64, &keys(&claims.sorted), |d, i| sorted_tree.node(d, i)),
            old_arena: collect_multiproof(leaf_count, &keys(&claims.old_arena), |d, i| self.tree.node(d, i)),
            new_arena: collect_multiproof(leaf_count, &keys(&claims.new_arena), |d, i| end_tree.node(d, i)),
        };
        Answer { steps, leaves, proofs }
    }
}

#[test]
fn honest_client_passes_fill_and_session_rounds() -> () {
    let (mut client, mut server) = start_session();
    let accepted = count_accepted_rounds(FILL_ROUNDS + 3, |round| {
        let challenge = challenge_for(round);
        run_client_round(&mut client, &mut server, &challenge, &challenge)
    });
    assert_eq!(accepted, FILL_ROUNDS + 3);
}

#[test]
fn server_schedules_two_fill_passes_before_session() -> () {
    let mut server = new_server();
    let mut client = Client::new(&server.seed(), BLOCKS);
    let mut kinds = Vec::new();
    let mut steps = Vec::new();
    for round in 0..FILL_ROUNDS + 1 {
        let challenge = challenge_for(round);
        let plan = server.begin_round(&challenge).unwrap();
        kinds.push(plan.kind);
        steps.push(plan.steps);
        client.run_round(&plan, &challenge);
        let checks = server.accept_commitment(client.commit(), 4, 4);
        server.verify(&client.answer(&checks)).unwrap();
    }
    let expected: Vec<StepKind> = (0..3u64)
        .map(|r| StepKind::Sweep { refs: 8, start: r * 1024 })
        .chain((0..3u64).map(|r| StepKind::Sweep { refs: 4, start: r * 1024 }))
        .chain(std::iter::once(StepKind::Session { reads: READS }))
        .collect();
    assert_eq!(kinds, expected);
    assert_eq!(steps, vec![1024, 1024, 952, 1024, 1024, 952, STEPS]);
}

#[test]
fn next_round_cannot_start_before_previous_is_verified() -> () {
    let mut server = new_server();
    server.begin_round(&challenge_for(0)).unwrap();
    server.accept_commitment(
        Commitment {
            final_state: [0u8; 64],
            transcript_root: [0u8; 32],
            sorted_root: [0u8; 32],
            arena_root: [0u8; 32],
        },
        4,
        4,
    );
    assert!(server.begin_round(&challenge_for(1)).is_err());
}

#[test]
fn precomputed_arena_instead_of_fill_is_rejected() -> () {
    let mut server = new_server();
    let mut client = Client::from_arena(fill_arena(&[9u8; 32], 12), &server.seed());
    let challenge = challenge_for(0);
    assert!(run_client_round(&mut client, &mut server, &challenge, &challenge).is_err());
}

#[test]
fn frozen_arena_that_never_applies_writes_is_rejected() -> () {
    let mut server = new_server();
    let mut attacker = FrozenAttacker::new(Arena::zeroed(BLOCKS), &server.seed());
    let accepted = count_accepted_rounds(5, |round| run_attacker_round(&mut attacker, &mut server, &challenge_for(round), 16));
    assert_eq!(accepted, 0);
}

#[test]
fn freezing_after_honest_fill_is_rejected_in_first_session_round() -> () {
    let mut server = new_server();
    let mut attacker = FrozenAttacker::new(Arena::zeroed(BLOCKS), &server.seed());
    attacker.honest_reads = true;
    attacker.publish_writes = true;
    for round in 0..FILL_ROUNDS {
        assert_eq!(run_attacker_round(&mut attacker, &mut server, &challenge_for(round), 16), Ok(()));
    }
    attacker.honest_reads = false;
    attacker.publish_writes = false;
    assert!(run_attacker_round(&mut attacker, &mut server, &challenge_for(FILL_ROUNDS), 16).is_err());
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
    let checks = server.accept_commitment(client.commit(), 16, 16);
    let mut answer = client.answer(&checks);
    let zero = answer.steps.iter().position(|p| p.index == 0).unwrap();
    let last = answer.steps.iter().position(|p| p.index == plan.steps - 1).unwrap();
    let mut forged = answer.steps[last].after.clone();
    forged.index = u32::MAX;
    answer.steps[zero].before = Some(forged);
    let verdict = catch_unwind(AssertUnwindSafe(|| server.verify(&answer)));
    assert!(matches!(verdict, Ok(Err(_))));
}

#[test]
fn truncated_proof_vectors_are_rejected_without_crashing_server() -> () {
    for damage in 0..4 {
        let (mut client, mut server) = start_session();
        let challenge = challenge_for(0);
        let plan = server.begin_round(&challenge).unwrap();
        client.run_round(&plan, &challenge);
        let checks = server.accept_commitment(client.commit(), 16, 16);
        let mut answer = client.answer(&checks);
        let with_reads = answer.steps.iter().position(|p| !p.reads.is_empty()).unwrap();
        match damage {
            0 => answer.leaves[0].history.clear(),
            1 => answer.leaves[0].new.blocks.truncate(1),
            2 => answer.steps[with_reads].reads.truncate(1),
            _ => answer.proofs.transcript.push([0u8; 32]),
        }
        let verdict = catch_unwind(AssertUnwindSafe(|| server.verify(&answer)));
        assert!(matches!(verdict, Ok(Err(_))), "damage {damage}");
    }
}

#[test]
fn single_path_of_wrong_depth_does_not_reach_root() -> () {
    let honest_one = [1u8; 32];
    let forged_one = [2u8; 32];
    let filler = [3u8; 32];
    let left = hash_node(&filler, &forged_one);
    let root = hash_node(&left, &honest_one);
    assert!(proto::merkle::path_reaches_root(&root, 1, 2, honest_one, &[left]));
    assert!(!proto::merkle::path_reaches_root(&root, 1, 2, forged_one, &[filler, honest_one]));
    assert!(!proto::merkle::path_reaches_root(&root, 3, 2, forged_one, &[filler]));
}

#[test]
fn stale_reads_are_rejected_even_when_writes_are_published() -> () {
    let mut server = new_server();
    let mut attacker = FrozenAttacker::new(Arena::zeroed(BLOCKS), &server.seed());
    attacker.publish_writes = true;
    let accepted = count_accepted_rounds(5, |round| run_attacker_round(&mut attacker, &mut server, &challenge_for(round), 16));
    assert_eq!(accepted, 0);
}

#[test]
fn unchanged_arena_root_is_rejected_even_without_leaf_checks() -> () {
    let mut server = new_server();
    let mut attacker = FrozenAttacker::new(Arena::zeroed(BLOCKS), &server.seed());
    attacker.honest_reads = true;
    assert!(run_attacker_round(&mut attacker, &mut server, &challenge_for(0), 0).is_err());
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
fn same_leaf_opened_with_two_contents_is_rejected() -> () {
    let opening = |first: u8| LeafOpening {
        leaf: 7,
        blocks: vec![[first; 64], [0u8; 64], [0u8; 64], [0u8; 64]],
    };
    let proof = |old: LeafOpening| LeafProof {
        leaf: 7,
        new: opening(1),
        old,
        history: Vec::new(),
    };
    assert!(collect_claims(&[], &[proof(opening(1)), proof(opening(1))]).is_some());
    assert!(collect_claims(&[], &[proof(opening(1)), proof(opening(2))]).is_none());
}

#[test]
fn multiproof_rejects_index_beyond_leaf_count() -> () {
    let twin = [5u8; 32];
    let root = hash_node(&twin, &twin);
    assert!(multiproof_reaches_root(&root, 2, &BTreeMap::from([(0u64, twin)]), &[twin]));
    assert!(!multiproof_reaches_root(&root, 2, &BTreeMap::from([(2u64, twin)]), &[]));
}

#[test]
fn server_rejects_block_count_not_multiple_of_leaf() -> () {
    assert!(ServerSession::new(3001, READS, STEPS, SWEEP).is_err());
    assert!(ServerSession::new(0, READS, STEPS, SWEEP).is_err());
    assert!(ServerSession::new(3000, READS, 0, SWEEP).is_err());
}
