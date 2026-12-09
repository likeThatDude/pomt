#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashSet;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, OnceLock};

use crate::parallel::*;

use crate::merkle::{
    HashTree, Hash, LEAF_BLOCKS, LEAF_BYTES, Overlay, build_arena_tree_pruned, build_empty_arena_tree, collect_multiproof, hash_leaf,
    leaf_blocks,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::merkle::multiproof_reaches_root;
use crate::{Arena, BLOCK_BYTES, Block, STATE_BYTES, Seed, State, StepKind, absorb_challenge, plan_step_core, round_key};

pub type EntryKey = (u64, u32);

const ARENA_TREE_BASE: usize = 4;
const LOG_TREE_BASE: usize = 4;

#[derive(Clone)]
pub struct StepLeaf {
    pub index: u32,
    pub state_after: State,
    pub w: u64,
    pub new: Block,
}

#[derive(Clone)]
pub struct EntryOpening {
    pub position: u32,
    pub addr: u64,
    pub step: u32,
}

#[derive(Clone)]
pub struct Bracket {
    pub below: Option<EntryOpening>,
    pub above: Option<EntryOpening>,
}

#[derive(Clone)]
pub struct LeafOpening {
    pub leaf: u64,
    pub blocks: Vec<Block>,
}

pub enum Source {
    Start(LeafOpening),
    InRound(StepLeaf),
}

pub struct Provenance {
    pub bracket: Bracket,
    pub source: Source,
}

pub struct StepProof {
    pub index: u32,
    pub before: Option<StepLeaf>,
    pub reads: Vec<Provenance>,
    pub old: Provenance,
    pub after: StepLeaf,
    pub write_bracket: Bracket,
    pub final_leaf: Option<LeafOpening>,
}

pub struct BlockHistory {
    pub bracket: Bracket,
    pub writer: Option<StepLeaf>,
}

pub struct LeafProof {
    pub leaf: u64,
    pub old: LeafOpening,
    pub new: LeafOpening,
    pub history: Vec<BlockHistory>,
}

#[derive(Clone, Copy)]
pub struct Commitment {
    pub final_state: State,
    pub transcript_root: Hash,
    pub sorted_root: Hash,
    pub arena_root: Hash,
}

pub struct Checks {
    pub steps: Vec<u32>,
    pub leaves: Vec<u64>,
}

#[derive(Default)]
pub struct TreeProofs {
    pub transcript: Vec<Hash>,
    pub sorted: Vec<Hash>,
    pub old_arena: Vec<Hash>,
    pub new_arena: Vec<Hash>,
}

pub struct Answer {
    pub steps: Vec<StepProof>,
    pub leaves: Vec<LeafProof>,
    pub proofs: TreeProofs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoundPlan {
    pub kind: StepKind,
    pub steps: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct SweepPlan {
    pub chunk_steps: u32,
    pub first_refs: u32,
    pub second_refs: u32,
}

pub fn initial_state(seed: &Seed) -> State {
    absorb_challenge(&[0u8; STATE_BYTES], seed)
}

pub fn zero_arena_root(block_count: u64) -> Hash {
    static ROOTS: OnceLock<Mutex<HashMap<u64, Hash>>> = OnceLock::new();
    let roots = ROOTS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(root) = roots.lock().unwrap().get(&block_count) {
        return *root;
    }
    let root = build_empty_arena_tree(block_count / LEAF_BLOCKS as u64, 0).root();
    roots.lock().unwrap().insert(block_count, root);
    root
}

#[derive(Default)]
pub struct Claims {
    pub transcript: BTreeMap<u64, Hash>,
    pub sorted: BTreeMap<u64, Hash>,
    pub old_arena: BTreeMap<u64, Hash>,
    pub new_arena: BTreeMap<u64, Hash>,
}

fn add_claim(map: &mut BTreeMap<u64, Hash>, index: u64, hash: Hash) -> bool {
    match map.insert(index, hash) {
        Some(previous) => previous == hash,
        None => true,
    }
}

fn claim_step(claims: &mut Claims, leaf: &StepLeaf) -> bool {
    add_claim(&mut claims.transcript, leaf.index as u64, hash_step(leaf.index, &leaf.state_after, leaf.w, &leaf.new))
}

fn claim_bracket(claims: &mut Claims, bracket: &Bracket) -> bool {
    [&bracket.below, &bracket.above].into_iter().flatten().all(|e| {
        add_claim(&mut claims.sorted, e.position as u64, hash_entry(e.position, e.addr, e.step))
    })
}

fn claim_leaf(map: &mut BTreeMap<u64, Hash>, opening: &LeafOpening) -> bool {
    opening.blocks.len() == LEAF_BLOCKS && add_claim(map, opening.leaf, hash_leaf(opening.leaf, &opening.blocks))
}

fn claim_provenance(claims: &mut Claims, prov: &Provenance) -> bool {
    claim_bracket(claims, &prov.bracket)
        && match &prov.source {
            Source::Start(opening) => claim_leaf(&mut claims.old_arena, opening),
            Source::InRound(leaf) => claim_step(claims, leaf),
        }
}

pub fn collect_claims(steps: &[StepProof], leaves: &[LeafProof]) -> Option<Claims> {
    let mut claims = Claims::default();
    for proof in steps {
        let ok = proof.before.as_ref().is_none_or(|b| claim_step(&mut claims, b))
            && claim_step(&mut claims, &proof.after)
            && proof.reads.iter().all(|p| claim_provenance(&mut claims, p))
            && claim_provenance(&mut claims, &proof.old)
            && claim_bracket(&mut claims, &proof.write_bracket)
            && proof.final_leaf.as_ref().is_none_or(|o| claim_leaf(&mut claims.new_arena, o));
        if !ok {
            return None;
        }
    }
    for proof in leaves {
        let ok = claim_leaf(&mut claims.old_arena, &proof.old)
            && claim_leaf(&mut claims.new_arena, &proof.new)
            && proof.history.iter().all(|h| {
                claim_bracket(&mut claims, &h.bracket) && h.writer.as_ref().is_none_or(|w| claim_step(&mut claims, w))
            });
        if !ok {
            return None;
        }
    }
    Some(claims)
}

fn claimed_indices(map: &BTreeMap<u64, Hash>) -> BTreeSet<u64> {
    map.keys().copied().collect()
}

pub fn hash_step(index: u32, state_after: &State, w: u64, new: &Block) -> Hash {
    let mut input = [0u8; 1 + 4 + STATE_BYTES + 8 + BLOCK_BYTES];
    input[0] = b'S';
    input[1..5].copy_from_slice(&index.to_le_bytes());
    input[5..5 + STATE_BYTES].copy_from_slice(state_after);
    input[5 + STATE_BYTES..13 + STATE_BYTES].copy_from_slice(&w.to_le_bytes());
    input[13 + STATE_BYTES..].copy_from_slice(new);
    *blake3::hash(&input).as_bytes()
}

pub fn hash_entry(position: u32, addr: u64, step: u32) -> Hash {
    let mut input = [0u8; 1 + 4 + 8 + 4];
    input[0] = b'E';
    input[1..5].copy_from_slice(&position.to_le_bytes());
    input[5..13].copy_from_slice(&addr.to_le_bytes());
    input[13..].copy_from_slice(&step.to_le_bytes());
    *blake3::hash(&input).as_bytes()
}

fn step_leaf_bytes(_leaf: &StepLeaf) -> usize {
    4 + STATE_BYTES + 8 + BLOCK_BYTES
}

fn entry_bytes(entry: &Option<EntryOpening>) -> usize {
    1 + entry.as_ref().map_or(0, |_| 4 + 8 + 4)
}

fn bracket_bytes(bracket: &Bracket) -> usize {
    entry_bytes(&bracket.below) + entry_bytes(&bracket.above)
}

fn opening_bytes(_opening: &LeafOpening) -> usize {
    8 + LEAF_BYTES
}

fn provenance_bytes(prov: &Provenance) -> usize {
    bracket_bytes(&prov.bracket)
        + match &prov.source {
            Source::Start(opening) => 1 + opening_bytes(opening),
            Source::InRound(leaf) => 1 + step_leaf_bytes(leaf),
        }
}

impl Answer {
    pub fn wire_bytes(&self) -> usize {
        let steps: usize = self
            .steps
            .iter()
            .map(|p| {
                4 + p.before.as_ref().map_or(0, step_leaf_bytes)
                    + p.reads.iter().map(provenance_bytes).sum::<usize>()
                    + provenance_bytes(&p.old)
                    + step_leaf_bytes(&p.after)
                    + bracket_bytes(&p.write_bracket)
                    + p.final_leaf.as_ref().map_or(1, |o| 1 + opening_bytes(o))
            })
            .sum();
        let leaves: usize = self
            .leaves
            .iter()
            .map(|l| {
                8 + opening_bytes(&l.old)
                    + opening_bytes(&l.new)
                    + l.history
                        .iter()
                        .map(|h| bracket_bytes(&h.bracket) + 1 + h.writer.as_ref().map_or(0, step_leaf_bytes))
                        .sum::<usize>()
            })
            .sum();
        let proofs = 32 * (self.proofs.transcript.len() + self.proofs.sorted.len() + self.proofs.old_arena.len() + self.proofs.new_arena.len());
        steps + leaves + proofs
    }
}

struct StepRecord {
    state_after: State,
    w: u64,
    old: Block,
}

fn commit_memory_pages(bytes: &mut [u8]) {
    for offset in (0..bytes.len()).step_by(4096) {
        unsafe { std::ptr::write_volatile(bytes.as_mut_ptr().add(offset), 0) };
    }
}

pub struct Client {
    arena: Arena,
    tree: HashTree,
    state: State,
    kind: StepKind,
    start_state: State,
    key: u64,
    records: Vec<StepRecord>,
    sorted: Vec<EntryKey>,
    transcript: Option<HashTree>,
    sorted_tree: Option<HashTree>,
    overlay: Option<Overlay>,
}

impl Client {
    pub fn new(seed: &Seed, block_count: u64) -> Client {
        let mut arena = Arena::zeroed(block_count);
        commit_memory_pages(arena.as_bytes_mut());
        let tree = build_empty_arena_tree(block_count / LEAF_BLOCKS as u64, ARENA_TREE_BASE);
        Client::with_tree(arena, tree, seed)
    }

    pub fn from_arena(arena: Arena, seed: &Seed) -> Client {
        let tree = build_arena_tree_pruned(&arena, ARENA_TREE_BASE);
        Client::with_tree(arena, tree, seed)
    }

    fn with_tree(arena: Arena, tree: HashTree, seed: &Seed) -> Client {
        Client {
            arena,
            tree,
            state: initial_state(seed),
            kind: StepKind::Session { reads: 0 },
            start_state: [0u8; STATE_BYTES],
            key: 0,
            records: Vec::new(),
            sorted: Vec::new(),
            transcript: None,
            sorted_tree: None,
            overlay: None,
        }
    }

    pub fn arena_root(&self) -> Hash {
        self.tree.root()
    }

    pub fn memory_bytes(&self) -> usize {
        self.arena.bytes()
            + self.tree.bytes()
            + self.records.capacity() * std::mem::size_of::<StepRecord>()
            + self.sorted.capacity() * std::mem::size_of::<EntryKey>()
            + self.transcript.as_ref().map_or(0, |t| t.bytes())
            + self.sorted_tree.as_ref().map_or(0, |t| t.bytes())
            + self.overlay.as_ref().map_or(0, |o| o.bytes())
    }

    pub fn run_round(&mut self, plan: &RoundPlan, challenge: &Seed) {
        self.kind = plan.kind;
        self.start_state = absorb_challenge(&self.state, challenge);
        self.key = round_key(challenge);
        self.records.clear();
        self.records.reserve(plan.steps as usize);
        let block_count = self.arena.block_count();
        let mut state = self.start_state;
        for j in 0..plan.steps {
            let arena = &self.arena;
            let (w, old, new) = plan_step_core(
                &plan.kind,
                j,
                &mut state,
                block_count,
                self.key,
                |a| Some(arena.blocks()[a as usize]),
                |w| Some(arena.blocks()[w as usize]),
            )
            .unwrap();
            self.arena.set_block(w, new);
            self.records.push(StepRecord {
                state_after: state,
                w,
                old,
            });
        }
        self.state = state;
    }

    fn new_value_of(&self, sorted: &[EntryKey], step: u32) -> Block {
        let w = self.records[step as usize].w;
        let p = sorted.partition_point(|&k| k <= (w, step));
        if p < sorted.len() && sorted[p].0 == w {
            self.records[sorted[p].1 as usize].old
        } else {
            self.arena.blocks()[w as usize]
        }
    }

    fn step_leaf_hash(&self, sorted: &[EntryKey], step: u64) -> Hash {
        let record = &self.records[step as usize];
        hash_step(step as u32, &record.state_after, record.w, &self.new_value_of(sorted, step as u32))
    }

    pub fn commit(&mut self) -> Commitment {
        let dirty: Vec<u64> = self.records.iter().map(|r| r.w / LEAF_BLOCKS as u64).collect();
        let arena = &self.arena;
        let overlay = self.tree.compute_overlay(dirty, |i| hash_leaf(i, leaf_blocks(arena, i)));
        let mut sorted: Vec<EntryKey> = self.records.iter().enumerate().map(|(j, r)| (r.w, j as u32)).collect();
        sorted.par_sort_unstable();
        let steps = self.records.len() as u64;
        let transcript = HashTree::from_leaf_fn(steps, LOG_TREE_BASE, |j| self.step_leaf_hash(&sorted, j));
        let sorted_tree = HashTree::from_leaf_fn(steps, LOG_TREE_BASE, |p| {
            let (addr, step) = sorted[p as usize];
            hash_entry(p as u32, addr, step)
        });
        let commitment = Commitment {
            final_state: self.state,
            transcript_root: transcript.root(),
            sorted_root: sorted_tree.root(),
            arena_root: self.tree.overlay_root(&overlay),
        };
        self.sorted = sorted;
        self.transcript = Some(transcript);
        self.sorted_tree = Some(sorted_tree);
        self.overlay = Some(overlay);
        commitment
    }

    fn step_leaf(&self, index: u32) -> StepLeaf {
        let record = &self.records[index as usize];
        StepLeaf {
            index,
            state_after: record.state_after,
            w: record.w,
            new: self.new_value_of(&self.sorted, index),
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

    fn last_write_before(&self, target: EntryKey) -> Option<u32> {
        let p = self.sorted.partition_point(|&k| k < target);
        if p > 0 && self.sorted[p - 1].0 == target.0 {
            Some(self.sorted[p - 1].1)
        } else {
            None
        }
    }

    fn start_value(&self, addr: u64) -> Block {
        let p = self.sorted.partition_point(|&k| k < (addr, 0));
        if p < self.sorted.len() && self.sorted[p].0 == addr {
            self.records[self.sorted[p].1 as usize].old
        } else {
            self.arena.blocks()[addr as usize]
        }
    }

    fn value_at(&self, addr: u64, step: u32) -> Block {
        match self.last_write_before((addr, step)) {
            Some(k) => self.new_value_of(&self.sorted, k),
            None => self.start_value(addr),
        }
    }

    fn start_opening(&self, leaf: u64) -> LeafOpening {
        LeafOpening {
            leaf,
            blocks: (0..LEAF_BLOCKS as u64)
                .map(|b| self.start_value(leaf * LEAF_BLOCKS as u64 + b))
                .collect(),
        }
    }

    fn end_opening(&self, leaf: u64) -> LeafOpening {
        LeafOpening {
            leaf,
            blocks: leaf_blocks(&self.arena, leaf).to_vec(),
        }
    }

    fn provenance(&self, addr: u64, step: u32) -> Provenance {
        Provenance {
            bracket: self.bracket((addr, step)),
            source: match self.last_write_before((addr, step)) {
                Some(k) => Source::InRound(self.step_leaf(k)),
                None => Source::Start(self.start_opening(addr / LEAF_BLOCKS as u64)),
            },
        }
    }

    fn prove_step(&self, j: u32) -> StepProof {
        let mut state = if j == 0 {
            self.start_state
        } else {
            self.records[j as usize - 1].state_after
        };
        let mut addrs = Vec::with_capacity(self.kind.reads_at(j) as usize);
        plan_step_core(
            &self.kind,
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
        let w = self.records[j as usize].w;
        let write_bracket = self.bracket((w, j + 1));
        let overwritten = write_bracket.above.as_ref().is_some_and(|e| e.addr == w);
        StepProof {
            index: j,
            before: if j == 0 { None } else { Some(self.step_leaf(j - 1)) },
            reads: addrs.iter().map(|&a| self.provenance(a, j)).collect(),
            old: self.provenance(w, j),
            after: self.step_leaf(j),
            write_bracket,
            final_leaf: if overwritten { None } else { Some(self.end_opening(w / LEAF_BLOCKS as u64)) },
        }
    }

    fn prove_leaf(&self, leaf: u64) -> LeafProof {
        let end = self.records.len() as u32;
        LeafProof {
            leaf,
            old: self.start_opening(leaf),
            new: self.end_opening(leaf),
            history: (0..LEAF_BLOCKS as u64)
                .map(|b| {
                    let addr = leaf * LEAF_BLOCKS as u64 + b;
                    BlockHistory {
                        bracket: self.bracket((addr, end)),
                        writer: self.last_write_before((addr, end)).map(|k| self.step_leaf(k)),
                    }
                })
                .collect(),
        }
    }

    pub fn answer(&mut self, checks: &Checks) -> Answer {
        let steps: Vec<StepProof> = checks.steps.iter().map(|&j| self.prove_step(j)).collect();
        let leaves: Vec<LeafProof> = checks.leaves.iter().map(|&leaf| self.prove_leaf(leaf)).collect();
        let claims = collect_claims(&steps, &leaves).expect("honest answer has consistent claims");
        let transcript = self.transcript.as_ref().unwrap();
        let sorted_tree = self.sorted_tree.as_ref().unwrap();
        let overlay = self.overlay.as_ref().unwrap();
        let arena_leaves = self.tree.leaf_count();
        let proofs = TreeProofs {
            transcript: collect_multiproof(transcript.leaf_count(), &claimed_indices(&claims.transcript), |d, i| {
                transcript.node_rebuilding(d, i, &|j| self.step_leaf_hash(&self.sorted, j))
            }),
            sorted: collect_multiproof(sorted_tree.leaf_count(), &claimed_indices(&claims.sorted), |d, i| {
                sorted_tree.node_rebuilding(d, i, &|p| {
                    let (addr, step) = self.sorted[p as usize];
                    hash_entry(p as u32, addr, step)
                })
            }),
            old_arena: collect_multiproof(arena_leaves, &claimed_indices(&claims.old_arena), |d, i| {
                self.tree.node_rebuilding(d, i, &|leaf| hash_leaf(leaf, &self.start_opening(leaf).blocks))
            }),
            new_arena: collect_multiproof(arena_leaves, &claimed_indices(&claims.new_arena), |d, i| {
                self.tree.node_after_overlay(overlay, d, i, &|leaf| hash_leaf(leaf, leaf_blocks(&self.arena, leaf)))
            }),
        };
        let answer = Answer { steps, leaves, proofs };
        self.tree.apply_overlay(self.overlay.take().unwrap());
        self.transcript = None;
        self.sorted_tree = None;
        answer
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub struct ServerSession {
    seed: Seed,
    block_count: u64,
    session: RoundPlan,
    sweep: SweepPlan,
    rounds_started: u64,
    plan: Option<RoundPlan>,
    arena_root: Option<Hash>,
    final_state: State,
    start_state: State,
    key: u64,
    pending: Option<Commitment>,
    round_checks: Option<Checks>,
}

#[cfg(not(target_arch = "wasm32"))]
fn random_seed() -> Seed {
    let mut out = [0u8; 32];
    getrandom::fill(&mut out).expect("OS randomness unavailable");
    out
}

#[cfg(not(target_arch = "wasm32"))]
fn random_distinct(count: usize, bound: u64, forced: &[u64]) -> Vec<u64> {
    let mut chosen: Vec<u64> = Vec::new();
    let mut seen: HashSet<u64> = HashSet::new();
    for &value in forced {
        if value < bound && seen.insert(value) {
            chosen.push(value);
        }
    }
    let target = (forced.len() + count).min(bound as usize);
    while chosen.len() < target {
        let value = getrandom::u64().expect("OS randomness unavailable") % bound;
        if seen.insert(value) {
            chosen.push(value);
        }
    }
    chosen
}

#[cfg(not(target_arch = "wasm32"))]
impl ServerSession {
    pub fn new(block_count: u64, session_reads: u32, session_steps: u32, sweep: SweepPlan) -> Result<ServerSession, String> {
        if block_count < 2 * LEAF_BLOCKS as u64 || block_count % LEAF_BLOCKS as u64 != 0 {
            return Err(format!("block count must be a positive multiple of {LEAF_BLOCKS}"));
        }
        if sweep.chunk_steps == 0 || session_steps == 0 {
            return Err("round sizes must be positive".to_string());
        }
        let seed = random_seed();
        Ok(ServerSession {
            seed,
            block_count,
            session: RoundPlan {
                kind: StepKind::Session { reads: session_reads },
                steps: session_steps,
            },
            sweep,
            rounds_started: 0,
            plan: None,
            arena_root: Some(zero_arena_root(block_count)),
            final_state: initial_state(&seed),
            start_state: [0u8; STATE_BYTES],
            key: 0,
            pending: None,
            round_checks: None,
        })
    }

    pub fn seed(&self) -> Seed {
        self.seed
    }

    fn arena_leaves(&self) -> u64 {
        self.block_count / LEAF_BLOCKS as u64
    }

    fn open_block(&self, opening: &LeafOpening, addr: u64) -> Option<Block> {
        if opening.leaf != addr / LEAF_BLOCKS as u64 || opening.blocks.len() != LEAF_BLOCKS {
            return None;
        }
        Some(opening.blocks[(addr % LEAF_BLOCKS as u64) as usize])
    }

    fn plan_for_round(&self, round: u64) -> RoundPlan {
        let chunk = self.sweep.chunk_steps as u64;
        let chunks_per_pass = self.block_count.div_ceil(chunk);
        let sweep_round = |start: u64, refs: u32| RoundPlan {
            kind: StepKind::Sweep { refs, start },
            steps: chunk.min(self.block_count - start) as u32,
        };
        if round < chunks_per_pass {
            sweep_round(round * chunk, self.sweep.first_refs)
        } else if round < 2 * chunks_per_pass {
            sweep_round((round - chunks_per_pass) * chunk, self.sweep.second_refs)
        } else {
            self.session
        }
    }

    pub fn begin_round(&mut self, challenge: &Seed) -> Result<RoundPlan, String> {
        if self.pending.is_some() || self.round_checks.is_some() {
            return Err("previous round not finished".to_string());
        }
        let plan = self.plan_for_round(self.rounds_started);
        self.rounds_started += 1;
        self.plan = Some(plan);
        self.start_state = absorb_challenge(&self.final_state, challenge);
        self.key = round_key(challenge);
        Ok(plan)
    }

    pub fn accept_commitment(&mut self, commitment: Commitment, step_checks: usize, leaf_checks: usize) -> Checks {
        self.pending = Some(commitment);
        let steps = self.plan.map_or(1, |p| p.steps) as u64;
        let checks = Checks {
            steps: random_distinct(step_checks, steps, &[0, steps - 1])
                .into_iter()
                .map(|s| s as u32)
                .collect(),
            leaves: random_distinct(leaf_checks, self.arena_leaves(), &[]),
        };
        self.round_checks = Some(Checks {
            steps: checks.steps.clone(),
            leaves: checks.leaves.clone(),
        });
        checks
    }

    fn round_steps(&self) -> u32 {
        self.plan.map_or(1, |p| p.steps)
    }

    fn check_bracket(&self, bracket: &Bracket, target: EntryKey) -> Result<Option<EntryKey>, String> {
        let last = self.round_steps() - 1;
        match (&bracket.below, &bracket.above) {
            (Some(b), Some(a)) if b.position < last && a.position == b.position + 1 => {}
            (None, Some(a)) if a.position == 0 => {}
            (Some(b), None) if b.position == last => {}
            _ => return Err("bracket entries are not adjacent".to_string()),
        }
        if bracket.below.as_ref().is_some_and(|b| (b.addr, b.step) >= target) {
            return Err("bad lower bracket entry".to_string());
        }
        if bracket.above.as_ref().is_some_and(|a| (a.addr, a.step) < target) {
            return Err("bad upper bracket entry".to_string());
        }
        Ok(bracket.below.as_ref().map(|b| (b.addr, b.step)))
    }

    fn value_from(&self, prov: &Provenance, addr: u64, step: u32) -> Option<Block> {
        let below = self.check_bracket(&prov.bracket, (addr, step)).ok()?;
        match (below, &prov.source) {
            (Some((a, k)), Source::InRound(leaf)) if a == addr => {
                if leaf.index != k || leaf.w != addr {
                    return None;
                }
                Some(leaf.new)
            }
            (Some((a, _)), Source::Start(opening)) if a != addr => self.open_block(opening, addr),
            (None, Source::Start(opening)) => self.open_block(opening, addr),
            _ => None,
        }
    }

    fn verify_step(&self, proof: &StepProof, commitment: &Commitment) -> Result<(), String> {
        let j = proof.index;
        let mut state = match (&proof.before, j) {
            (None, 0) => self.start_state,
            (Some(before), j) if j > 0 && before.index == j - 1 => before.state_after,
            _ => return Err(format!("step {j}: bad previous state")),
        };
        let kind = self.plan.ok_or("no round plan")?.kind;
        if proof.reads.len() != kind.reads_at(j) as usize {
            return Err(format!("step {j}: wrong number of reads"));
        }
        let mut reads = proof.reads.iter();
        let result = plan_step_core(
            &kind,
            j,
            &mut state,
            self.block_count,
            self.key,
            |a| reads.next().and_then(|p| self.value_from(p, a, j)),
            |w| self.value_from(&proof.old, w, j),
        );
        let Some((w, _, new)) = result else {
            return Err(format!("step {j}: bad read or old value"));
        };
        let after = &proof.after;
        if after.index != j || after.w != w || after.new != new || after.state_after != state {
            return Err(format!("step {j}: recomputed step does not match commitment"));
        }
        if j + 1 == self.round_steps() && state != commitment.final_state {
            return Err("last step does not match final state".to_string());
        }
        let below = self.check_bracket(&proof.write_bracket, (w, j + 1))?;
        if below != Some((w, j)) {
            return Err(format!("step {j}: write missing from sorted log"));
        }
        let overwritten = proof.write_bracket.above.as_ref().is_some_and(|e| e.addr == w);
        if !overwritten {
            let opening = proof.final_leaf.as_ref().ok_or(format!("step {j}: final write not opened"))?;
            if self.open_block(opening, w) != Some(new) {
                return Err(format!("step {j}: last write not reflected in new arena root"));
            }
        }
        Ok(())
    }

    fn verify_leaf(&self, proof: &LeafProof) -> Result<(), String> {
        let leaf = proof.leaf;
        let first = leaf * LEAF_BLOCKS as u64;
        if proof.history.len() != LEAF_BLOCKS {
            return Err(format!("leaf {leaf}: wrong history length"));
        }
        for b in 0..LEAF_BLOCKS {
            let addr = first + b as u64;
            let old = self.open_block(&proof.old, addr).ok_or(format!("leaf {leaf}: bad old opening"))?;
            let new = self.open_block(&proof.new, addr).ok_or(format!("leaf {leaf}: bad new opening"))?;
            let history = &proof.history[b];
            match self.check_bracket(&history.bracket, (addr, self.round_steps()))? {
                Some((a, k)) if a == addr => match &history.writer {
                    Some(writer) if writer.index == k && writer.w == addr && writer.new == new => {}
                    _ => return Err(format!("leaf {leaf}: block {b} last writer invalid")),
                },
                _ => {
                    if old != new {
                        return Err(format!("leaf {leaf}: block {b} changed without a write"));
                    }
                }
            }
        }
        Ok(())
    }

    fn verify_memberships(&self, answer: &Answer, commitment: &Commitment) -> Result<(), String> {
        let claims = collect_claims(&answer.steps, &answer.leaves).ok_or("conflicting or malformed openings")?;
        let old_root = self.arena_root.as_ref().ok_or("no arena root")?;
        let steps = self.round_steps() as u64;
        let arena_leaves = self.arena_leaves();
        let proofs = &answer.proofs;
        if !multiproof_reaches_root(&commitment.transcript_root, steps, &claims.transcript, &proofs.transcript) {
            return Err("transcript openings not in commitment".to_string());
        }
        if !multiproof_reaches_root(&commitment.sorted_root, steps, &claims.sorted, &proofs.sorted) {
            return Err("sorted log openings not in commitment".to_string());
        }
        if !multiproof_reaches_root(old_root, arena_leaves, &claims.old_arena, &proofs.old_arena) {
            return Err("start openings not in previous arena root".to_string());
        }
        if !multiproof_reaches_root(&commitment.arena_root, arena_leaves, &claims.new_arena, &proofs.new_arena) {
            return Err("end openings not in new arena root".to_string());
        }
        Ok(())
    }

    pub fn verify(&mut self, answer: &Answer) -> Result<(), String> {
        let commitment = self.pending.take().ok_or("no commitment")?;
        let checks = self.round_checks.take().ok_or("no checks")?;
        if answer.steps.len() != checks.steps.len() || answer.leaves.len() != checks.leaves.len() {
            return Err("answer does not match checks".to_string());
        }
        self.verify_memberships(answer, &commitment)?;
        for (proof, &j) in answer.steps.iter().zip(&checks.steps) {
            if proof.index != j {
                return Err("answer for wrong step".to_string());
            }
            self.verify_step(proof, &commitment)?;
        }
        for (proof, &leaf) in answer.leaves.iter().zip(&checks.leaves) {
            if proof.leaf != leaf {
                return Err("answer for wrong leaf".to_string());
            }
            self.verify_leaf(proof)?;
        }
        self.arena_root = Some(commitment.arena_root);
        self.final_state = commitment.final_state;
        Ok(())
    }
}
