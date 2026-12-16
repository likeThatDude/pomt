#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashSet;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, OnceLock};

#[cfg(not(target_arch = "wasm32"))]
use crate::merkle::{multiproof_reaches_root, window_roots};
use crate::merkle::{
    ArenaLeaves, BlockWindow, HashTree, Hash, LEAF_BLOCKS, LEAF_BYTES, Overlay, WindowProof, build_arena_tree_pruned,
    build_empty_arena_tree, collect_multiproof, collect_window_proof, hash_leaf, leaf_blocks,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::{MAX_SESSION_READS, MAX_SWEEP_REFS};
use crate::{Arena, Block, NODE_LINES, Node, STATE_BYTES, Seed, State, StepKind, SessionLabels, absorb_challenge, derive_session_labels, plan_step_core, round_key};

const ARENA_TREE_BASE: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeSide {
    Old,
    New,
}

#[derive(Clone)]
pub struct LeafOpening {
    pub side: TreeSide,
    pub leaf: u64,
    pub blocks: Vec<Block>,
}

pub struct StepProof {
    pub index: u32,
    pub before: Option<LeafOpening>,
    pub reads: Vec<LeafOpening>,
    pub old: LeafOpening,
    pub after: LeafOpening,
}

#[derive(Clone, Copy)]
pub struct Commitment {
    pub final_state: State,
    pub arena_root: Hash,
}

pub struct Checks {
    pub steps: Vec<u32>,
}

#[derive(Default)]
pub struct TreeProofs {
    pub old_arena: Vec<Hash>,
    pub new_arena: Vec<Hash>,
}

pub struct Answer {
    pub steps: Vec<StepProof>,
    pub window: WindowProof,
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

#[derive(Default)]
pub struct Claims {
    pub old_arena: BTreeMap<u64, Hash>,
    pub new_arena: BTreeMap<u64, Hash>,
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

pub fn window_offset(addr: u64, plan: &RoundPlan, block_count: u64) -> u64 {
    (addr + block_count - plan.kind.window_start() % block_count) % block_count
}

pub fn written_before(addr: u64, step: u32, plan: &RoundPlan, block_count: u64) -> bool {
    window_offset(addr, plan, block_count) < step as u64 * plan.kind.lines()
}

pub fn window_blocks(plan: &RoundPlan) -> u64 {
    plan.steps as u64 * plan.kind.lines()
}

pub fn lines_to_node(lines: &[Block]) -> Node {
    let mut node = [[0u8; crate::BLOCK_BYTES]; NODE_LINES];
    node[..lines.len()].copy_from_slice(lines);
    node
}

pub fn write_window(plan: &RoundPlan, block_count: u64) -> BlockWindow {
    BlockWindow {
        start: plan.kind.window_start() % block_count,
        len: window_blocks(plan),
        block_count,
    }
}

pub fn written_leaves(plan: &RoundPlan, block_count: u64) -> Vec<u64> {
    let leaf = LEAF_BLOCKS as u64;
    let start = plan.kind.window_start() % block_count;
    let stop = start + window_blocks(plan).min(block_count);
    if stop <= block_count {
        (start / leaf..stop.div_ceil(leaf)).collect()
    } else {
        (0..(stop - block_count).div_ceil(leaf)).chain(start / leaf..block_count.div_ceil(leaf)).collect()
    }
}

fn add_claim(map: &mut BTreeMap<u64, Hash>, index: u64, hash: Hash) -> bool {
    match map.insert(index, hash) {
        Some(previous) => previous == hash,
        None => true,
    }
}

fn claim_opening(claims: &mut Claims, opening: &LeafOpening) -> bool {
    if opening.blocks.len() != LEAF_BLOCKS || opening.leaf >= crate::merkle::MAX_LEAF_INDEX {
        return false;
    }
    let hash = hash_leaf(opening.leaf, &opening.blocks);
    match opening.side {
        TreeSide::Old => add_claim(&mut claims.old_arena, opening.leaf, hash),
        TreeSide::New => add_claim(&mut claims.new_arena, opening.leaf, hash),
    }
}

pub fn collect_claims(steps: &[StepProof]) -> Option<Claims> {
    let mut claims = Claims::default();
    for proof in steps {
        let ok = proof.before.as_ref().is_none_or(|o| claim_opening(&mut claims, o))
            && proof.reads.iter().all(|o| claim_opening(&mut claims, o))
            && claim_opening(&mut claims, &proof.old)
            && claim_opening(&mut claims, &proof.after);
        if !ok {
            return None;
        }
    }
    Some(claims)
}

fn claimed_indices(map: &BTreeMap<u64, Hash>) -> BTreeSet<u64> {
    map.keys().copied().collect()
}

fn opening_bytes(_opening: &LeafOpening) -> usize {
    1 + 8 + LEAF_BYTES
}

impl Answer {
    pub fn wire_bytes(&self) -> usize {
        let steps: usize = self
            .steps
            .iter()
            .map(|p| {
                4 + p.before.as_ref().map_or(1, |o| 1 + opening_bytes(o))
                    + p.reads.iter().map(opening_bytes).sum::<usize>()
                    + opening_bytes(&p.old)
                    + opening_bytes(&p.after)
            })
            .sum();
        let window = &self.window;
        let window_hashes = window.untouched.len() + window.old_rewritten.len() + window.new_rewritten.len();
        let window_bytes = 32 * window_hashes + LEAF_BYTES * (window.old_edges.len() + window.new_edges.len());
        steps + window_bytes + 32 * (self.proofs.old_arena.len() + self.proofs.new_arena.len())
    }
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
    plan: RoundPlan,
    start_state: State,
    key: u64,
    labels: SessionLabels,
    old_blocks: Vec<Block>,
    overlay: Option<Overlay>,
    sink: Option<crate::feed::HashSink>,
    feed: Option<crate::feed::HashFeed>,
    pub last_feed: crate::feed::FeedStats,
}

pub const FEED_PUMP_STEPS: u32 = 256;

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
            plan: RoundPlan {
                kind: StepKind::Session { reads: 0, start: 0 },
                steps: 0,
            },
            start_state: [0u8; STATE_BYTES],
            key: 0,
            labels: derive_session_labels(seed),
            old_blocks: Vec::new(),
            overlay: None,
            sink: None,
            feed: None,
            last_feed: Default::default(),
        }
    }

    pub fn set_sink(&mut self, sink: Option<crate::feed::HashSink>) {
        self.sink = sink;
    }

    pub fn sink(&self) -> Option<crate::feed::HashSink> {
        self.sink
    }

    pub fn hashes_pending(&self) -> bool {
        self.feed.as_ref().is_some_and(|f| f.pending())
    }

    pub fn deliver_roots(&mut self, epoch: u32, first_group: u64, roots: &[Hash]) -> bool {
        let (tree, arena) = (&self.tree, &self.arena);
        let recompute = |g: u64| crate::merkle::subtree_root(tree.leaf_count(), tree.base(), g, &ArenaLeaves(arena));
        self.feed.as_mut().is_some_and(|f| f.deliver(epoch, first_group, roots, recompute))
    }

    pub fn hasher_failed(&self) -> bool {
        self.feed.as_ref().is_some_and(|f| f.poisoned())
    }

    pub fn arena_root(&self) -> Hash {
        self.tree.root()
    }

    pub fn into_parts_with_sink(self) -> (Arena, HashTree, State, Option<crate::feed::HashSink>) {
        (self.arena, self.tree, self.state, self.sink)
    }

    pub fn into_parts(self) -> (Arena, HashTree, State) {
        (self.arena, self.tree, self.state)
    }

    pub fn memory_bytes(&self) -> usize {
        self.arena.bytes()
            + self.tree.bytes()
            + self.old_blocks.capacity() * std::mem::size_of::<Block>()
            + self.overlay.as_ref().map_or(0, |o| o.bytes())
    }

    fn block_count(&self) -> u64 {
        self.arena.block_count()
    }

    pub fn run_round(&mut self, plan: &RoundPlan, challenge: &Seed) {
        self.plan = *plan;
        self.start_state = absorb_challenge(&self.state, challenge);
        self.key = round_key(challenge);
        self.old_blocks.clear();
        self.old_blocks.reserve(window_blocks(plan) as usize);
        let block_count = self.block_count();
        self.feed = self.sink.map(|sink| crate::feed::HashFeed::new(&write_window(plan, block_count), self.tree.base(), sink));
        let mut state = self.start_state;
        for j in 0..plan.steps {
            let arena = &self.arena;
            let written = plan_step_core(
                &plan.kind,
                j,
                &mut state,
                block_count,
                self.key,
                &self.labels,
                |a, len| Some(&arena.blocks()[a as usize..a as usize + len]),
                |w, len| Some(lines_to_node(&arena.blocks()[w as usize..w as usize + len])),
            )
            .unwrap();
            for (k, line) in written.new_lines().iter().enumerate() {
                self.arena.set_block(written.addr + k as u64, *line);
            }
            self.old_blocks.extend_from_slice(written.old_lines());
            if (j + 1) % FEED_PUMP_STEPS == 0 || j + 1 == plan.steps {
                if let Some(feed) = self.feed.as_mut() {
                    feed.pump(self.old_blocks.len() as u64, self.arena.as_bytes());
                }
            }
        }
        self.state = state;
    }

    pub fn commit(&mut self) -> Commitment {
        let dirty = written_leaves(&self.plan, self.block_count());
        let feed = self.feed.take();
        let overlay = self.tree.compute_overlay_with(dirty, ArenaLeaves(&self.arena), |g| feed.as_ref().and_then(|f| f.root(g)));
        self.last_feed = feed.map(|f| f.stats).unwrap_or_default();
        let commitment = Commitment {
            final_state: self.state,
            arena_root: self.tree.overlay_root(&overlay),
        };
        self.overlay = Some(overlay);
        commitment
    }

    fn start_lines(&self, addr: u64, len: usize) -> &[Block] {
        let offset = window_offset(addr, &self.plan, self.block_count()) as usize;
        if offset < self.old_blocks.len() {
            &self.old_blocks[offset..offset + len]
        } else {
            &self.arena.blocks()[addr as usize..addr as usize + len]
        }
    }

    fn start_value(&self, addr: u64) -> &Block {
        &self.start_lines(addr, 1)[0]
    }

    fn lines_at(&self, addr: u64, len: usize, step: u32) -> &[Block] {
        if written_before(addr, step, &self.plan, self.block_count()) {
            &self.arena.blocks()[addr as usize..addr as usize + len]
        } else {
            self.start_lines(addr, len)
        }
    }

    fn old_opening(&self, leaf: u64) -> LeafOpening {
        LeafOpening {
            side: TreeSide::Old,
            leaf,
            blocks: (0..LEAF_BLOCKS as u64).map(|b| *self.start_value(leaf * LEAF_BLOCKS as u64 + b)).collect(),
        }
    }

    fn new_opening(&self, leaf: u64) -> LeafOpening {
        LeafOpening {
            side: TreeSide::New,
            leaf,
            blocks: leaf_blocks(&self.arena, leaf).to_vec(),
        }
    }

    fn opening_at(&self, addr: u64, step: u32) -> LeafOpening {
        let leaf = addr / LEAF_BLOCKS as u64;
        if written_before(addr, step, &self.plan, self.block_count()) {
            self.new_opening(leaf)
        } else {
            self.old_opening(leaf)
        }
    }

    fn prove_step(&self, j: u32) -> StepProof {
        let block_count = self.block_count();
        let w = self.plan.kind.write_position(j, block_count);
        let lines = self.plan.kind.lines() as usize;
        let previous = if j == 0 { None } else { Some(self.plan.kind.write_position(j - 1, block_count)) };
        let mut state = match previous {
            None => self.start_state,
            Some(p) => self.plan.kind.state_after(&self.arena.blocks()[p as usize..p as usize + lines], &self.labels).unwrap(),
        };
        let mut addrs = Vec::with_capacity(self.plan.kind.reads_at(j) as usize);
        plan_step_core(
            &self.plan.kind,
            j,
            &mut state,
            block_count,
            self.key,
            &self.labels,
            |a, len| {
                addrs.push(a);
                Some(self.lines_at(a, len, j))
            },
            |w, len| Some(lines_to_node(self.lines_at(w, len, j))),
        );
        StepProof {
            index: j,
            before: previous.map(|p| self.new_opening(p / LEAF_BLOCKS as u64)),
            reads: addrs.iter().map(|&a| self.opening_at(a, j)).collect(),
            old: self.old_opening(w / LEAF_BLOCKS as u64),
            after: self.new_opening(w / LEAF_BLOCKS as u64),
        }
    }

    pub fn answer(&mut self, checks: &Checks) -> Answer {
        let steps: Vec<StepProof> = checks.steps.iter().map(|&j| self.prove_step(j)).collect();
        let claims = collect_claims(&steps).expect("honest answer has consistent claims");
        let overlay = self.overlay.as_ref().unwrap();
        let arena_leaves = self.tree.leaf_count();
        let old_node = |d, i| self.tree.node_rebuilding(d, i, &|leaf| hash_leaf(leaf, &self.old_opening(leaf).blocks));
        let new_node = |d, i| self.tree.node_after_overlay(overlay, d, i, &|leaf| hash_leaf(leaf, leaf_blocks(&self.arena, leaf)));
        let proofs = TreeProofs {
            old_arena: collect_multiproof(arena_leaves, &claimed_indices(&claims.old_arena), old_node),
            new_arena: collect_multiproof(arena_leaves, &claimed_indices(&claims.new_arena), new_node),
        };
        let window = collect_window_proof(
            &write_window(&self.plan, self.block_count()),
            old_node,
            new_node,
            |leaf| self.old_opening(leaf).blocks,
            |leaf| leaf_blocks(&self.arena, leaf).to_vec(),
        );
        let answer = Answer { steps, window, proofs };
        self.tree.apply_overlay(self.overlay.take().unwrap());
        answer
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub struct ServerSession {
    seed: Seed,
    block_count: u64,
    session_reads: u32,
    session_steps: u32,
    sweep: SweepPlan,
    rounds_started: u64,
    plan: Option<RoundPlan>,
    arena_root: Option<Hash>,
    final_state: State,
    start_state: State,
    key: u64,
    labels: SessionLabels,
    pending: Option<Commitment>,
    round_checks: Option<Checks>,
    failed: bool,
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
        if block_count > 1u64 << 32 {
            return Err("block count may not exceed 2^32".to_string());
        }
        if sweep.chunk_steps == 0 || session_steps == 0 {
            return Err("round sizes must be positive".to_string());
        }
        if session_steps as u64 > block_count || sweep.chunk_steps as u64 > block_count / NODE_LINES as u64 {
            return Err("a round may not write more blocks than the arena holds".to_string());
        }
        if session_reads == 0 || session_reads > MAX_SESSION_READS {
            return Err(format!("session reads must be between 1 and {MAX_SESSION_READS}"));
        }
        if sweep.first_refs == 0 || sweep.first_refs > MAX_SWEEP_REFS || sweep.second_refs == 0 || sweep.second_refs > MAX_SWEEP_REFS {
            return Err(format!("sweep refs must be between 1 and {MAX_SWEEP_REFS}"));
        }
        let seed = random_seed();
        Ok(ServerSession {
            seed,
            block_count,
            session_reads,
            session_steps,
            sweep,
            rounds_started: 0,
            plan: None,
            arena_root: Some(zero_arena_root(block_count)),
            final_state: initial_state(&seed),
            start_state: [0u8; STATE_BYTES],
            key: 0,
            labels: derive_session_labels(&seed),
            pending: None,
            round_checks: None,
            failed: false,
        })
    }

    pub fn seed(&self) -> Seed {
        self.seed
    }

    pub fn verified_state(&self) -> Option<(Hash, State)> {
        if self.failed || self.pending.is_some() || self.round_checks.is_some() {
            return None;
        }
        Some((self.arena_root?, self.final_state))
    }

    fn arena_leaves(&self) -> u64 {
        self.block_count / LEAF_BLOCKS as u64
    }

    fn plan_for_round(&self, round: u64) -> RoundPlan {
        let chunk = self.sweep.chunk_steps as u64;
        let nodes = self.block_count / NODE_LINES as u64;
        let chunks_per_pass = nodes.div_ceil(chunk);
        let sweep_round = |start: u64, refs: u32| RoundPlan {
            kind: StepKind::Sweep { refs, start },
            steps: chunk.min(nodes - start) as u32,
        };
        if round < chunks_per_pass {
            sweep_round(round * chunk, self.sweep.first_refs)
        } else if round < 2 * chunks_per_pass {
            sweep_round((round - chunks_per_pass) * chunk, self.sweep.second_refs)
        } else {
            let session_round = round - 2 * chunks_per_pass;
            RoundPlan {
                kind: StepKind::Session {
                    reads: self.session_reads,
                    start: (session_round * self.session_steps as u64) % self.block_count,
                },
                steps: self.session_steps,
            }
        }
    }

    pub fn next_plan(&self) -> RoundPlan {
        self.plan_for_round(self.rounds_started)
    }

    pub fn begin_round(&mut self, challenge: &Seed) -> Result<RoundPlan, String> {
        if self.failed {
            return Err("session failed".to_string());
        }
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

    pub fn accept_commitment(&mut self, commitment: Commitment, step_checks: usize) -> Checks {
        let Some(plan) = self.plan.filter(|_| !self.failed) else {
            return Checks { steps: Vec::new() };
        };
        if self.pending.is_some() || self.round_checks.is_some() {
            self.failed = true;
            return Checks { steps: Vec::new() };
        }
        self.pending = Some(commitment);
        let steps = plan.steps as u64;
        let checks = Checks {
            steps: random_distinct(step_checks, steps, &[0, steps - 1])
                .into_iter()
                .map(|s| s as u32)
                .collect(),
        };
        self.round_checks = Some(Checks { steps: checks.steps.clone() });
        checks
    }

    fn open_lines(opening: &LeafOpening, side: TreeSide, addr: u64, len: usize) -> Option<&[Block]> {
        let first = (addr % LEAF_BLOCKS as u64) as usize;
        if opening.side != side
            || opening.leaf != addr / LEAF_BLOCKS as u64
            || opening.blocks.len() != LEAF_BLOCKS
            || len == 0
            || first + len > LEAF_BLOCKS
        {
            return None;
        }
        Some(&opening.blocks[first..first + len])
    }

    fn verify_step(&self, plan: &RoundPlan, proof: &StepProof, commitment: &Commitment) -> Result<(), String> {
        let j = proof.index;
        let n = self.block_count;
        let w = plan.kind.write_position(j, n);
        let lines = plan.kind.lines() as usize;
        let mut state = match (&proof.before, j) {
            (None, 0) => self.start_state,
            (Some(before), j) if j > 0 => {
                let previous = plan.kind.write_position(j - 1, n);
                let written = Self::open_lines(before, TreeSide::New, previous, lines).ok_or(format!("step {j}: bad previous block"))?;
                plan.kind.state_after(written, &self.labels).ok_or(format!("step {j}: bad previous block"))?
            }
            _ => return Err(format!("step {j}: bad previous state")),
        };
        if proof.reads.len() != plan.kind.reads_at(j) as usize {
            return Err(format!("step {j}: wrong number of reads"));
        }
        let mut reads = proof.reads.iter();
        let side_for = |addr: u64| if written_before(addr, j, plan, n) { TreeSide::New } else { TreeSide::Old };
        let result = plan_step_core(
            &plan.kind,
            j,
            &mut state,
            n,
            self.key,
            &self.labels,
            |a, len| reads.next().and_then(|o| Self::open_lines(o, side_for(a), a, len)),
            |addr, len| Self::open_lines(&proof.old, TreeSide::Old, addr, len).map(lines_to_node),
        );
        let Some(written) = result else {
            return Err(format!("step {j}: bad read or old value"));
        };
        if written.addr != w || Self::open_lines(&proof.after, TreeSide::New, w, written.len) != Some(written.new_lines()) {
            return Err(format!("step {j}: written block not in new arena root"));
        }
        if j + 1 == plan.steps && state != commitment.final_state {
            return Err("last step does not match final state".to_string());
        }
        Ok(())
    }

    fn verify_window(&self, plan: &RoundPlan, answer: &Answer, commitment: &Commitment) -> Result<(), String> {
        let old_root = self.arena_root.as_ref().ok_or("no arena root")?;
        let (rebuilt_old, rebuilt_new) =
            window_roots(&write_window(plan, self.block_count), &answer.window).ok_or("malformed write window proof")?;
        if rebuilt_old != *old_root {
            return Err("write window proof does not match previous arena root".to_string());
        }
        if rebuilt_new != commitment.arena_root {
            return Err("arena changed outside the write window".to_string());
        }
        Ok(())
    }

    fn verify_memberships(&self, answer: &Answer, commitment: &Commitment) -> Result<(), String> {
        let claims = collect_claims(&answer.steps).ok_or("conflicting or malformed openings")?;
        let old_root = self.arena_root.as_ref().ok_or("no arena root")?;
        let leaves = self.arena_leaves();
        if !multiproof_reaches_root(old_root, leaves, &claims.old_arena, &answer.proofs.old_arena) {
            return Err("old openings not in previous arena root".to_string());
        }
        if !multiproof_reaches_root(&commitment.arena_root, leaves, &claims.new_arena, &answer.proofs.new_arena) {
            return Err("new openings not in new arena root".to_string());
        }
        Ok(())
    }

    pub fn verify(&mut self, answer: &Answer) -> Result<(), String> {
        if self.failed {
            return Err("session failed".to_string());
        }
        let verdict = self.verify_round(answer);
        if verdict.is_err() {
            self.failed = true;
        }
        verdict
    }

    fn verify_round(&mut self, answer: &Answer) -> Result<(), String> {
        let (plan, pending, round_checks) = (self.plan.take(), self.pending.take(), self.round_checks.take());
        let commitment = pending.ok_or("no commitment")?;
        let checks = round_checks.ok_or("no checks")?;
        let plan = plan.ok_or("no round plan")?;
        if answer.steps.len() != checks.steps.len() {
            return Err("answer does not match checks".to_string());
        }
        if !answer.window.minis.is_empty() {
            return Err("fill answer must not carry mini-round roots".to_string());
        }
        self.verify_window(&plan, answer, &commitment)?;
        self.verify_memberships(answer, &commitment)?;
        for (proof, &j) in answer.steps.iter().zip(&checks.steps) {
            if proof.index != j {
                return Err("answer for wrong step".to_string());
            }
            self.verify_step(&plan, proof, &commitment)?;
        }
        self.arena_root = Some(commitment.arena_root);
        self.final_state = commitment.final_state;
        Ok(())
    }
}
