use std::collections::BTreeSet;

use crate::merkle::{
    ArenaLeaves, HashTree, Hash, LEAF_BLOCKS, Overlay, collect_multiproof, collect_window_proof, hash_leaf,
};
use crate::protocol::{
    Answer, Client, Commitment, LeafOpening, lines_to_node, RoundPlan, StepProof, TreeProofs, TreeSide, collect_claims, window_offset,
    write_window, written_before, written_leaves,
};
use crate::{Arena, Block, RoundKeys, STATE_BYTES, Seed, SessionId, SessionLabels, State, StepKind, read_session_labels, plan_step_core, state_after_write};

pub fn mini_absorb(state: &State, challenge: &Seed, mini: u64, prev_root: &Hash) -> State {
    let mut hasher = blake3::Hasher::new_keyed(challenge);
    hasher.update(b"pomt mini absorb");
    hasher.update(&mini.to_le_bytes());
    hasher.update(prev_root);
    hasher.update(state);
    let mut out = [0u8; STATE_BYTES];
    hasher.finalize_xof().fill(&mut out);
    out
}

pub fn mini_keys(challenge: &Seed, mini: u64, prev_root: &Hash) -> RoundKeys {
    let mut hasher = blake3::Hasher::new_keyed(challenge);
    hasher.update(b"pomt mini key");
    hasher.update(&mini.to_le_bytes());
    hasher.update(prev_root);
    let hash = hasher.finalize();
    let (words, _) = hash.as_bytes().as_chunks::<8>();
    [u64::from_le_bytes(words[0]), u64::from_le_bytes(words[1])]
}

pub fn tag_key(seed: &SessionId) -> Seed {
    blake3::derive_key("pomt tag key", seed)
}

/// Tag of a mini-round: binds the root of the subtree of all leaves the mini-round wrote.
pub fn tag_of_root(key: &Seed, mini: u64, root: &Hash) -> Hash {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(b"pomt mini root");
    hasher.update(&mini.to_le_bytes());
    hasher.update(root);
    *hasher.finalize().as_bytes()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HoldParams {
    pub block_count: u64,
    pub reads: u32,
    pub macro_steps: u32,
    pub mini_steps: u32,
}

impl HoldParams {
    pub fn validate(&self) -> Result<(), String> {
        let leaf = LEAF_BLOCKS as u64;
        if self.mini_steps == 0 || self.macro_steps < self.mini_steps || self.macro_steps % self.mini_steps != 0 {
            return Err("macro steps must be a positive multiple of mini steps".to_string());
        }
        if self.macro_steps as u64 % leaf != 0 || self.block_count % leaf != 0 {
            return Err("macro steps and block count must be leaf aligned".to_string());
        }
        if 2 * self.macro_steps as u64 > self.block_count {
            return Err("two consecutive macro windows must not overlap".to_string());
        }
        if self.block_count % self.macro_steps as u64 != 0 {
            return Err("block count must be a multiple of macro steps".to_string());
        }
        if self.minis_per_macro() > crate::wire::MAX_WINDOW_HASHES as u64 {
            return Err(format!("at most {} mini-rounds per macro-round fit in a message", crate::wire::MAX_WINDOW_HASHES));
        }
        let leaves = self.mini_steps as u64 / leaf;
        if self.mini_steps as u64 % leaf != 0 || !leaves.is_power_of_two() || self.block_count % self.mini_steps as u64 != 0 {
            return Err("mini-round must write a whole subtree: 4 x 2^k steps dividing the block count".to_string());
        }
        if self.reads == 0 || self.reads > crate::MAX_SESSION_READS {
            return Err(format!("session reads must be between 1 and {}", crate::MAX_SESSION_READS));
        }
        Ok(())
    }

    /// Depth of the subtree written by one mini-round.
    pub fn mini_depth(&self) -> usize {
        (self.mini_steps as u64 / LEAF_BLOCKS as u64).trailing_zeros() as usize
    }

    /// Index (at `mini_depth`) of the subtree written by mini-round `position` of macro-round `index`.
    pub fn mini_node(&self, index: u64, position: u64) -> u64 {
        let first = (self.macro_plan(index).kind.window_start() + position * self.mini_steps as u64) % self.block_count;
        first / self.mini_steps as u64
    }

    pub fn minis_per_macro(&self) -> u64 {
        (self.macro_steps / self.mini_steps) as u64
    }

    pub fn macro_plan(&self, index: u64) -> RoundPlan {
        RoundPlan {
            kind: StepKind::Session {
                reads: self.reads,
                start: (index * self.macro_steps as u64) % self.block_count,
            },
            steps: self.macro_steps,
        }
    }
}

struct MacroWork {
    index: u64,
    plan: RoundPlan,
    first_mini: u64,
    start_state: State,
    start_root: Hash,
    challenges: Vec<Seed>,
    keys: Vec<RoundKeys>,
    mini_roots: Vec<Hash>,
    old_blocks: Vec<Block>,
    overlay: Option<Overlay>,
    feed: Option<crate::feed::HashFeed>,
}

pub struct HoldClient {
    params: HoldParams,
    tag_key: Seed,
    labels: SessionLabels,
    arena: Arena,
    tree: HashTree,
    state: State,
    last_root: Hash,
    next_mini: u64,
    current: Option<MacroWork>,
    committed: Option<MacroWork>,
    sink: Option<crate::feed::HashSink>,
    pub last_feed: crate::feed::FeedStats,
}

impl HoldClient {
    pub fn from_fill(client: Client, seed: &SessionId, params: HoldParams) -> Result<HoldClient, String> {
        params.validate()?;
        let (arena, tree, state, sink) = client.into_parts_with_sink();
        if arena.block_count() != params.block_count {
            return Err("hold parameters do not match the arena".to_string());
        }
        Ok(HoldClient {
            params,
            tag_key: tag_key(seed),
            labels: read_session_labels(seed),
            last_root: tree.root(),
            arena,
            tree,
            state,
            next_mini: 0,
            current: None,
            committed: None,
            sink,
            last_feed: Default::default(),
        })
    }

    pub fn params(&self) -> HoldParams {
        self.params
    }

    pub fn next_mini(&self) -> u64 {
        self.next_mini
    }

    pub fn memory_bytes(&self) -> usize {
        let work = |w: &Option<MacroWork>| {
            w.as_ref().map_or(0, |w| w.old_blocks.capacity() * std::mem::size_of::<Block>() + w.overlay.as_ref().map_or(0, |o| o.bytes()))
        };
        self.arena.bytes() + self.tree.bytes() + work(&self.current) + work(&self.committed)
    }

    pub fn hashes_pending(&self) -> bool {
        self.current.as_ref().and_then(|w| w.feed.as_ref()).is_some_and(|f| f.pending())
    }

    pub fn deliver_roots(&mut self, epoch: u32, first_group: u64, roots: &[Hash]) -> bool {
        let (tree, arena) = (&self.tree, &self.arena);
        let recompute = |g: u64| crate::merkle::subtree_root(tree.leaf_count(), tree.base(), g, &ArenaLeaves(arena));
        self.current.as_mut().and_then(|w| w.feed.as_mut()).is_some_and(|f| f.deliver(epoch, first_group, roots, recompute))
    }

    pub fn hasher_failed(&self) -> bool {
        self.current.as_ref().and_then(|w| w.feed.as_ref()).is_some_and(|f| f.poisoned())
    }

    pub fn drop_sink(&mut self) {
        self.sink = None;
    }

    pub fn awaiting_answer(&self) -> Option<u64> {
        self.committed.as_ref().map(|w| w.index)
    }

    pub fn macro_complete(&self) -> bool {
        self.current.as_ref().is_some_and(|w| w.old_blocks.len() == self.params.macro_steps as usize)
    }

    pub fn run_mini(&mut self, challenge: &Seed) -> Result<(u64, Hash), String> {
        let params = self.params;
        let per = params.minis_per_macro();
        let mini = self.next_mini;
        let position = mini % per;
        if position == 0 {
            if self.current.is_some() {
                return Err("previous macro-round not committed".to_string());
            }
            let index = mini / per;
            self.current = Some(MacroWork {
                index,
                plan: params.macro_plan(index),
                first_mini: mini,
                start_state: self.state,
                start_root: self.last_root,
                challenges: Vec::with_capacity(per as usize),
                keys: Vec::with_capacity(per as usize),
                mini_roots: Vec::with_capacity(per as usize),
                old_blocks: Vec::with_capacity(params.macro_steps as usize),
                overlay: None,
                feed: self
                    .sink
                    .map(|sink| crate::feed::HashFeed::new(&write_window(&params.macro_plan(index), params.block_count), self.tree.base(), sink)),
            });
        }
        let work = self.current.as_mut().ok_or("no macro-round in progress")?;
        let keys = mini_keys(challenge, mini, &self.last_root);
        work.challenges.push(*challenge);
        work.keys.push(keys);
        let mut state = mini_absorb(&self.state, challenge, mini, &self.last_root);
        let block_count = params.block_count;
        let first = position as u32 * params.mini_steps;
        for j in first..first + params.mini_steps {
            let arena = &self.arena;
            let written = plan_step_core(
                &work.plan.kind,
                j,
                &mut state,
                block_count,
                keys,
                &self.labels,
                |a, len| Some(&arena.blocks()[a as usize..a as usize + len]),
                |w, len| Some(lines_to_node(&arena.blocks()[w as usize..w as usize + len])),
            )
            .ok_or("step failed")?;
            for (k, line) in written.new_lines().iter().enumerate() {
                self.arena.set_block(written.addr + k as u64, *line);
            }
            work.old_blocks.extend_from_slice(written.old_lines());
            if (j + 1) % (4 * crate::protocol::FEED_PUMP_STEPS) == 0 {
                if let Some(feed) = work.feed.as_mut() {
                    feed.pump(work.old_blocks.len() as u64, self.arena.as_bytes());
                }
            }
        }
        self.state = state;
        if let Some(feed) = work.feed.as_mut() {
            feed.pump(work.old_blocks.len() as u64, self.arena.as_bytes());
        }
        let node = params.mini_node(work.index, position);
        let root = crate::merkle::subtree_root(self.tree.leaf_count(), params.mini_depth(), node, &ArenaLeaves(&self.arena));
        work.mini_roots.push(root);
        self.last_root = root;
        let tag = tag_of_root(&self.tag_key, mini, &root);
        self.next_mini += 1;
        Ok((mini, tag))
    }

    pub fn commit(&mut self) -> Result<(u64, Commitment), String> {
        if !self.macro_complete() {
            return Err("macro-round not finished".to_string());
        }
        if self.committed.is_some() {
            return Err("previous macro-round not answered".to_string());
        }
        let mut work = self.current.take().unwrap();
        let feed = work.feed.take();
        let overlay = self.tree.compute_overlay_with(
            written_leaves(&work.plan, self.params.block_count),
            ArenaLeaves(&self.arena),
            |g| feed.as_ref().and_then(|f| f.root(g)),
        );
        self.last_feed = feed.map(|f| f.stats).unwrap_or_default();
        let commitment = Commitment {
            final_state: self.state,
            arena_root: self.tree.overlay_root(&overlay),
        };
        work.overlay = Some(overlay);
        let index = work.index;
        self.committed = Some(work);
        Ok((index, commitment))
    }

    pub fn answer(&mut self, index: u64, steps: &[u32]) -> Result<Answer, String> {
        let committed = self.committed.as_ref().ok_or("nothing to answer")?;
        if committed.index != index {
            return Err("checks for another macro-round".to_string());
        }
        if steps.iter().any(|&j| j >= self.params.macro_steps) {
            return Err("check out of range".to_string());
        }
        let block_count = self.params.block_count;
        let mini_steps = self.params.mini_steps;
        let arena = &self.arena;
        let current = self.current.as_ref();
        let after = |addr: u64| -> &Block {
            if let Some(work) = current {
                let offset = window_offset(addr, &work.plan, block_count) as usize;
                if offset < work.old_blocks.len() {
                    return &work.old_blocks[offset];
                }
            }
            &arena.blocks()[addr as usize]
        };
        let before = |addr: u64| -> &Block {
            let offset = window_offset(addr, &committed.plan, block_count) as usize;
            if offset < committed.old_blocks.len() { &committed.old_blocks[offset] } else { after(addr) }
        };
        let at = |addr: u64, j: u32| -> &Block {
            if written_before(addr, j, &committed.plan, block_count) { after(addr) } else { before(addr) }
        };
        let leaf_with = |value: &dyn Fn(u64) -> Block, leaf: u64| -> Vec<Block> {
            (0..LEAF_BLOCKS as u64).map(|b| value(leaf * LEAF_BLOCKS as u64 + b)).collect()
        };
        let after_leaf = |leaf: u64| leaf_with(&|a| *after(a), leaf);
        let before_leaf = |leaf: u64| leaf_with(&|a| *before(a), leaf);
        let opening = |side: TreeSide, addr: u64| {
            let leaf = addr / LEAF_BLOCKS as u64;
            LeafOpening {
                side,
                leaf,
                blocks: match side {
                    TreeSide::New => after_leaf(leaf),
                    TreeSide::Old => before_leaf(leaf),
                },
            }
        };
        let mut proofs = Vec::with_capacity(steps.len());
        for &j in steps {
            let w = committed.plan.kind.write_position(j, block_count);
            let position = (j / mini_steps) as usize;
            let mini = committed.first_mini + position as u64;
            let previous = if j == 0 { None } else { Some(committed.plan.kind.write_position(j - 1, block_count)) };
            let mut state = match previous {
                None => committed.start_state,
                Some(p) => state_after_write(after(p)),
            };
            if j % mini_steps == 0 {
                let prev_root = if position == 0 { &committed.start_root } else { &committed.mini_roots[position - 1] };
                state = mini_absorb(&state, &committed.challenges[position], mini, prev_root);
            }
            let mut addrs = Vec::with_capacity(committed.plan.kind.reads_at(j) as usize);
            plan_step_core(
                &committed.plan.kind,
                j,
                &mut state,
                block_count,
                committed.keys[position],
                &self.labels,
                |a, _| {
                    addrs.push(a);
                    Some(std::slice::from_ref(at(a, j)))
                },
                |w, _| Some(lines_to_node(std::slice::from_ref(at(w, j)))),
            );
            proofs.push(StepProof {
                index: j,
                before: previous.map(|p| opening(TreeSide::New, p)),
                reads: addrs
                    .iter()
                    .map(|&a| opening(if written_before(a, j, &committed.plan, block_count) { TreeSide::New } else { TreeSide::Old }, a))
                    .collect(),
                old: opening(TreeSide::Old, w),
                after: opening(TreeSide::New, w),
            });
        }
        let claims = collect_claims(&proofs).ok_or("inconsistent openings")?;
        let overlay = committed.overlay.as_ref().ok_or("macro-round not committed")?;
        let tree = &self.tree;
        let leaves = tree.leaf_count();
        let old_hash = |leaf: u64| hash_leaf(leaf, &before_leaf(leaf));
        let new_hash = |leaf: u64| hash_leaf(leaf, &after_leaf(leaf));
        let old_node = |d: usize, i: u64| tree.node_rebuilding(d, i, &old_hash);
        let new_node = |d: usize, i: u64| tree.node_after_overlay(overlay, d, i, &new_hash);
        let tree_proofs = TreeProofs {
            old_arena: collect_multiproof(leaves, &claims.old_arena.keys().copied().collect::<BTreeSet<u64>>(), old_node),
            new_arena: collect_multiproof(leaves, &claims.new_arena.keys().copied().collect::<BTreeSet<u64>>(), new_node),
        };
        let mut window = collect_window_proof(&write_window(&committed.plan, block_count), old_node, new_node, before_leaf, after_leaf);
        window.minis = committed.mini_roots.clone();
        let answer = Answer {
            steps: proofs,
            window,
            proofs: tree_proofs,
        };
        let mut committed = self.committed.take().unwrap();
        self.tree.apply_overlay(committed.overlay.take().unwrap());
        Ok(answer)
    }
}
