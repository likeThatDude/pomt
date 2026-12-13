use std::collections::{BTreeMap, BTreeSet};

use crate::parallel::*;

use crate::{Arena, BLOCK_BYTES, Block};

pub type Hash = [u8; 32];

pub const LEAF_BLOCKS: usize = 4;

fn zero_leaf_hash() -> Hash {
    *blake3::hash(b"new-pow empty leaf v1").as_bytes()
}

pub const LEAF_KEY: [u8; 32] = *b"pomt v4 arena leaf key, 256 B...";
pub const MAX_LEAF_INDEX: u64 = 1 << 32;
const BLAKE3_CHUNK_LEN: u64 = 1024;

pub fn hash_leaf(index: u64, blocks: &[Block]) -> Hash {
    if is_zero_leaf(blocks) {
        return zero_leaf_hash();
    }
    use blake3::hazmat::HasherExt;
    let mut hasher = blake3::Hasher::new_keyed(&LEAF_KEY);
    hasher.set_input_offset((index % MAX_LEAF_INDEX) * BLAKE3_CHUNK_LEN);
    for block in blocks.iter().take(LEAF_BLOCKS) {
        hasher.update(block);
    }
    hasher.finalize_non_root()
}

fn is_zero_leaf(blocks: &[Block]) -> bool {
    blocks.iter().all(|b| b.iter().all(|&x| x == 0))
}

pub fn hash_leaves_x4(indices: [u64; 4], blocks: [&[Block]; 4], out: &mut [Hash; 4]) {
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    if blocks.iter().all(|b| b.len() == LEAF_BLOCKS) {
        crate::blake3x4::leaves(&LEAF_KEY, indices.map(|i| i % MAX_LEAF_INDEX), blocks.map(|b| b.as_flattened().try_into().unwrap()), out);
        for (hash, leaf) in out.iter_mut().zip(blocks) {
            if is_zero_leaf(leaf) {
                *hash = zero_leaf_hash();
            }
        }
        return;
    }
    for k in 0..4 {
        out[k] = hash_leaf(indices[k], blocks[k]);
    }
}

const NODE_KEY: [u8; 32] = *b"new-pow merkle node key, v1.....";

pub fn hash_node(left: &Hash, right: &Hash) -> Hash {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(left);
    input[32..].copy_from_slice(right);
    *blake3::keyed_hash(&NODE_KEY, &input).as_bytes()
}

pub fn hash_nodes_x4(left: [&Hash; 4], right: [&Hash; 4], out: &mut [Hash; 4]) {
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    crate::blake3x4::nodes(&NODE_KEY, left, right, out);
    #[cfg(not(all(target_arch = "wasm32", target_feature = "simd128")))]
    for k in 0..4 {
        out[k] = hash_node(left[k], right[k]);
    }
}

fn quad(hashes: &mut [Hash]) -> &mut [Hash; 4] {
    hashes.try_into().unwrap()
}

fn hash_pairs(pairs: &[(Hash, Hash)]) -> Vec<Hash> {
    let mut hashes = vec![[0u8; 32]; pairs.len()];
    let mut outputs = hashes.chunks_exact_mut(4);
    let mut inputs = pairs.chunks_exact(4);
    for (out, four) in (&mut outputs).zip(&mut inputs) {
        hash_nodes_x4([&four[0].0, &four[1].0, &four[2].0, &four[3].0], [&four[0].1, &four[1].1, &four[2].1, &four[3].1], quad(out));
    }
    for (out, (left, right)) in outputs.into_remainder().iter_mut().zip(inputs.remainder()) {
        *out = hash_node(left, right);
    }
    hashes
}

fn hash_parents(level: &[Hash]) -> Vec<Hash> {
    let mut hashes = vec![[0u8; 32]; level.len().div_ceil(2)];
    let octets = level.chunks_exact(8);
    let tail = octets.remainder();
    let (full, rest) = hashes.split_at_mut(level.len() / 8 * 4);
    for (out, octet) in full.chunks_exact_mut(4).zip(octets) {
        hash_nodes_x4([&octet[0], &octet[2], &octet[4], &octet[6]], [&octet[1], &octet[3], &octet[5], &octet[7]], quad(out));
    }
    for (out, pair) in rest.iter_mut().zip(tail.chunks(2)) {
        *out = hash_node(&pair[0], if pair.len() == 2 { &pair[1] } else { &pair[0] });
    }
    hashes
}

pub trait LeafHashes {
    fn leaf_hash(&self, index: u64) -> Hash;

    fn leaf_hashes_x4(&self, indices: [u64; 4], out: &mut [Hash; 4]) {
        for k in 0..4 {
            out[k] = self.leaf_hash(indices[k]);
        }
    }
}

impl<F: Fn(u64) -> Hash + ?Sized> LeafHashes for F {
    fn leaf_hash(&self, index: u64) -> Hash {
        self(index)
    }
}

pub struct ArenaLeaves<'a>(pub &'a Arena);

impl LeafHashes for ArenaLeaves<'_> {
    fn leaf_hash(&self, index: u64) -> Hash {
        hash_leaf(index, leaf_blocks(self.0, index))
    }

    fn leaf_hashes_x4(&self, indices: [u64; 4], out: &mut [Hash; 4]) {
        hash_leaves_x4(indices, indices.map(|i| leaf_blocks(self.0, i)), out);
    }
}

pub fn root_from_path(mut index: u64, leaf: Hash, siblings: &[Hash]) -> Hash {
    let mut current = leaf;
    for sibling in siblings {
        current = if index & 1 == 0 {
            hash_node(&current, sibling)
        } else {
            hash_node(sibling, &current)
        };
        index >>= 1;
    }
    current
}

pub fn tree_depth(leaf_count: u64) -> usize {
    if leaf_count <= 1 {
        0
    } else {
        (64 - (leaf_count - 1).leading_zeros()) as usize
    }
}

pub fn path_reaches_root(root: &Hash, index: u64, leaf_count: u64, leaf: Hash, siblings: &[Hash]) -> bool {
    index < leaf_count && siblings.len() == tree_depth(leaf_count) && root_from_path(index, leaf, siblings) == *root
}

fn level_len(leaf_count: u64, depth: usize) -> u64 {
    let mut len = leaf_count;
    for _ in 0..depth {
        len = len.div_ceil(2);
    }
    len
}

pub fn collect_multiproof(leaf_count: u64, indices: &BTreeSet<u64>, node: impl Fn(usize, u64) -> Hash) -> Vec<Hash> {
    let mut level: Vec<u64> = indices.iter().copied().collect();
    let mut siblings = Vec::new();
    for depth in 0..tree_depth(leaf_count) {
        let len = level_len(leaf_count, depth);
        let mut parents = Vec::with_capacity(level.len());
        let mut k = 0;
        while k < level.len() {
            let index = level[k];
            if index & 1 == 0 && k + 1 < level.len() && level[k + 1] == index + 1 {
                k += 2;
            } else {
                if (index ^ 1) < len {
                    siblings.push(node(depth, index ^ 1));
                }
                k += 1;
            }
            parents.push(index >> 1);
        }
        parents.dedup();
        level = parents;
    }
    siblings
}

pub fn multiproof_reaches_root(root: &Hash, leaf_count: u64, leaves: &BTreeMap<u64, Hash>, siblings: &[Hash]) -> bool {
    if leaves.is_empty() {
        return siblings.is_empty();
    }
    if leaves.keys().any(|&i| i >= leaf_count) {
        return false;
    }
    let mut level: Vec<(u64, Hash)> = leaves.iter().map(|(&i, &h)| (i, h)).collect();
    let mut supply = siblings.iter();
    for depth in 0..tree_depth(leaf_count) {
        let len = level_len(leaf_count, depth);
        let mut parents = Vec::with_capacity(level.len());
        let mut k = 0;
        while k < level.len() {
            let (index, hash) = level[k];
            let (left, right) = if index & 1 == 0 && k + 1 < level.len() && level[k + 1].0 == index + 1 {
                k += 1;
                (hash, level[k].1)
            } else {
                let sibling = if (index ^ 1) < len {
                    match supply.next() {
                        Some(h) => *h,
                        None => return false,
                    }
                } else {
                    hash
                };
                if index & 1 == 0 { (hash, sibling) } else { (sibling, hash) }
            };
            k += 1;
            parents.push((index >> 1, hash_node(&left, &right)));
        }
        level = parents;
    }
    supply.next().is_none() && level.len() == 1 && level[0].1 == *root
}

fn reduce_group(mut level: Vec<Hash>, depth: usize) -> Hash {
    for _ in 0..depth {
        level = hash_parents(&level);
    }
    level[0]
}

fn hash_leaf_range(first: u64, last: u64, leaves: &(impl LeafHashes + ?Sized)) -> Vec<Hash> {
    let mut hashes = vec![[0u8; 32]; (last - first) as usize];
    let mut outputs = hashes.chunks_exact_mut(4);
    let mut index = first;
    for out in &mut outputs {
        leaves.leaf_hashes_x4([index, index + 1, index + 2, index + 3], quad(out));
        index += 4;
    }
    for (out, i) in outputs.into_remainder().iter_mut().zip(index..last) {
        *out = leaves.leaf_hash(i);
    }
    hashes
}

pub fn subtree_root(leaf_count: u64, depth: usize, index: u64, leaves: &(impl LeafHashes + ?Sized)) -> Hash {
    let first = index << depth;
    let last = (first + (1u64 << depth)).min(leaf_count);
    reduce_group(hash_leaf_range(first, last, leaves), depth)
}

#[derive(Clone, Copy)]
pub struct BlockWindow {
    pub start: u64,
    pub len: u64,
    pub block_count: u64,
}

impl BlockWindow {
    pub fn contains(&self, addr: u64) -> bool {
        (addr + self.block_count - self.start % self.block_count) % self.block_count < self.len
    }

    fn count_inside(&self, first: u64, end: u64) -> u64 {
        let overlap = |a: u64, b: u64| end.min(b).saturating_sub(first.max(a));
        let start = self.start % self.block_count;
        let stop = start + self.len.min(self.block_count);
        if stop <= self.block_count {
            overlap(start, stop)
        } else {
            overlap(start, self.block_count) + overlap(0, stop - self.block_count)
        }
    }

    fn leaf_count(&self) -> u64 {
        self.block_count / LEAF_BLOCKS as u64
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WindowNode {
    Untouched,
    Rewritten,
    Edge,
    Split,
}

fn classify_window_node(window: &BlockWindow, depth: usize, index: u64) -> WindowNode {
    let first = (index << depth) * LEAF_BLOCKS as u64;
    let end = ((index + 1) << depth).min(window.leaf_count()) * LEAF_BLOCKS as u64;
    let inside = window.count_inside(first, end);
    if inside == 0 {
        WindowNode::Untouched
    } else if inside == end - first {
        WindowNode::Rewritten
    } else if depth == 0 {
        WindowNode::Edge
    } else {
        WindowNode::Split
    }
}

fn visit_window_cover(window: &BlockWindow, depth: usize, index: u64, visit: &mut impl FnMut(WindowNode, usize, u64)) {
    match classify_window_node(window, depth, index) {
        WindowNode::Split => {
            visit_window_cover(window, depth - 1, 2 * index, visit);
            if 2 * index + 1 < level_len(window.leaf_count(), depth - 1) {
                visit_window_cover(window, depth - 1, 2 * index + 1, visit);
            }
        }
        role => visit(role, depth, index),
    }
}

#[derive(Default)]
pub struct WindowProof {
    pub untouched: Vec<Hash>,
    pub old_rewritten: Vec<Hash>,
    pub new_rewritten: Vec<Hash>,
    pub old_edges: Vec<Vec<Block>>,
    pub new_edges: Vec<Vec<Block>>,
    /// Hold only: roots of the mini-round subtrees of the new window, in mini-round order. Each one is bound by
    /// the mini-round tag, so every block of a mini-round is fixed when its tag arrives.
    pub minis: Vec<Hash>,
}

/// Nodes the window proof gives as "rewritten", in proof order; None if the window has edge leaves.
pub fn window_rewritten_nodes(window: &BlockWindow) -> Option<Vec<(usize, u64)>> {
    let mut out = Vec::new();
    let mut edges = false;
    visit_window_cover(window, tree_depth(window.leaf_count()), 0, &mut |role, depth, index| match role {
        WindowNode::Rewritten => out.push((depth, index)),
        WindowNode::Untouched => {}
        _ => edges = true,
    });
    (!edges).then_some(out)
}

/// Node `passes` levels above `level`, combined the way the arena tree does (last node duplicated when odd).
pub fn combine_level(mut level: Vec<Hash>, passes: usize) -> Option<Hash> {
    if level.is_empty() || level.len() > 1usize.checked_shl(passes as u32)? {
        return None;
    }
    for _ in 0..passes {
        level = hash_parents(&level);
    }
    Some(level[0])
}

pub fn collect_window_proof(
    window: &BlockWindow,
    old_node: impl Fn(usize, u64) -> Hash,
    new_node: impl Fn(usize, u64) -> Hash,
    old_leaf: impl Fn(u64) -> Vec<Block>,
    new_leaf: impl Fn(u64) -> Vec<Block>,
) -> WindowProof {
    let mut proof = WindowProof::default();
    visit_window_cover(window, tree_depth(window.leaf_count()), 0, &mut |role, depth, index| match role {
        WindowNode::Untouched => proof.untouched.push(old_node(depth, index)),
        WindowNode::Rewritten => {
            proof.old_rewritten.push(old_node(depth, index));
            proof.new_rewritten.push(new_node(depth, index));
        }
        _ => {
            proof.old_edges.push(old_leaf(index));
            proof.new_edges.push(new_leaf(index));
        }
    });
    proof
}

struct WindowSupply<'a> {
    untouched: std::slice::Iter<'a, Hash>,
    old_rewritten: std::slice::Iter<'a, Hash>,
    new_rewritten: std::slice::Iter<'a, Hash>,
    old_edges: std::slice::Iter<'a, Vec<Block>>,
    new_edges: std::slice::Iter<'a, Vec<Block>>,
}

fn edge_keeps_outside_blocks(window: &BlockWindow, leaf: u64, old: &[Block], new: &[Block]) -> bool {
    old.len() == LEAF_BLOCKS
        && new.len() == LEAF_BLOCKS
        && (0..LEAF_BLOCKS).all(|b| window.contains(leaf * LEAF_BLOCKS as u64 + b as u64) || old[b] == new[b])
}

fn descend_window(window: &BlockWindow, depth: usize, index: u64, supply: &mut WindowSupply) -> Option<(Hash, Hash)> {
    match classify_window_node(window, depth, index) {
        WindowNode::Untouched => {
            let hash = *supply.untouched.next()?;
            Some((hash, hash))
        }
        WindowNode::Rewritten => Some((*supply.old_rewritten.next()?, *supply.new_rewritten.next()?)),
        WindowNode::Edge => {
            let old = supply.old_edges.next()?;
            let new = supply.new_edges.next()?;
            if !edge_keeps_outside_blocks(window, index, old, new) {
                return None;
            }
            Some((hash_leaf(index, old), hash_leaf(index, new)))
        }
        WindowNode::Split => {
            let left = descend_window(window, depth - 1, 2 * index, supply)?;
            let right = if 2 * index + 1 < level_len(window.leaf_count(), depth - 1) {
                descend_window(window, depth - 1, 2 * index + 1, supply)?
            } else {
                left
            };
            Some((hash_node(&left.0, &right.0), hash_node(&left.1, &right.1)))
        }
    }
}

pub fn window_roots(window: &BlockWindow, proof: &WindowProof) -> Option<(Hash, Hash)> {
    if window.block_count == 0 || window.block_count % LEAF_BLOCKS as u64 != 0 {
        return None;
    }
    let mut supply = WindowSupply {
        untouched: proof.untouched.iter(),
        old_rewritten: proof.old_rewritten.iter(),
        new_rewritten: proof.new_rewritten.iter(),
        old_edges: proof.old_edges.iter(),
        new_edges: proof.new_edges.iter(),
    };
    let roots = descend_window(window, tree_depth(window.leaf_count()), 0, &mut supply)?;
    let exhausted = supply.untouched.next().is_none()
        && supply.old_rewritten.next().is_none()
        && supply.new_rewritten.next().is_none()
        && supply.old_edges.next().is_none()
        && supply.new_edges.next().is_none();
    exhausted.then_some(roots)
}

pub struct HashTree {
    base: usize,
    leaf_count: u64,
    levels: Vec<Vec<Hash>>,
}

impl HashTree {
    pub fn from_leaves(leaves: Vec<Hash>) -> HashTree {
        let leaf_count = leaves.len() as u64;
        HashTree::from_leaf_fn(leaf_count, 0, |i| leaves[i as usize])
    }

    pub fn from_leaf_fn(leaf_count: u64, base: usize, leaves: impl LeafHashes + Sync) -> HashTree {
        let base = base.min(tree_depth(leaf_count));
        let groups = level_len(leaf_count, base);
        let first: Vec<Hash> = (0..groups)
            .into_par_iter()
            .map(|g| subtree_root(leaf_count, base, g, &leaves))
            .collect();
        let mut levels = vec![first];
        while levels.last().unwrap().len() > 1 {
            let below = levels.last().unwrap();
            let above: Vec<Hash> = below.par_chunks(4096).flat_map_iter(hash_parents).collect();
            levels.push(above);
        }
        HashTree { base, leaf_count, levels }
    }

    pub fn root(&self) -> Hash {
        self.levels.last().unwrap()[0]
    }

    pub fn bytes(&self) -> usize {
        self.levels.iter().map(|l| l.len() * 32).sum()
    }

    pub fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    pub fn node(&self, depth: usize, index: u64) -> Hash {
        self.levels[depth - self.base][index as usize]
    }

    pub fn node_rebuilding(&self, depth: usize, index: u64, leaves: &(impl LeafHashes + ?Sized)) -> Hash {
        if depth >= self.base {
            self.node(depth, index)
        } else {
            subtree_root(self.leaf_count, depth, index, leaves)
        }
    }
}

pub struct SliceLeaves<'a> {
    pub first_leaf: u64,
    pub blocks: &'a [Block],
}

impl SliceLeaves<'_> {
    fn leaf(&self, index: u64) -> &[Block] {
        let start = (index - self.first_leaf) as usize * LEAF_BLOCKS;
        &self.blocks[start..start + LEAF_BLOCKS]
    }
}

impl LeafHashes for SliceLeaves<'_> {
    fn leaf_hash(&self, index: u64) -> Hash {
        hash_leaf(index, self.leaf(index))
    }

    fn leaf_hashes_x4(&self, indices: [u64; 4], out: &mut [Hash; 4]) {
        hash_leaves_x4(indices, indices.map(|i| self.leaf(i)), out);
    }
}

pub fn group_roots_from_blocks(leaf_count: u64, base: usize, first_group: u64, blocks: &[Block], out: &mut Vec<Hash>) {
    let leaves = SliceLeaves {
        first_leaf: first_group << base,
        blocks,
    };
    let groups = (blocks.len() / LEAF_BLOCKS).div_ceil(1 << base) as u64;
    for g in first_group..first_group + groups {
        out.push(subtree_root(leaf_count, base, g, &leaves));
    }
}

pub fn group_roots_from_bytes(leaf_count: u64, base: usize, first_group: u64, bytes: &[u8], out: &mut Vec<Hash>) {
    let (blocks, _) = bytes.as_chunks::<BLOCK_BYTES>();
    group_roots_from_blocks(leaf_count, base, first_group, blocks, out);
}

pub fn leaf_blocks(arena: &Arena, leaf: u64) -> &[Block] {
    let start = leaf as usize * LEAF_BLOCKS;
    &arena.blocks()[start..start + LEAF_BLOCKS]
}

fn arena_leaf_count(arena: &Arena) -> u64 {
    (arena.len() / LEAF_BLOCKS) as u64
}

pub fn build_empty_arena_tree(leaf_count: u64, base: usize) -> HashTree {
    let base = base.min(tree_depth(leaf_count));
    let mut node = zero_leaf_hash();
    for _ in 0..base {
        node = hash_node(&node, &node);
    }
    let mut levels = Vec::new();
    let mut depth = base;
    loop {
        let len = level_len(leaf_count, depth) as usize;
        levels.push(vec![node; len]);
        if len == 1 {
            break;
        }
        node = hash_node(&node, &node);
        depth += 1;
    }
    HashTree { base, leaf_count, levels }
}

pub fn build_arena_tree(arena: &Arena) -> HashTree {
    build_arena_tree_pruned(arena, 0)
}

pub fn build_arena_tree_pruned(arena: &Arena, base: usize) -> HashTree {
    HashTree::from_leaf_fn(arena_leaf_count(arena), base, ArenaLeaves(arena))
}

pub struct Overlay {
    levels: Vec<Vec<(u64, Hash)>>,
}

fn find_in_overlay(level: &[(u64, Hash)], index: u64) -> Option<Hash> {
    level
        .binary_search_by_key(&index, |(i, _)| *i)
        .ok()
        .map(|pos| level[pos].1)
}

impl HashTree {
    fn stored_with_overlay(&self, overlay: &Overlay, level: usize, index: u64) -> Hash {
        find_in_overlay(&overlay.levels[level], index).unwrap_or(self.levels[level][index as usize])
    }

    pub fn compute_overlay(&self, dirty_leaves: Vec<u64>, leaves: impl LeafHashes + Sync) -> Overlay {
        self.compute_overlay_inner(dirty_leaves, leaves, |_| None)
    }

    fn compute_overlay_inner(
        &self,
        dirty_leaves: Vec<u64>,
        leaves: impl LeafHashes + Sync,
        known_group_root: impl Fn(u64) -> Option<Hash> + Sync,
    ) -> Overlay {
        let mut groups: Vec<u64> = dirty_leaves.into_iter().map(|leaf| leaf >> self.base).collect();
        groups.sort_unstable();
        groups.dedup();
        let mut levels: Vec<Vec<(u64, Hash)>> = Vec::with_capacity(self.levels.len());
        levels.push(
            groups
                .par_iter()
                .map(|&g| (g, known_group_root(g).unwrap_or_else(|| subtree_root(self.leaf_count, self.base, g, &leaves))))
                .collect(),
        );
        for level in 1..self.levels.len() {
            let mut parents: Vec<u64> = levels[level - 1].iter().map(|(i, _)| i >> 1).collect();
            parents.dedup();
            let below = &levels[level - 1];
            let stored = &self.levels[level - 1];
            let below_len = stored.len() as u64;
            let computed: Vec<(u64, Hash)> = parents
                .par_chunks(4096)
                .flat_map_iter(|chunk| {
                    let mut cursor = below.partition_point(|(i, _)| *i < 2 * chunk[0]);
                    let mut take = move |index: u64| -> Hash {
                        while cursor < below.len() && below[cursor].0 < index {
                            cursor += 1;
                        }
                        if cursor < below.len() && below[cursor].0 == index {
                            below[cursor].1
                        } else {
                            stored[index as usize]
                        }
                    };
                    let pairs: Vec<(Hash, Hash)> = chunk
                        .iter()
                        .map(|&p| {
                            let left = take(2 * p);
                            let right = if 2 * p + 1 < below_len { take(2 * p + 1) } else { left };
                            (left, right)
                        })
                        .collect();
                    chunk.iter().copied().zip(hash_pairs(&pairs)).collect::<Vec<_>>()
                })
                .collect();
            levels.push(computed);
        }
        Overlay { levels }
    }

    pub fn base(&self) -> usize {
        self.base
    }

    pub fn compute_overlay_with(
        &self,
        dirty_leaves: Vec<u64>,
        leaves: impl LeafHashes + Sync,
        known_group_root: impl Fn(u64) -> Option<Hash> + Sync,
    ) -> Overlay {
        self.compute_overlay_inner(dirty_leaves, leaves, known_group_root)
    }

    pub fn node_after_overlay(&self, overlay: &Overlay, depth: usize, index: u64, leaves: &(impl LeafHashes + ?Sized)) -> Hash {
        if depth >= self.base {
            self.stored_with_overlay(overlay, depth - self.base, index)
        } else {
            subtree_root(self.leaf_count, depth, index, leaves)
        }
    }

    pub fn overlay_root(&self, overlay: &Overlay) -> Hash {
        self.stored_with_overlay(overlay, self.levels.len() - 1, 0)
    }

    pub fn apply_overlay(&mut self, overlay: Overlay) {
        for (level, entries) in overlay.levels.into_iter().enumerate() {
            for (index, hash) in entries {
                self.levels[level][index as usize] = hash;
            }
        }
    }
}

impl Overlay {
    pub fn bytes(&self) -> usize {
        self.levels.iter().map(|l| l.len() * 40).sum()
    }
}

pub const LEAF_BYTES: usize = LEAF_BLOCKS * BLOCK_BYTES;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_leaf(seed: u64) -> Vec<Block> {
        (0..LEAF_BLOCKS as u64)
            .map(|b| {
                let mut block = [0u8; BLOCK_BYTES];
                blake3::Hasher::new().update(&(seed * 8 + b).to_le_bytes()).finalize_xof().fill(&mut block);
                block
            })
            .collect()
    }

    fn naive_root(mut level: Vec<Hash>) -> Hash {
        while level.len() > 1 {
            level = level.chunks(2).map(|pair| hash_node(&pair[0], pair.last().unwrap())).collect();
        }
        level[0]
    }

    #[test]
    fn batched_hashes_match_single_hashes() -> () {
        let zero = vec![[0u8; BLOCK_BYTES]; LEAF_BLOCKS];
        let mut one_bit = zero.clone();
        one_bit[3][63] = 1;
        let leaves = [sample_leaf(1), zero, one_bit, sample_leaf(2)];
        for indices in [[0u64, 1, u32::MAX as u64, u64::MAX], [1 << 56, 7, 0, 1 << 32]] {
            let mut batch = [[0u8; 32]; 4];
            hash_leaves_x4(indices, std::array::from_fn(|k| &leaves[k][..]), &mut batch);
            for k in 0..4 {
                assert_eq!(batch[k], hash_leaf(indices[k], &leaves[k]));
            }
        }
        let hashes: Vec<Hash> = (0..8u64).map(|i| *blake3::hash(&i.to_le_bytes()).as_bytes()).collect();
        let mut nodes = [[0u8; 32]; 4];
        hash_nodes_x4(std::array::from_fn(|k| &hashes[k]), std::array::from_fn(|k| &hashes[7 - k]), &mut nodes);
        for k in 0..4 {
            assert_eq!(nodes[k], hash_node(&hashes[k], &hashes[7 - k]));
        }
    }

    const IV: [u32; 8] = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];
    const PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

    fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    }

    fn spec_compress(cv: &[u32; 8], block: &[u8], counter: u64, flags: u32) -> [u32; 8] {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(cv);
        v[8..12].copy_from_slice(&IV[..4]);
        v[12] = counter as u32;
        v[13] = (counter >> 32) as u32;
        v[14] = 64;
        v[15] = flags;
        for round in 0..7 {
            g(&mut v, 0, 4, 8, 12, m[0], m[1]);
            g(&mut v, 1, 5, 9, 13, m[2], m[3]);
            g(&mut v, 2, 6, 10, 14, m[4], m[5]);
            g(&mut v, 3, 7, 11, 15, m[6], m[7]);
            g(&mut v, 0, 5, 10, 15, m[8], m[9]);
            g(&mut v, 1, 6, 11, 12, m[10], m[11]);
            g(&mut v, 2, 7, 8, 13, m[12], m[13]);
            g(&mut v, 3, 4, 9, 14, m[14], m[15]);
            if round < 6 {
                m = std::array::from_fn(|i| m[PERM[i]]);
            }
        }
        std::array::from_fn(|i| v[i] ^ v[i + 8])
    }

    fn spec_leaf(index: u64, blocks: &[Block]) -> Hash {
        let mut cv: [u32; 8] = std::array::from_fn(|i| u32::from_le_bytes(LEAF_KEY[4 * i..4 * i + 4].try_into().unwrap()));
        let keyed = 16;
        for (k, block) in blocks.iter().enumerate() {
            let flags = keyed | if k == 0 { 1 } else { 0 } | if k + 1 == blocks.len() { 2 } else { 0 };
            cv = spec_compress(&cv, block, index, flags);
        }
        let mut out = [0u8; 32];
        for (i, word) in cv.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    #[test]
    fn leaf_hash_is_four_keyed_compressions_with_the_leaf_index_as_counter() -> () {
        for index in [0u64, 1, 2, 1000, (1 << 30) - 1, (1 << 32) - 1] {
            let leaf = sample_leaf(index + 3);
            assert_eq!(hash_leaf(index, &leaf), spec_leaf(index, &leaf), "index {index}");
        }
        let node = |left: &Hash, right: &Hash| {
            let mut block = [0u8; 64];
            block[..32].copy_from_slice(left);
            block[32..].copy_from_slice(right);
            let cv: [u32; 8] = std::array::from_fn(|i| u32::from_le_bytes(NODE_KEY[4 * i..4 * i + 4].try_into().unwrap()));
            let out = spec_compress(&cv, &block, 0, 16 | 1 | 2 | 8);
            let mut hash = [0u8; 32];
            for (i, word) in out.iter().enumerate() {
                hash[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
            }
            hash
        };
        let (a, b) = (hash_leaf(1, &sample_leaf(1)), hash_leaf(2, &sample_leaf(2)));
        assert_eq!(hash_node(&a, &b), node(&a, &b));
    }

    #[test]
    fn leaf_hash_binds_index_content_and_domain() -> () {
        let leaf = sample_leaf(9);
        let base = hash_leaf(5, &leaf);
        assert_ne!(hash_leaf(4, &leaf), base);
        assert_ne!(hash_leaf(5 + (1 << 32), &leaf), hash_leaf(6, &leaf));
        for line in 0..LEAF_BLOCKS {
            for byte in [0usize, 31, 63] {
                let mut changed = leaf.clone();
                changed[line][byte] ^= 1;
                assert_ne!(hash_leaf(5, &changed), base, "line {line} byte {byte}");
            }
        }
        let mut swapped = leaf.clone();
        swapped.swap(0, 1);
        assert_ne!(hash_leaf(5, &swapped), base);
        let flat = leaf.as_flattened();
        let left: Hash = flat[..32].try_into().unwrap();
        let right: Hash = flat[32..64].try_into().unwrap();
        assert_ne!(hash_node(&left, &right), hash_leaf(0, &[leaf[0]]));
        assert_ne!(hash_leaf(5, &leaf[..3]), base);
        assert_eq!(hash_leaf(5, &[[0u8; BLOCK_BYTES]; LEAF_BLOCKS]), hash_leaf(6, &[[0u8; BLOCK_BYTES]; LEAF_BLOCKS]));
    }

    #[test]
    fn leaf_hash_never_panics_on_wire_indices() -> () {
        let leaf = sample_leaf(1);
        for index in [u64::MAX, u64::MAX - 1, 1 << 54, (1 << 54) - 1, MAX_LEAF_INDEX, MAX_LEAF_INDEX + 1] {
            let _ = hash_leaf(index, &leaf);
        }
    }

    #[test]
    fn batched_tree_building_matches_pairwise_reduction() -> () {
        for leaf_count in [1u64, 2, 3, 4, 5, 7, 9, 16, 17, 31, 33, 70] {
            let mut arena = Arena::zeroed(leaf_count * LEAF_BLOCKS as u64);
            let dirty: Vec<u64> = (0..leaf_count).filter(|l| l % 3 != 1).collect();
            for &leaf in dirty.iter().filter(|l| *l % 5 != 3) {
                for (b, block) in sample_leaf(leaf).into_iter().enumerate() {
                    arena.set_block(leaf * LEAF_BLOCKS as u64 + b as u64, block);
                }
            }
            let leaves: Vec<Hash> = (0..leaf_count).map(|i| hash_leaf(i, leaf_blocks(&arena, i))).collect();
            let expected = naive_root(leaves.clone());
            for base in 0..7 {
                let tree = build_arena_tree_pruned(&arena, base);
                assert_eq!(tree.root(), expected);
                let empty = build_empty_arena_tree(leaf_count, base);
                let overlay = empty.compute_overlay(dirty.clone(), ArenaLeaves(&arena));
                assert_eq!(empty.overlay_root(&overlay), expected);
            }
        }
    }
}
