use std::collections::{BTreeMap, BTreeSet};

use crate::parallel::*;

use crate::{Arena, BLOCK_BYTES, Block};

pub type Hash = [u8; 32];

pub const LEAF_BLOCKS: usize = 4;

fn zero_leaf_hash() -> Hash {
    *blake3::hash(b"new-pow empty leaf v1").as_bytes()
}

pub fn hash_leaf(index: u64, blocks: &[Block]) -> Hash {
    if blocks.iter().all(|b| b.iter().all(|&x| x == 0)) {
        return zero_leaf_hash();
    }
    let mut input = [0u8; 9 + LEAF_BLOCKS * BLOCK_BYTES];
    input[0] = b'L';
    input[1..9].copy_from_slice(&index.to_le_bytes());
    for (k, block) in blocks.iter().take(LEAF_BLOCKS).enumerate() {
        input[9 + k * BLOCK_BYTES..9 + (k + 1) * BLOCK_BYTES].copy_from_slice(block);
    }
    let used = 9 + blocks.len().min(LEAF_BLOCKS) * BLOCK_BYTES;
    *blake3::hash(&input[..used]).as_bytes()
}

const NODE_KEY: [u8; 32] = *b"new-pow merkle node key, v1.....";

pub fn hash_node(left: &Hash, right: &Hash) -> Hash {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(left);
    input[32..].copy_from_slice(right);
    *blake3::keyed_hash(&NODE_KEY, &input).as_bytes()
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
        level = level
            .chunks(2)
            .map(|pair| hash_node(&pair[0], if pair.len() == 2 { &pair[1] } else { &pair[0] }))
            .collect();
    }
    level[0]
}

pub fn subtree_root(leaf_count: u64, depth: usize, index: u64, leaf_hash: &(impl Fn(u64) -> Hash + ?Sized)) -> Hash {
    let first = index << depth;
    let last = (first + (1u64 << depth)).min(leaf_count);
    reduce_group((first..last).map(leaf_hash).collect(), depth)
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

    pub fn from_leaf_fn(leaf_count: u64, base: usize, leaf_hash: impl Fn(u64) -> Hash + Sync) -> HashTree {
        let base = base.min(tree_depth(leaf_count));
        let groups = level_len(leaf_count, base);
        let first: Vec<Hash> = (0..groups)
            .into_par_iter()
            .map(|g| subtree_root(leaf_count, base, g, &leaf_hash))
            .collect();
        let mut levels = vec![first];
        while levels.last().unwrap().len() > 1 {
            let below = levels.last().unwrap();
            let above: Vec<Hash> = below
                .par_chunks(2)
                .map(|pair| hash_node(&pair[0], if pair.len() == 2 { &pair[1] } else { &pair[0] }))
                .collect();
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

    pub fn node_rebuilding(&self, depth: usize, index: u64, leaf_hash: &(impl Fn(u64) -> Hash + ?Sized)) -> Hash {
        if depth >= self.base {
            self.node(depth, index)
        } else {
            subtree_root(self.leaf_count, depth, index, leaf_hash)
        }
    }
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
    HashTree::from_leaf_fn(arena_leaf_count(arena), base, |i| hash_leaf(i, leaf_blocks(arena, i)))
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

    pub fn compute_overlay(&self, dirty_leaves: Vec<u64>, leaf_hash: impl Fn(u64) -> Hash + Sync) -> Overlay {
        let mut groups: Vec<u64> = dirty_leaves.into_iter().map(|leaf| leaf >> self.base).collect();
        groups.sort_unstable();
        groups.dedup();
        let mut levels: Vec<Vec<(u64, Hash)>> = Vec::with_capacity(self.levels.len());
        levels.push(
            groups
                .par_iter()
                .map(|&g| (g, subtree_root(self.leaf_count, self.base, g, &leaf_hash)))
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
                    chunk
                        .iter()
                        .map(|&p| {
                            let left = take(2 * p);
                            let right = if 2 * p + 1 < below_len { take(2 * p + 1) } else { left };
                            (p, hash_node(&left, &right))
                        })
                        .collect::<Vec<_>>()
                })
                .collect();
            levels.push(computed);
        }
        Overlay { levels }
    }

    pub fn node_after_overlay(&self, overlay: &Overlay, depth: usize, index: u64, leaf_hash: &(impl Fn(u64) -> Hash + ?Sized)) -> Hash {
        if depth >= self.base {
            self.stored_with_overlay(overlay, depth - self.base, index)
        } else {
            subtree_root(self.leaf_count, depth, index, leaf_hash)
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
