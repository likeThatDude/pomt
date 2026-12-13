use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::merkle::{BlockWindow, Hash, LEAF_BLOCKS};
use crate::BLOCK_BYTES;

#[derive(Clone, Copy, Debug)]
pub struct GroupChunk {
    pub epoch: u32,
    pub first_group: u64,
    pub groups: u32,
    pub leaf_count: u64,
    pub base: u32,
}

pub type HashSink = fn(chunk: &GroupChunk, bytes: &[u8]) -> bool;

static NEXT_EPOCH: AtomicU32 = AtomicU32::new(1);

pub const MIN_BATCH_GROUPS: usize = 64;

#[derive(Default, Clone, Copy, Debug)]
pub struct FeedStats {
    pub groups: u64,
    pub sent: u64,
    pub delivered: u64,
    pub chunks: u64,
    pub sent_bytes: u64,
}

pub struct HashFeed {
    epoch: u32,
    sink: HashSink,
    group_blocks: u64,
    base: usize,
    block_count: u64,
    order: Vec<(u64, u64)>,
    next: usize,
    roots: HashMap<u64, Option<Hash>>,
    outstanding: u32,
    poisoned: bool,
    pub stats: FeedStats,
}

impl HashFeed {
    pub fn new(window: &BlockWindow, base: usize, sink: HashSink) -> HashFeed {
        let group_blocks = (LEAF_BLOCKS as u64) << base;
        let block_count = window.block_count;
        let len = window.len.min(block_count);
        let mut ready: HashMap<u64, u64> = HashMap::new();
        let mut offset = 0;
        while offset < len {
            let addr = (window.start + offset) % block_count;
            let group = addr / group_blocks;
            let end = ((group + 1) * group_blocks).min(block_count);
            offset += (end - addr).min(len - offset);
            let at = ready.entry(group).or_insert(0);
            *at = (*at).max(offset);
        }
        let mut order: Vec<(u64, u64)> = ready.into_iter().map(|(g, r)| (r, g)).collect();
        order.sort_unstable();
        let groups = order.len() as u64;
        HashFeed {
            epoch: NEXT_EPOCH.fetch_add(1, Ordering::Relaxed),
            sink,
            group_blocks,
            base,
            block_count,
            order,
            next: 0,
            roots: HashMap::new(),
            outstanding: 0,
            poisoned: false,
            stats: FeedStats { groups, ..FeedStats::default() },
        }
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn pump(&mut self, written: u64, arena_bytes: &[u8]) {
        let mut end = self.next;
        while end < self.order.len() && self.order[end].0 <= written {
            end += 1;
        }
        if end == self.next || (end - self.next < MIN_BATCH_GROUPS && end < self.order.len()) {
            return;
        }
        let mut k = self.next;
        while k < end {
            let first = self.order[k].1;
            let mut last = first;
            while k + 1 < end && self.order[k + 1].1 == last + 1 {
                k += 1;
                last += 1;
            }
            k += 1;
            let first_block = first * self.group_blocks;
            let end_block = ((last + 1) * self.group_blocks).min(self.block_count);
            let bytes = &arena_bytes[first_block as usize * BLOCK_BYTES..end_block as usize * BLOCK_BYTES];
            let chunk = GroupChunk {
                epoch: self.epoch,
                first_group: first,
                groups: (last + 1 - first) as u32,
                leaf_count: self.block_count / LEAF_BLOCKS as u64,
                base: self.base as u32,
            };
            if (self.sink)(&chunk, bytes) {
                for g in first..=last {
                    self.roots.insert(g, None);
                }
                self.outstanding += 1;
                self.stats.chunks += 1;
                self.stats.sent += last + 1 - first;
                self.stats.sent_bytes += bytes.len() as u64;
            }
        }
        self.next = end;
    }

    pub fn deliver(&mut self, epoch: u32, first_group: u64, roots: &[Hash], recompute: impl Fn(u64) -> Hash) -> bool {
        if epoch != self.epoch || self.outstanding == 0 || self.poisoned {
            return false;
        }
        let fits = (0..roots.len() as u64).all(|k| matches!(self.roots.get(&(first_group + k)), Some(None)));
        if !fits || roots.is_empty() {
            return false;
        }
        let probe = (first_group.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ epoch as u64) % roots.len() as u64;
        if recompute(first_group + probe) != roots[probe as usize] {
            self.poisoned = true;
            self.roots.clear();
            self.outstanding = 0;
            self.next = self.order.len();
            return false;
        }
        for (k, root) in roots.iter().enumerate() {
            self.roots.insert(first_group + k as u64, Some(*root));
        }
        self.outstanding -= 1;
        self.stats.delivered += roots.len() as u64;
        true
    }

    pub fn pending(&self) -> bool {
        self.outstanding > 0 || self.next < self.order.len()
    }

    pub fn poisoned(&self) -> bool {
        self.poisoned
    }

    pub fn root(&self, group: u64) -> Option<Hash> {
        self.roots.get(&group).copied().flatten()
    }
}
