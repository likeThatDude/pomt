pub const BLOCK_BYTES: usize = 64;

pub type Block = [u8; BLOCK_BYTES];
pub const STATE_BYTES: usize = 64;

pub type State = [u8; STATE_BYTES];
pub type Seed = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mix {
    Blake3,
    Light,
    ChaseOnly,
}

#[derive(Clone, Copy)]
#[repr(C, align(64))]
struct CacheLineBlock(Block);

#[derive(Clone)]
pub struct Arena {
    blocks: Vec<CacheLineBlock>,
    count: u64,
}

impl Arena {
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    pub fn block(&self, index: u64) -> &Block {
        &self.blocks[index as usize].0
    }

    pub fn bytes(&self) -> usize {
        self.blocks.len() * BLOCK_BYTES
    }

    pub fn block_count(&self) -> u64 {
        self.count
    }

    pub fn blocks(&self) -> &[Block] {
        unsafe { std::slice::from_raw_parts(self.blocks.as_ptr() as *const Block, self.blocks.len()) }
    }

    pub fn set_block(&mut self, index: u64, value: Block) {
        self.blocks[index as usize].0 = value;
    }

    pub fn as_bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.blocks.as_ptr() as *const u8, self.bytes()) }
    }

    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        let len = self.bytes();
        unsafe { std::slice::from_raw_parts_mut(self.blocks.as_mut_ptr() as *mut u8, len) }
    }
}

pub fn absorb_challenge(state: &State, challenge: &Seed) -> State {
    let mut hasher = blake3::Hasher::new_keyed(challenge);
    hasher.update(b"new-pow absorb v2");
    hasher.update(state);
    let mut out = [0u8; STATE_BYTES];
    hasher.finalize_xof().fill(&mut out);
    out
}

fn state_key(state: &State) -> Seed {
    *blake3::hash(state).as_bytes()
}

pub fn run_round(arena: &mut Arena, state: &State, challenge: &Seed, steps: u64, reads: u32) -> State {
    let start = absorb_challenge(state, challenge);
    let end = run_steps_with_write(arena, start, steps, reads, Mix::Light, WriteMix::Light);
    absorb_challenge(&end, &[0u8; 32])
}

fn hash_to_block(key: &Seed, parts: &[&[u8]]) -> Block {
    let mut hasher = blake3::Hasher::new_keyed(key);
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0u8; BLOCK_BYTES];
    hasher.finalize_xof().fill(&mut out);
    out
}

impl Arena {
    pub fn zeroed(block_count: u64) -> Arena {
        Arena {
            blocks: vec![CacheLineBlock([0u8; BLOCK_BYTES]); block_count as usize],
            count: block_count,
        }
    }
}

pub fn fill_reference(index: u64, before_previous: &Block) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&before_previous[..8]);
    u64::from_le_bytes(bytes) % (index - 1)
}

pub fn fill_block(seed: &Seed, index: u64, previous: &Block, reference: &Block) -> Block {
    hash_to_block(seed, &[&index.to_le_bytes(), previous, reference])
}

pub fn fill_first_block(seed: &Seed) -> Block {
    hash_to_block(seed, &[&0u64.to_le_bytes()])
}

pub fn fill_arena(seed: &Seed, log_blocks: u32) -> Arena {
    let count = 1usize << log_blocks;
    let mut blocks: Vec<CacheLineBlock> = Vec::with_capacity(count);
    blocks.push(CacheLineBlock(fill_first_block(seed)));
    blocks.push(CacheLineBlock(fill_block(seed, 1, &blocks[0].0, &blocks[0].0)));
    for i in 2..count {
        let reference = fill_reference(i as u64, &blocks[i - 2].0) as usize;
        let block = fill_block(seed, i as u64, &blocks[i - 1].0, &blocks[reference].0);
        blocks.push(CacheLineBlock(block));
    }
    Arena {
        blocks,
        count: count as u64,
    }
}

#[inline(always)]
fn reduce_to_range(value: u64, range: u64) -> u64 {
    if range <= 1 << 32 {
        ((value >> 32) * range + (((value & 0xFFFF_FFFF) * range) >> 32)) >> 32
    } else {
        ((value as u128 * range as u128) >> 64) as u64
    }
}

#[inline(always)]
fn address_from(state: &State, word: usize, block_count: u64) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&state[word * 8..word * 8 + 8]);
    reduce_to_range(u64::from_le_bytes(bytes), block_count)
}

#[inline(always)]
fn read_word(bytes: &[u8], index: usize) -> u64 {
    let mut word = [0u8; 8];
    word.copy_from_slice(&bytes[index * 8..index * 8 + 8]);
    u64::from_le_bytes(word)
}

#[inline(always)]
fn quarter_round(s: &mut [u64; 8], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(32);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(24);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(63);
}

#[inline(always)]
fn permute_state(s: &mut [u64; 8]) {
    for _ in 0..2 {
        quarter_round(s, 0, 1, 2, 3);
        quarter_round(s, 4, 5, 6, 7);
        quarter_round(s, 0, 5, 2, 7);
        quarter_round(s, 4, 1, 6, 3);
    }
}

#[inline(always)]
fn load_state(state: &State) -> [u64; 8] {
    let mut s = [0u64; 8];
    for (k, word) in s.iter_mut().enumerate() {
        *word = read_word(state, k);
    }
    s
}

#[inline(always)]
fn store_state(state: &mut State, s: &[u64; 8]) {
    for (k, word) in s.iter().enumerate() {
        state[k * 8..k * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
}

#[inline(always)]
fn mix_light(state: &mut State, block: &Block) {
    let mut s = load_state(state);
    for (k, word) in s.iter_mut().enumerate() {
        *word ^= read_word(block, k);
    }
    permute_state(&mut s);
    store_state(state, &s);
}

pub fn round_key(challenge: &Seed) -> u64 {
    let hash = blake3::keyed_hash(challenge, b"new-pow round key v1");
    read_word(hash.as_bytes(), 0)
}

#[inline(always)]
fn apply_round_key(state: &mut State, key: u64) {
    let first = read_word(state, 0) ^ key;
    let second = read_word(state, 1) ^ key.rotate_left(29);
    state[..8].copy_from_slice(&first.to_le_bytes());
    state[8..16].copy_from_slice(&second.to_le_bytes());
}

#[inline(always)]
fn mix_read(state: &mut State, block: &Block, mix: Mix) {
    match mix {
        Mix::Blake3 => {
            let key = state_key(state);
            let mut out = [0u8; STATE_BYTES];
            let mut hasher = blake3::Hasher::new_keyed(&key);
            hasher.update(block);
            hasher.finalize_xof().fill(&mut out);
            *state = out;
        }
        Mix::Light => mix_light(state, block),
        Mix::ChaseOnly => {
            let mut a = [0u8; 8];
            let mut b = [0u8; 8];
            a.copy_from_slice(&state[..8]);
            b.copy_from_slice(&block[..8]);
            let mixed = (u64::from_le_bytes(a) ^ u64::from_le_bytes(b)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            state[..8].copy_from_slice(&(mixed ^ (mixed >> 29)).to_le_bytes());
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteMix {
    Blake3,
    Light,
}

const WRITE_TWEAK: u64 = 0x5752_4954_455f_5631;

pub fn state_after_write(new: &Block) -> State {
    let mut next = load_state(new);
    next[7] ^= WRITE_TWEAK;
    permute_state(&mut next);
    let mut state = [0u8; STATE_BYTES];
    store_state(&mut state, &next);
    state
}

#[inline(always)]
fn write_light(state: &mut State, old: &Block) -> Block {
    let mut input = load_state(state);
    for (k, word) in input.iter_mut().enumerate() {
        *word ^= read_word(old, k);
    }
    let mut mixed = input;
    permute_state(&mut mixed);
    let mut next = [0u64; 8];
    for k in 0..8 {
        next[k] = mixed[k] ^ input[k];
    }
    let mut new = [0u8; BLOCK_BYTES];
    store_state(&mut new, &next);
    *state = state_after_write(&new);
    new
}

#[inline(always)]
fn write_block(state: &mut State, old: &Block, read_mix: Mix, write_mix: WriteMix) -> Block {
    if read_mix == Mix::ChaseOnly {
        let mut new = *old;
        new[..32].copy_from_slice(&state[..32]);
        return new;
    }
    match write_mix {
        WriteMix::Blake3 => {
            let new = hash_to_block(&state_key(state), &[old]);
            mix_light(state, &new);
            new
        }
        WriteMix::Light => write_light(state, old),
    }
}

#[inline(always)]
fn next_read_address(acc: &[u64; 8], block_count: u64) -> u64 {
    let mut x = 0u64;
    for (i, word) in acc.iter().enumerate() {
        x ^= word.rotate_left(i as u32 * 8 + 5);
    }
    x ^= x >> 29;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    ((x >> 32) * block_count) >> 32
}

#[inline(always)]
fn absorb_read(acc: &mut [u64; 8], block: &Block, read_index: u32) {
    for (i, word) in acc.iter_mut().enumerate() {
        let turn = (7 * read_index + 1 + 8 * i as u32) % 64;
        *word = word.wrapping_add(read_word(block, i).rotate_left(turn));
    }
}

pub fn step_core<'a>(
    state: &mut State,
    block_count: u64,
    reads: u32,
    key: u64,
    w: u64,
    mut read_value: impl FnMut(u64) -> Option<&'a Block>,
    mut old_value: impl FnMut(u64) -> Option<Block>,
) -> Option<(u64, Block, Block)> {
    apply_round_key(state, key);
    let mut acc = load_state(state);
    for k in 0..reads {
        let block = read_value(next_read_address(&acc, block_count))?;
        absorb_read(&mut acc, block, k);
    }
    permute_state(&mut acc);
    store_state(state, &acc);
    let old = old_value(w)?;
    let new = write_light(state, &old);
    Some((w, old, new))
}

pub const MAX_SWEEP_REFS: u32 = 8;
pub const MAX_SESSION_READS: u32 = 16;

fn sweep_read_count(refs: u32) -> u32 {
    refs.min(MAX_SWEEP_REFS)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepKind {
    Session { reads: u32, start: u64 },
    Sweep { refs: u32, start: u64 },
}

impl StepKind {
    pub fn window_start(&self) -> u64 {
        match *self {
            StepKind::Session { start, .. } | StepKind::Sweep { start, .. } => start,
        }
    }

    pub fn write_position(&self, step: u32, block_count: u64) -> u64 {
        (self.window_start() + step as u64) % block_count
    }

    pub fn reads_at(&self, step: u32) -> u32 {
        match *self {
            StepKind::Session { reads, .. } => reads,
            StepKind::Sweep { refs, start } => {
                if start + step as u64 == 0 {
                    0
                } else {
                    sweep_read_count(refs)
                }
            }
        }
    }
}

pub fn sweep_step_core<'a>(
    state: &mut State,
    index: u64,
    refs: u32,
    key: u64,
    mut read_value: impl FnMut(u64) -> Option<&'a Block>,
    mut old_value: impl FnMut(u64) -> Option<Block>,
) -> Option<(u64, Block, Block)> {
    apply_round_key(state, key);
    if index > 0 && refs > 0 {
        let words = load_state(state);
        let count = sweep_read_count(refs) as usize;
        let mut blocks: [&Block; MAX_SWEEP_REFS as usize] = [&[0u8; BLOCK_BYTES]; MAX_SWEEP_REFS as usize];
        for k in 0..count {
            blocks[k] = read_value(reduce_to_range(words[k], index))?;
        }
        let mut touched = 0u64;
        for block in blocks.iter().take(count) {
            touched ^= read_word(*block, 0);
        }
        std::hint::black_box(touched);
        let mut sum = [0u64; 8];
        for (k, block) in blocks.iter().take(count).enumerate() {
            let turn = (7 * k as u32 + 1) % 64;
            for (w, acc) in sum.iter_mut().enumerate() {
                *acc = acc.wrapping_add(read_word(*block, w).rotate_left(turn));
            }
        }
        let mut s = words;
        for k in 0..8 {
            s[k] ^= sum[k];
        }
        permute_state(&mut s);
        store_state(state, &s);
    }
    let old = old_value(index)?;
    let new = write_light(state, &old);
    Some((index, old, new))
}

pub fn plan_step_core<'a>(
    kind: &StepKind,
    step: u32,
    state: &mut State,
    block_count: u64,
    key: u64,
    read_value: impl FnMut(u64) -> Option<&'a Block>,
    old_value: impl FnMut(u64) -> Option<Block>,
) -> Option<(u64, Block, Block)> {
    match *kind {
        StepKind::Session { reads, start } => {
            step_core(state, block_count, reads, key, (start + step as u64) % block_count, read_value, old_value)
        }
        StepKind::Sweep { refs, start } => sweep_step_core(state, start + step as u64, refs, key, read_value, old_value),
    }
}

pub fn run_steps(arena: &mut Arena, start: State, steps: u64, reads: u32, mix: Mix) -> State {
    run_steps_with_write(arena, start, steps, reads, mix, WriteMix::Blake3)
}

pub fn run_steps_with_write(
    arena: &mut Arena,
    start: State,
    steps: u64,
    reads: u32,
    mix: Mix,
    write_mix: WriteMix,
) -> State {
    let block_count = arena.count;
    let mut state = start;
    for _ in 0..steps {
        for _ in 0..reads {
            let addr = address_from(&state, 0, block_count);
            let block = arena.blocks[addr as usize].0;
            mix_read(&mut state, &block, mix);
        }
        let w = address_from(&state, 1, block_count) as usize;
        let old = arena.blocks[w].0;
        arena.blocks[w].0 = write_block(&mut state, &old, mix, write_mix);
    }
    state
}

pub fn run_steps_interleaved(arenas: &mut [Arena], states: &mut [State], steps: u64, reads: u32) {
    for _ in 0..steps {
        for _ in 0..reads {
            for (arena, state) in arenas.iter().zip(states.iter_mut()) {
                let addr = address_from(state, 0, arena.count);
                let block = arena.blocks[addr as usize].0;
                mix_light(state, &block);
            }
        }
        for (arena, state) in arenas.iter_mut().zip(states.iter_mut()) {
            let w = address_from(state, 1, arena.count) as usize;
            let old = arena.blocks[w].0;
            arena.blocks[w].0 = write_light(state, &old);
        }
    }
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
mod blake3x4;
pub mod driver;
pub mod hold;
#[cfg(not(target_arch = "wasm32"))]
pub mod hold_server;
pub mod merkle;
pub mod parallel;
#[cfg(not(target_arch = "wasm32"))]
pub mod pipeline;
pub mod protocol;
pub mod wire;

#[cfg(target_arch = "wasm32")]
pub mod wasm_api;

#[cfg(test)]
mod tests {
    use super::*;

    fn inverse_quarter_round(s: &mut [u64; 8], a: usize, b: usize, c: usize, d: usize) {
        s[b] = s[b].rotate_right(63) ^ s[c];
        s[c] = s[c].wrapping_sub(s[d]);
        s[d] = s[d].rotate_right(16) ^ s[a];
        s[a] = s[a].wrapping_sub(s[b]);
        s[b] = s[b].rotate_right(24) ^ s[c];
        s[c] = s[c].wrapping_sub(s[d]);
        s[d] = s[d].rotate_right(32) ^ s[a];
        s[a] = s[a].wrapping_sub(s[b]);
    }

    fn inverse_permute(state: &State) -> State {
        let mut s = load_state(state);
        for _ in 0..2 {
            inverse_quarter_round(&mut s, 4, 1, 6, 3);
            inverse_quarter_round(&mut s, 0, 5, 2, 7);
            inverse_quarter_round(&mut s, 4, 5, 6, 7);
            inverse_quarter_round(&mut s, 0, 1, 2, 3);
        }
        let mut out = [0u8; STATE_BYTES];
        store_state(&mut out, &s);
        out
    }

    #[test]
    fn inverse_permutation_undoes_permutation() -> () {
        let mut state = absorb_challenge(&[3u8; STATE_BYTES], &[4u8; 32]);
        let original = state;
        mix_light(&mut state, &[0u8; BLOCK_BYTES]);
        assert_ne!(state, original);
        assert_eq!(inverse_permute(&state), original);
    }

    #[test]
    fn old_block_cannot_be_recovered_from_new_block_and_state() -> () {
        for seed_byte in 1..20u8 {
            let state_before = absorb_challenge(&[seed_byte; STATE_BYTES], &[9u8; 32]);
            let old: Block = *absorb_challenge(&[seed_byte.wrapping_add(100); STATE_BYTES], &[7u8; 32]).first_chunk().unwrap();
            let mut state = state_before;
            let new = write_light(&mut state, &old);
            let undone = inverse_permute(&new);
            let mut recovered = [0u8; BLOCK_BYTES];
            for k in 0..BLOCK_BYTES {
                recovered[k] = undone[k] ^ state_before[k];
            }
            assert_ne!(recovered, old, "seed {seed_byte}");
        }
    }

    fn written_block_and_old(seed_byte: u8) -> (Block, Block) {
        let arena = fill_arena(&[seed_byte; 32], 10);
        let mut state = absorb_challenge(&[0u8; STATE_BYTES], &[seed_byte; 32]);
        let (_, old, new) = step_core(
            &mut state,
            arena.block_count(),
            8,
            round_key(&[seed_byte; 32]),
            seed_byte as u64,
            |a| Some(&arena.blocks()[a as usize]),
            |w| Some(arena.blocks()[w as usize]),
        )
        .unwrap();
        (old, new)
    }

    #[test]
    fn upper_half_of_written_block_is_not_derivable_from_lower_half_and_old() -> () {
        for seed_byte in 1..20u8 {
            let (old, new) = written_block_and_old(seed_byte);
            let mut swapped = [0u8; BLOCK_BYTES];
            swapped[..32].copy_from_slice(&old[32..]);
            swapped[32..].copy_from_slice(&old[..32]);
            let mut guess = [0u8; STATE_BYTES];
            guess[..32].copy_from_slice(&new[..32]);
            mix_light(&mut guess, &swapped);
            assert_ne!(&guess[..32], &new[32..], "seed {seed_byte}");
        }
    }

    fn pseudo_random_acc(counter: &mut u64) -> [u64; 8] {
        let mut acc = [0u64; 8];
        for word in acc.iter_mut() {
            *counter = counter.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = *counter;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *word = z ^ (z >> 31);
        }
        acc
    }

    #[test]
    fn reduce_to_range_matches_wide_multiplication() -> () {
        let mut counter = 5u64;
        let edge_values = [0u64, 1, (1 << 32) - 1, 1 << 32, (1 << 32) + 1, u64::MAX - 1, u64::MAX];
        let mut ranges = vec![1u64, 2, 3, 3000, (1 << 20) + 7, (1 << 32) - 1, 1 << 32, (1 << 32) + 1, u64::MAX];
        for _ in 0..8 {
            ranges.extend(pseudo_random_acc(&mut counter).iter().map(|r| (r >> 32) + 1));
        }
        for &range in &ranges {
            let wide = |value: u64| ((value as u128 * range as u128) >> 64) as u64;
            for &value in &edge_values {
                assert_eq!(reduce_to_range(value, range), wide(value), "value {value} range {range}");
            }
            for _ in 0..5_000 {
                for value in pseudo_random_acc(&mut counter) {
                    assert_eq!(reduce_to_range(value, range), wide(value), "value {value} range {range}");
                }
            }
        }
    }

    #[test]
    fn read_address_is_in_range_uniform_and_sensitive_to_every_bit() -> () {
        let mut counter = 1u64;
        for block_count in [1u64, 3, 3000, (1 << 20) + 7, 1 << 32] {
            for _ in 0..100_000 {
                let acc = pseudo_random_acc(&mut counter);
                assert!(next_read_address(&acc, block_count) < block_count, "block count {block_count}");
            }
        }

        let mut bins = vec![0u64; 3000];
        for _ in 0..300_000 {
            bins[next_read_address(&pseudo_random_acc(&mut counter), 3000) as usize] += 1;
        }
        let chi_squared: f64 = bins.iter().map(|&n| (n as f64 - 100.0).powi(2) / 100.0).sum();
        assert!(chi_squared < 3300.0, "chi squared {chi_squared}");

        let block_count = (1u64 << 20) + 7;
        let mut unchanged = 0u64;
        let mut total = 0u64;
        for _ in 0..200 {
            let acc = pseudo_random_acc(&mut counter);
            let base = next_read_address(&acc, block_count);
            for word in 0..8 {
                for bit in 0..64 {
                    let mut flipped = acc;
                    flipped[word] ^= 1 << bit;
                    if next_read_address(&flipped, block_count) == base {
                        unchanged += 1;
                    }
                    total += 1;
                }
            }
        }
        assert!(unchanged * 100 < total, "unchanged {unchanged} of {total}");
    }
}
