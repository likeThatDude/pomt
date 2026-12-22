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
#[repr(C, align(256))]
struct AlignedNode([Block; 4]);

#[derive(Clone)]
pub struct Arena {
    storage: Vec<AlignedNode>,
    count: u64,
}

impl Arena {
    pub fn len(&self) -> usize {
        self.count as usize
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn block(&self, index: u64) -> &Block {
        &self.blocks()[index as usize]
    }

    pub fn bytes(&self) -> usize {
        self.count as usize * BLOCK_BYTES
    }

    pub fn block_count(&self) -> u64 {
        self.count
    }

    pub fn blocks(&self) -> &[Block] {
        unsafe { std::slice::from_raw_parts(self.storage.as_ptr() as *const Block, self.count as usize) }
    }

    pub fn blocks_mut(&mut self) -> &mut [Block] {
        unsafe { std::slice::from_raw_parts_mut(self.storage.as_mut_ptr() as *mut Block, self.count as usize) }
    }

    pub fn set_block(&mut self, index: u64, value: Block) {
        self.blocks_mut()[index as usize] = value;
    }

    pub fn as_bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.storage.as_ptr() as *const u8, self.bytes()) }
    }

    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        let len = self.bytes();
        unsafe { std::slice::from_raw_parts_mut(self.storage.as_mut_ptr() as *mut u8, len) }
    }
}

pub fn absorb_challenge(state: &State, challenge: &Seed) -> State {
    let mut hasher = blake3::Hasher::new_keyed(challenge);
    hasher.update(b"pomt absorb");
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
            storage: vec![AlignedNode([[0u8; BLOCK_BYTES]; 4]); (block_count as usize).div_ceil(4)],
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
    let mut arena = Arena::zeroed(count as u64);
    let blocks = arena.blocks_mut();
    blocks[0] = fill_first_block(seed);
    let first = blocks[0];
    blocks[1] = fill_block(seed, 1, &first, &first);
    for i in 2..count {
        let reference = fill_reference(i as u64, &blocks[i - 2]) as usize;
        blocks[i] = fill_block(seed, i as u64, &blocks[i - 1], &blocks[reference]);
    }
    arena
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
fn pomt_mix(s: &mut [u64; 8]) {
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
    pomt_mix(&mut s);
    store_state(state, &s);
}

pub type SessionId = [u8; 64];
pub type RoundNumber = [u8; 64];
pub type RoundKeys = [u64; 2];

pub fn round_keys(number: &RoundNumber) -> RoundKeys {
    [read_word(number, 0), read_word(number, 1)]
}

pub fn round_start_state(previous: &State, number: &RoundNumber) -> State {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"pomt round start");
    hasher.update(previous);
    hasher.update(number);
    let mut out = [0u8; STATE_BYTES];
    hasher.finalize_xof().fill(&mut out);
    out
}

#[inline(always)]
fn apply_round_keys(state: &mut State, keys: RoundKeys) {
    let first = read_word(state, 0) ^ keys[0];
    let second = read_word(state, 1) ^ keys[1];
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
    pomt_mix(&mut next);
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
    pomt_mix(&mut mixed);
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
    keys: RoundKeys,
    w: u64,
    mut read_value: impl FnMut(u64) -> Option<&'a Block>,
    mut old_value: impl FnMut(u64) -> Option<Block>,
) -> Option<(u64, Block, Block)> {
    apply_round_keys(state, keys);
    let mut acc = load_state(state);
    for k in 0..reads {
        let block = read_value(next_read_address(&acc, block_count))?;
        absorb_read(&mut acc, block, k);
    }
    pomt_mix(&mut acc);
    store_state(state, &acc);
    let old = old_value(w)?;
    let new = write_light(state, &old);
    Some((w, old, new))
}

pub const MAX_SWEEP_REFS: u32 = 8;
pub const MAX_SESSION_READS: u32 = 16;
pub const NODE_LINES: usize = 4;

pub type Node = [Block; NODE_LINES];

fn sweep_read_count(refs: u32) -> u32 {
    refs.min(MAX_SWEEP_REFS)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadRange {
    EarlierNodes,
    AllNodes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepKind {
    Session { reads: u32, start: u64 },
    Sweep { refs: u32, start: u64, read_range: ReadRange },
}

impl StepKind {
    pub fn lines(&self) -> u64 {
        match *self {
            StepKind::Session { .. } => 1,
            StepKind::Sweep { .. } => NODE_LINES as u64,
        }
    }

    pub fn window_start(&self) -> u64 {
        match *self {
            StepKind::Session { start, .. } => start,
            StepKind::Sweep { start, .. } => start * NODE_LINES as u64,
        }
    }

    pub fn write_position(&self, step: u32, block_count: u64) -> u64 {
        (self.window_start() + step as u64 * self.lines()) % block_count
    }

    pub fn reads_at(&self, step: u32) -> u32 {
        match *self {
            StepKind::Session { reads, .. } => reads,
            StepKind::Sweep { refs, start, read_range } => {
                if read_range == ReadRange::EarlierNodes && start + step as u64 == 0 {
                    0
                } else {
                    sweep_read_count(refs)
                }
            }
        }
    }

    pub fn state_after(&self, written: &[Block], labels: &SessionLabels) -> Option<State> {
        match *self {
            StepKind::Session { .. } => written.first().map(state_after_write),
            StepKind::Sweep { .. } => <&Node>::try_from(written).ok().map(|node| state_after_node(node, labels.node)),
        }
    }
}

pub struct Written {
    pub addr: u64,
    pub len: usize,
    pub old: Node,
    pub new: Node,
}

impl Written {
    pub fn old_lines(&self) -> &[Block] {
        &self.old[..self.len]
    }

    pub fn new_lines(&self) -> &[Block] {
        &self.new[..self.len]
    }
}

pub fn sweep_line_step_core<'a>(
    state: &mut State,
    index: u64,
    refs: u32,
    keys: RoundKeys,
    mut read_value: impl FnMut(u64) -> Option<&'a Block>,
    mut old_value: impl FnMut(u64) -> Option<Block>,
) -> Option<(u64, Block, Block)> {
    apply_round_keys(state, keys);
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
        pomt_mix(&mut s);
        store_state(state, &s);
    }
    let old = old_value(index)?;
    let new = write_light(state, &old);
    Some((index, old, new))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionLabels {
    pub lines: [u64; NODE_LINES],
    pub node: u64,
}

pub fn read_session_labels(id: &SessionId) -> SessionLabels {
    SessionLabels {
        lines: std::array::from_fn(|l| read_word(id, l)),
        node: read_word(id, NODE_LINES),
    }
}

#[inline(always)]
fn fold_shift(position: usize, count: usize) -> u32 {
    (64 / count * position + 3) as u32
}

#[inline(always)]
fn add_shifted(sum: &mut [u64; 8], words: &[u64; 8], shift: u32) {
    for (acc, word) in sum.iter_mut().zip(words) {
        *acc = acc.wrapping_add(word.rotate_left(shift));
    }
}

#[inline(always)]
fn pomt_fold(blocks: &[[u64; 8]; NODE_LINES]) -> [u64; 8] {
    let mut folded = [0u64; 8];
    for (k, block) in blocks.iter().enumerate() {
        add_shifted(&mut folded, block, fold_shift(k, NODE_LINES));
    }
    folded
}

pub fn state_after_node(node: &Node, label: u64) -> State {
    let mut s = pomt_fold(&node.each_ref().map(load_state));
    s[7] ^= label;
    pomt_mix(&mut s);
    let mut state = [0u8; STATE_BYTES];
    store_state(&mut state, &s);
    state
}

#[cfg(not(all(target_arch = "wasm32", target_feature = "simd128")))]
#[inline(always)]
fn pomt_mix_pair(a: &mut [u64; 8], b: &mut [u64; 8]) {
    pomt_mix(a);
    pomt_mix(b);
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
#[inline(always)]
fn pomt_mix_pair(a: &mut [u64; 8], b: &mut [u64; 8]) {
    use core::arch::wasm32::*;
    #[inline(always)]
    fn qr(s: &mut [v128; 8], a: usize, b: usize, c: usize, d: usize) {
        s[a] = i64x2_add(s[a], s[b]);
        let t = v128_xor(s[d], s[a]);
        s[d] = i32x4_shuffle::<1, 0, 3, 2>(t, t);
        s[c] = i64x2_add(s[c], s[d]);
        let t = v128_xor(s[b], s[c]);
        s[b] = i8x16_shuffle::<5, 6, 7, 0, 1, 2, 3, 4, 13, 14, 15, 8, 9, 10, 11, 12>(t, t);
        s[a] = i64x2_add(s[a], s[b]);
        let t = v128_xor(s[d], s[a]);
        s[d] = i8x16_shuffle::<6, 7, 0, 1, 2, 3, 4, 5, 14, 15, 8, 9, 10, 11, 12, 13>(t, t);
        s[c] = i64x2_add(s[c], s[d]);
        let t = v128_xor(s[b], s[c]);
        s[b] = v128_or(u64x2_shr(t, 1), i64x2_shl(t, 63));
    }
    let mut s: [v128; 8] = std::array::from_fn(|w| u64x2(a[w], b[w]));
    for _ in 0..2 {
        qr(&mut s, 0, 1, 2, 3);
        qr(&mut s, 4, 5, 6, 7);
        qr(&mut s, 0, 5, 2, 7);
        qr(&mut s, 4, 1, 6, 3);
    }
    for w in 0..8 {
        a[w] = u64x2_extract_lane::<0>(s[w]);
        b[w] = u64x2_extract_lane::<1>(s[w]);
    }
}

pub fn node_step_core<'a>(
    state: &mut State,
    index: u64,
    read_nodes: u64,
    refs: u32,
    keys: RoundKeys,
    labels: &SessionLabels,
    mut read_node: impl FnMut(u64) -> Option<&'a [Block]>,
    mut old_node: impl FnMut(u64) -> Option<Node>,
) -> Option<(u64, Node, Node)> {
    apply_round_keys(state, keys);
    let mut digest = load_state(state);
    pomt_mix(&mut digest);
    let mut sums = [[0u64; 8]; NODE_LINES];
    if read_nodes > 0 && refs > 0 {
        let count = sweep_read_count(refs) as usize;
        let zero: &[Block] = &[[0u8; BLOCK_BYTES]; NODE_LINES];
        let mut nodes: [&[Block]; MAX_SWEEP_REFS as usize] = [zero; MAX_SWEEP_REFS as usize];
        for k in 0..count {
            let node = read_node(reduce_to_range(digest[k], read_nodes))?;
            if node.len() != NODE_LINES {
                return None;
            }
            nodes[k] = node;
        }
        let mut touched = 0u64;
        for node in nodes.iter().take(count) {
            for line in node.iter() {
                touched ^= read_word(line, 0);
            }
        }
        std::hint::black_box(touched);
        let mut shift = fold_shift(0, count);
        let gap = fold_shift(1, count) - shift;
        for node in nodes.iter().take(count) {
            for (sum, line) in sums.iter_mut().zip(node.iter()) {
                add_shifted(sum, &load_state(line), shift);
            }
            shift += gap;
        }
        for (word, read) in digest.iter_mut().zip(pomt_fold(&sums)) {
            *word ^= read;
        }
        pomt_mix(&mut digest);
    }
    let old = old_node(index)?;
    let mut new = [[0u8; BLOCK_BYTES]; NODE_LINES];
    let mut x = [[0u64; 8]; NODE_LINES];
    for l in 0..NODE_LINES {
        for w in 0..8 {
            x[l][w] = digest[w] ^ sums[l][w] ^ read_word(&old[l], w);
        }
        x[l][7] ^= labels.lines[l];
    }
    let mut y = x;
    {
        let (first, second) = y.split_at_mut(2);
        let (a, b) = first.split_at_mut(1);
        pomt_mix_pair(&mut a[0], &mut b[0]);
        let (c, d) = second.split_at_mut(1);
        pomt_mix_pair(&mut c[0], &mut d[0]);
    }
    for l in 0..NODE_LINES {
        for w in 0..8 {
            y[l][w] ^= x[l][w];
        }
        store_state(&mut new[l], &y[l]);
    }
    *state = state_after_node(&new, labels.node);
    Some((index, old, new))
}

pub fn plan_step_core<'a>(
    kind: &StepKind,
    step: u32,
    state: &mut State,
    block_count: u64,
    keys: RoundKeys,
    labels: &SessionLabels,
    mut read_value: impl FnMut(u64, usize) -> Option<&'a [Block]>,
    mut old_value: impl FnMut(u64, usize) -> Option<Node>,
) -> Option<Written> {
    match *kind {
        StepKind::Session { reads, start } => {
            let w = (start + step as u64) % block_count;
            let (addr, old, new) = step_core(
                state,
                block_count,
                reads,
                keys,
                w,
                |a| read_value(a, 1).and_then(|lines| lines.first()),
                |a| old_value(a, 1).map(|lines| lines[0]),
            )?;
            let mut written = Written { addr, len: 1, old: [[0u8; BLOCK_BYTES]; NODE_LINES], new: [[0u8; BLOCK_BYTES]; NODE_LINES] };
            written.old[0] = old;
            written.new[0] = new;
            Some(written)
        }
        StepKind::Sweep { refs, start, read_range } => {
            let lines = NODE_LINES as u64;
            let index = start + step as u64;
            let read_nodes = match read_range {
                ReadRange::EarlierNodes => index,
                ReadRange::AllNodes => block_count / lines,
            };
            let (index, old, new) = node_step_core(
                state,
                index,
                read_nodes,
                refs,
                keys,
                labels,
                |node| read_value(node * lines, NODE_LINES),
                |node| old_value(node * lines, NODE_LINES),
            )?;
            Some(Written { addr: index * lines, len: NODE_LINES, old, new })
        }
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
            let block = arena.blocks()[addr as usize];
            mix_read(&mut state, &block, mix);
        }
        let w = address_from(&state, 1, block_count) as usize;
        let old = arena.blocks()[w];
        arena.blocks_mut()[w] = write_block(&mut state, &old, mix, write_mix);
    }
    state
}

pub fn run_steps_interleaved(arenas: &mut [Arena], states: &mut [State], steps: u64, reads: u32) {
    for _ in 0..steps {
        for _ in 0..reads {
            for (arena, state) in arenas.iter().zip(states.iter_mut()) {
                let addr = address_from(state, 0, arena.count);
                let block = arena.blocks()[addr as usize];
                mix_light(state, &block);
            }
        }
        for (arena, state) in arenas.iter_mut().zip(states.iter_mut()) {
            let w = address_from(state, 1, arena.count) as usize;
            let old = arena.blocks()[w];
            arena.blocks_mut()[w] = write_light(state, &old);
        }
    }
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
mod blake3x4;
pub mod driver;
pub mod feed;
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

    fn inverse_pomt_mix(state: &State) -> State {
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
        assert_eq!(inverse_pomt_mix(&state), original);
    }

    #[test]
    fn old_block_cannot_be_recovered_from_new_block_and_state() -> () {
        for seed_byte in 1..20u8 {
            let state_before = absorb_challenge(&[seed_byte; STATE_BYTES], &[9u8; 32]);
            let old: Block = *absorb_challenge(&[seed_byte.wrapping_add(100); STATE_BYTES], &[7u8; 32]).first_chunk().unwrap();
            let mut state = state_before;
            let new = write_light(&mut state, &old);
            let undone = inverse_pomt_mix(&new);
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
            round_keys(&[seed_byte; 64]),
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

    fn random_node(counter: &mut u64) -> Node {
        std::array::from_fn(|_| {
            let words = pseudo_random_acc(counter);
            let mut line = [0u8; BLOCK_BYTES];
            for (w, word) in words.iter().enumerate() {
                line[w * 8..w * 8 + 8].copy_from_slice(&word.to_le_bytes());
            }
            line
        })
    }

    fn random_state(counter: &mut u64) -> State {
        random_node(counter)[0]
    }

    const TEST_LABELS: SessionLabels = SessionLabels {
        lines: [0x0123_4567_89ab_cdef, 0x2468_ace0_1357_9bdf, 0x0f1e_2d3c_4b5a_6978, 0x9e37_79b9_7f4a_7c15],
        node: 0x5be0_cd19_137e_2179,
    };

    fn run_node(state: &State, index: u64, refs: &[Node], old: &Node) -> (Node, State) {
        run_node_with(&TEST_LABELS, state, index, refs, old)
    }

    fn run_node_with(labels: &SessionLabels, state: &State, index: u64, refs: &[Node], old: &Node) -> (Node, State) {
        let mut s = *state;
        let mut next = 0;
        let (_, _, new) = node_step_core(
            &mut s,
            index,
            index,
            refs.len() as u32,
            [0x1234, 0x5678],
            labels,
            |_| {
                next += 1;
                Some(&refs[next - 1][..])
            },
            |_| Some(*old),
        )
        .unwrap();
        (new, s)
    }

    #[test]
    fn node_step_reads_whole_nodes_at_uniform_addresses_below_the_index() -> () {
        let mut counter = 77u64;
        let refs: Vec<Node> = (0..8).map(|_| random_node(&mut counter)).collect();
        for index in [1u64, 2, 3, 1000, 1 << 20] {
            let mut s = random_state(&mut counter);
            let mut seen = Vec::new();
            node_step_core(&mut s, index, index, 8, [9, 10], &TEST_LABELS, |a| { seen.push(a); Some(&refs[seen.len() - 1][..]) }, |_| Some([[0u8; 64]; 4])).unwrap();
            assert_eq!(seen.len(), 8);
            assert!(seen.iter().all(|&a| a < index), "index {index}: {seen:?}");
        }
        let mut s = random_state(&mut counter);
        assert!(node_step_core(&mut s, 5, 5, 8, [9, 10], &TEST_LABELS, |_| Some(&refs[0][..3]), |_| Some([[0u8; 64]; 4])).is_none());
        let mut s = random_state(&mut counter);
        let mut reads = 0;
        node_step_core(&mut s, 0, 0, 8, [9, 10], &TEST_LABELS, |_| { reads += 1; Some(&refs[0][..]) }, |_| Some([[0u8; 64]; 4])).unwrap();
        assert_eq!(reads, 0);
    }

    #[test]
    fn session_labels_are_the_first_five_little_endian_words_of_the_session_id() -> () {
        let id: SessionId = std::array::from_fn(|b| b as u8);
        let labels = read_session_labels(&id);
        assert_eq!(
            labels.lines,
            [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908, 0x1716_1514_1312_1110, 0x1f1e_1d1c_1b1a_1918]
        );
        assert_eq!(labels.node, 0x2726_2524_2322_2120);
    }

    #[test]
    fn five_session_labels_differ_for_random_seeds() -> () {
        let mut counter = 17u64;
        for _ in 0..1000 {
            let labels = read_session_labels(&random_state(&mut counter));
            let all = [labels.lines[0], labels.lines[1], labels.lines[2], labels.lines[3], labels.node];
            for a in 0..all.len() {
                for b in a + 1..all.len() {
                    assert_ne!(all[a], all[b], "labels {a} and {b}");
                }
            }
        }
    }

    #[test]
    fn node_label_of_the_session_enters_the_next_state() -> () {
        let mut counter = 29u64;
        for _ in 0..20 {
            let labels = read_session_labels(&random_state(&mut counter));
            let other = read_session_labels(&random_state(&mut counter));
            let node = random_node(&mut counter);
            assert_ne!(state_after_node(&node, labels.node), state_after_node(&node, other.node));
            let only_node_differs = SessionLabels { lines: labels.lines, node: other.node };
            let state = random_state(&mut counter);
            let refs: Vec<Node> = (0..8).map(|_| random_node(&mut counter)).collect();
            let (new, next) = run_node_with(&labels, &state, 1 << 20, &refs, &node);
            let (same_new, foreign_next) = run_node_with(&only_node_differs, &state, 1 << 20, &refs, &node);
            assert_eq!(new, same_new);
            assert_ne!(next, foreign_next);
            assert_eq!(next, state_after_node(&new, labels.node));
        }
    }

    #[test]
    fn lines_of_a_node_differ_pairwise_for_any_inputs() -> () {
        let mut counter = 41u64;
        for _ in 0..50 {
            let labels = read_session_labels(&random_state(&mut counter));
            let state = random_state(&mut counter);
            let same = random_node(&mut counter)[0];
            let symmetric_refs: Vec<Node> = (0..8).map(|_| [random_node(&mut counter)[0]; NODE_LINES]).collect();
            let random_refs: Vec<Node> = (0..8).map(|_| random_node(&mut counter)).collect();
            let cases = [
                (0u64, &symmetric_refs, [[0u8; BLOCK_BYTES]; NODE_LINES]),
                (0, &symmetric_refs, [same; NODE_LINES]),
                (1 << 20, &symmetric_refs, [same; NODE_LINES]),
                (1 << 20, &random_refs, random_node(&mut counter)),
            ];
            for (case, (index, refs, old)) in cases.iter().enumerate() {
                let (new, _) = run_node_with(&labels, &state, *index, refs, old);
                for a in 0..NODE_LINES {
                    for b in a + 1..NODE_LINES {
                        assert_ne!(new[a], new[b], "case {case}: lines {a} and {b}");
                    }
                }
            }
        }
    }

    #[test]
    fn nodes_differ_between_sessions_from_the_first_node() -> () {
        let mut counter = 63u64;
        for _ in 0..20 {
            let labels = read_session_labels(&random_state(&mut counter));
            let other = read_session_labels(&random_state(&mut counter));
            let state = random_state(&mut counter);
            let refs: Vec<Node> = (0..8).map(|_| random_node(&mut counter)).collect();
            let old = random_node(&mut counter);
            for (index, old) in [(0u64, [[0u8; BLOCK_BYTES]; NODE_LINES]), (1 << 20, old)] {
                let (new, next) = run_node_with(&labels, &state, index, &refs, &old);
                let (foreign, foreign_next) = run_node_with(&other, &state, index, &refs, &old);
                for l in 0..NODE_LINES {
                    assert_ne!(new[l], foreign[l], "index {index}: line {l}");
                }
                assert_ne!(next, foreign_next, "index {index}: next state");
            }
        }
    }

    #[test]
    fn first_pass_reads_with_round_keys_are_uniform_over_earlier_nodes() -> () {
        let mut counter = 3u64;
        let nodes = 1u64 << 20;
        let index = 1u64 << 12;
        let kind = StepKind::Sweep { refs: 8, start: index, read_range: ReadRange::EarlierNodes };
        let node = [[0u8; BLOCK_BYTES]; NODE_LINES];
        let start = random_state(&mut counter);
        let mut bins = vec![0u64; 64];
        let mut total = 0u64;
        for _ in 0..20_000 {
            let keys = round_keys(&random_state(&mut counter));
            let mut state = start;
            plan_step_core(&kind, 0, &mut state, nodes * NODE_LINES as u64, keys, &TEST_LABELS, |a, _| {
                let read = a / NODE_LINES as u64;
                assert!(read < index, "node {read}");
                bins[(read * 64 / index) as usize] += 1;
                total += 1;
                Some(&node[..])
            }, |_, _| Some(node)).unwrap();
        }
        assert_eq!(total, 160_000);
        let expected = total as f64 / 64.0;
        let chi: f64 = bins.iter().map(|&n| (n as f64 - expected).powi(2) / expected).sum();
        assert!(chi < 150.0, "chi squared {chi}");
    }

    fn read_sweep_nodes(kind: StepKind, block_count: u64, counter: &mut u64) -> Vec<u64> {
        let node = [[0u8; BLOCK_BYTES]; NODE_LINES];
        let mut state = random_state(counter);
        let mut nodes = Vec::new();
        plan_step_core(&kind, 0, &mut state, block_count, [0, 0], &TEST_LABELS, |a, len| {
            assert_eq!((a % NODE_LINES as u64, len), (0, NODE_LINES));
            nodes.push(a / NODE_LINES as u64);
            Some(&node[..])
        }, |_, _| Some(node)).unwrap();
        nodes
    }

    #[test]
    fn second_pass_reads_are_uniform_over_the_whole_arena() -> () {
        let mut counter = 11u64;
        let nodes = 1u64 << 20;
        let index = nodes / 4;
        let kind = StepKind::Sweep { refs: 8, start: index, read_range: ReadRange::AllNodes };
        let mut bins = vec![0u64; 64];
        let mut at_or_after_index = 0u64;
        let mut total = 0u64;
        for _ in 0..20_000 {
            for a in read_sweep_nodes(kind, nodes * NODE_LINES as u64, &mut counter) {
                assert!(a < nodes, "node {a}");
                bins[(a * 64 / nodes) as usize] += 1;
                at_or_after_index += (a >= index) as u64;
                total += 1;
            }
        }
        assert_eq!(total, 160_000);
        let expected = total as f64 / 64.0;
        let chi: f64 = bins.iter().map(|&n| (n as f64 - expected).powi(2) / expected).sum();
        assert!(chi < 150.0, "chi squared {chi}");
        let share = at_or_after_index as f64 / total as f64;
        assert!((0.74..0.76).contains(&share), "share at or after the written node {share}");
    }

    #[test]
    fn first_pass_reads_stay_below_the_written_node() -> () {
        let mut counter = 13u64;
        let nodes = 1u64 << 20;
        let index = nodes / 4;
        let kind = StepKind::Sweep { refs: 8, start: index, read_range: ReadRange::EarlierNodes };
        for _ in 0..2_000 {
            let read = read_sweep_nodes(kind, nodes * NODE_LINES as u64, &mut counter);
            assert_eq!(read.len(), 8);
            assert!(read.iter().all(|&a| a < index), "{read:?}");
        }
    }

    #[test]
    fn second_pass_reads_at_the_first_node_and_first_pass_does_not() -> () {
        let mut counter = 19u64;
        let nodes = 1u64 << 10;
        let cases = [(ReadRange::AllNodes, 8u32, 8usize), (ReadRange::AllNodes, 4, 4), (ReadRange::EarlierNodes, 8, 0)];
        for (read_range, refs, expected) in cases {
            let kind = StepKind::Sweep { refs, start: 0, read_range };
            assert_eq!(kind.reads_at(0) as usize, expected, "{read_range:?} refs {refs}");
            for _ in 0..100 {
                let read = read_sweep_nodes(kind, nodes * NODE_LINES as u64, &mut counter);
                assert_eq!(read.len(), expected, "{read_range:?} refs {refs}");
                assert!(read.iter().all(|&a| a < nodes), "{read:?}");
            }
        }
    }

    #[test]
    fn every_input_bit_changes_every_written_line_and_the_next_state() -> () {
        let mut counter = 5u64;
        for _ in 0..20 {
            let state = random_state(&mut counter);
            let refs: Vec<Node> = (0..8).map(|_| random_node(&mut counter)).collect();
            let old = random_node(&mut counter);
            let (base, base_state) = run_node(&state, 1 << 20, &refs, &old);
            let check = |new: &Node, next: &State, what: &str| {
                for l in 0..NODE_LINES {
                    assert_ne!(new[l], base[l], "{what}: line {l} unchanged");
                }
                assert_ne!(*next, base_state, "{what}: next state unchanged");
            };
            for r in 0..8 {
                for l in 0..NODE_LINES {
                    for bit in [0usize, 100, 511] {
                        let mut changed = refs.clone();
                        changed[r][l][bit / 8] ^= 1 << (bit % 8);
                        let (new, next) = run_node(&state, 1 << 20, &changed, &old);
                        check(&new, &next, &format!("ref {r} line {l} bit {bit}"));
                    }
                }
            }
            for bit in [64usize, 300, 511] {
                let mut changed = state;
                changed[bit / 8] ^= 1 << (bit % 8);
                let (new, next) = run_node(&changed, 1 << 20, &refs, &old);
                check(&new, &next, &format!("state bit {bit}"));
            }
            for l in 0..NODE_LINES {
                let mut changed = old;
                changed[l][7] ^= 0x80;
                let (new, next) = run_node(&state, 1 << 20, &refs, &changed);
                assert_ne!(new[l], base[l], "old line {l}");
                assert_ne!(next, base_state, "old line {l}: next state");
            }
        }
    }

    #[test]
    fn next_addresses_depend_on_every_bit_of_every_written_line() -> () {
        let mut counter = 11u64;
        let (mut unchanged, mut total) = (0u64, 0u64);
        for _ in 0..50 {
            let node = random_node(&mut counter);
            let base = state_after_node(&node, TEST_LABELS.node);
            let base_addrs: Vec<u64> = (0..8).map(|k| reduce_to_range(read_word(&base, k), 1 << 20)).collect();
            for l in 0..NODE_LINES {
                for bit in 0..512 {
                    let mut changed = node;
                    changed[l][bit / 8] ^= 1 << (bit % 8);
                    let next = state_after_node(&changed, TEST_LABELS.node);
                    for k in 0..8 {
                        if reduce_to_range(read_word(&next, k), 1 << 20) == base_addrs[k] {
                            unchanged += 1;
                        }
                        total += 1;
                    }
                }
            }
        }
        assert!(unchanged * 100 < total, "unchanged {unchanged} of {total}");
    }

    #[test]
    fn old_node_cannot_be_recovered_from_new_node_and_inputs() -> () {
        let mut counter = 21u64;
        for _ in 0..20 {
            let state = random_state(&mut counter);
            let refs: Vec<Node> = (0..4).map(|_| random_node(&mut counter)).collect();
            let old = random_node(&mut counter);
            let (new, _) = run_node(&state, 77, &refs, &old);
            let (zero_new, _) = run_node(&state, 77, &refs, &[[0u8; 64]; 4]);
            for l in 0..NODE_LINES {
                let undone = inverse_pomt_mix(&new[l]);
                let zero_undone = inverse_pomt_mix(&zero_new[l]);
                let mut guess = [0u8; 64];
                for k in 0..64 {
                    guess[k] = undone[k] ^ zero_undone[k];
                }
                assert_ne!(guess, old[l], "line {l}");
            }
        }
    }

    const VECTOR_KEYS: RoundKeys = [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210];

    #[test]
    fn round_keys_are_the_first_two_words_of_the_round_number() -> () {
        let number: RoundNumber = std::array::from_fn(|b| b as u8);
        assert_eq!(round_keys(&number), [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908]);
    }

    #[test]
    fn round_start_state_depends_on_every_byte_of_the_previous_state_and_the_number() -> () {
        let previous: State = std::array::from_fn(|b| b as u8);
        let number: RoundNumber = std::array::from_fn(|b| b as u8 + 100);
        let mut seen = std::collections::HashSet::from([round_start_state(&previous, &number)]);
        for k in 0..64 {
            let mut other = previous;
            other[k] ^= 1;
            assert!(seen.insert(round_start_state(&other, &number)), "previous state byte {k}");
            let mut other = number;
            other[k] ^= 1;
            assert!(seen.insert(round_start_state(&previous, &other)), "round number byte {k}");
        }
        assert!(seen.insert(round_start_state(&number, &previous)), "swapped inputs");
    }

    #[test]
    fn round_start_state_matches_the_independent_vector() -> () {
        let previous: State = std::array::from_fn(|b| b as u8);
        let number: RoundNumber = std::array::from_fn(|b| b as u8 + 100);
        let hex: String = round_start_state(&previous, &number).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "e2aabaab101f90798b3434c76dcc869c811a6e9503bde7172f002c198736469a673715b0daf70fb5780155eea77f10f72a82b5120247b00a252d4eee31db4ba9"
        );
    }

    #[test]
    fn changing_one_key_bit_changes_every_read_address() -> () {
        let node = [[0u8; BLOCK_BYTES]; NODE_LINES];
        let read_addresses = |seed_byte: u8, keys: RoundKeys| {
            let mut state = absorb_challenge(&[seed_byte; STATE_BYTES], &[6u8; 32]);
            let mut addresses = Vec::new();
            let read_node = |a| {
                addresses.push(a);
                Some(&node[..])
            };
            node_step_core(&mut state, 1 << 20, 1 << 20, 8, keys, &TEST_LABELS, read_node, |_| Some(node)).unwrap();
            addresses
        };
        for seed_byte in 1..9u8 {
            let base = read_addresses(seed_byte, VECTOR_KEYS);
            assert_eq!(base.len(), 8);
            for (word, bit) in [(0, 0), (0, 17), (0, 63), (1, 0), (1, 17), (1, 63)] {
                let mut keys = VECTOR_KEYS;
                keys[word] ^= 1 << bit;
                let changed = read_addresses(seed_byte, keys);
                let unchanged = base.iter().zip(&changed).filter(|(a, b)| a == b).count();
                assert_eq!(unchanged, 0, "seed {seed_byte} key {word} bit {bit}");
            }
        }
    }

    fn assert_step_vector(index: u64, addresses: &[u64], lines: [&str; NODE_LINES], next_state: &str) {
        let labels = SessionLabels {
            lines: [0x1111_1111_1111_1111, 0x2222_2222_2222_2222, 0x3333_3333_3333_3333, 0x4444_4444_4444_4444],
            node: 0x5555_5555_5555_5555,
        };
        let read_nodes: Vec<Node> = addresses
            .iter()
            .map(|n| std::array::from_fn(|l| std::array::from_fn(|b| (n * 31 + l as u64 * 7 + b as u64 * 13 + 5) as u8)))
            .collect();
        let old: Node = std::array::from_fn(|l| std::array::from_fn(|b| (l * 11 + b * 3 + 1) as u8));
        let mut state: State = std::array::from_fn(|b| b as u8);
        let mut seen = Vec::new();
        let read_node = |a| {
            seen.push(a);
            read_nodes.get(seen.len() - 1).map(|node| &node[..])
        };
        let (_, _, new) = node_step_core(&mut state, index, index, addresses.len().max(1) as u32, VECTOR_KEYS, &labels, read_node, |_| Some(old)).unwrap();
        assert_eq!(seen, addresses);
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(new.map(|line| hex(&line)), lines);
        assert_eq!(hex(&state), next_state);
    }

    #[test]
    fn step_with_reads_matches_the_independent_vector() -> () {
        assert_step_vector(
            1_000_003,
            &[660763, 828298, 945582, 660832, 130966, 25299, 679529, 722206],
            [
                "fe8a9d6e93b5b104f2a190eaec5b78cd6949a47d37f414a9becb6663403781189ed8f5f832d49dde93a21be2a7aedc7933b55ad07f75d5986e92d41dddf8fbf4",
                "8df6c721765f0106df7d724ea9263734545e69d3137b31c97c0600d064e8b9f26cc9ee139f5ee6bf1ad6caf935e4c40e0e51bc2706b1b01c04f562d66cfbacb1",
                "7cb176785292d81c17a5ab89d4689dab6b341fcc72bda9a0a0a9be2f08ba0faccaf4920f9781d316d0c6977f99015b442bcb67703543fb6cf050a726fcdc209f",
                "a0628d26aff20701d46056d116e94b97bb00fd1c0d1c3029f14465fed85b5c21bc040e650c459aea5cc02581f5bf606106cf55c315aa60aa648af9d424e7c03a",
            ],
            "5d3aa8df75a6b17ae2532bf11ef9e973448877c1abce43edbc2bde4c34579047475d46552e10896e8987db1f211d6daf5805f640c7d4d7332714518244945381",
        );
    }

    #[test]
    fn step_with_four_reads_matches_the_independent_vector() -> () {
        assert_step_vector(
            1_000_003,
            &[660763, 828298, 945582, 660832],
            [
                "b26ff9c61c14bc31faf396367c33f9c62736b6aec68f0de9fdcec8c38c93fb77c1b6657b682733915947b1df39766d4190e3d58ea04e4880033695233ae83ce8",
                "beb3a8e947a59846a2c4366566f34b54ee8772aebd9f7fa1dec433ce845cbaefb377b2bbff9184b13982e02143739e20c28b2b4e6c26a4dd450c7ffde3d0b281",
                "f05b564b17dc1af474eef9048fdcd10f0bb37b3b9389fa9410befbe28c5f6626e5bef9647c8aa1336e64eee63b3c9dba609db236ecc8dc36ed016000a8156d4c",
                "dd793ad9848ada43c990695d14a53387029e137a189b68e62994ca4c445591b7dee5e6f90bc166f8b37f2cb9154aaade4398add12ed04d18f39de997ce77ad23",
            ],
            "c3efa7b49aa03c9b56702ab7336d316d0df54a408a52143847afbe4b3bf404a6b946d184858f9c28dbbbc8d6bbc90fe322ffe5f8f5d6005deed76b490dd2e492",
        );
    }

    #[test]
    fn fold_shifts_are_distinct_and_never_zero() -> () {
        assert_eq!([0, 1, 2, 3].map(|k| fold_shift(k, 4)), [3, 19, 35, 51]);
        for count in 1..=MAX_SWEEP_REFS as usize {
            let shifts: std::collections::HashSet<u32> = (0..count).map(|k| fold_shift(k, count) % 64).collect();
            assert_eq!(shifts.len(), count, "{count} inputs");
            assert!(!shifts.contains(&0), "{count} inputs");
        }
    }

    #[test]
    fn step_without_reads_matches_the_independent_vector() -> () {
        assert_step_vector(
            0,
            &[],
            [
                "932d2e0a76fd47ec20cf3db84bbed49d3081dc14509c899a03521fff0b5a72263b72c5cb6b0b6cc28ddf7c11f88b7718a55766fcc72af81bc15e1bd1b25d3d28",
                "71182c3279b2cf925fdd76f67261b92c5096e85a0c4c437eea60d19c42d76b69a14691c273e760db419d64b2a05d69edf9a08a75a15b230ced1fcfa8f563d5d7",
                "424eacf224aa05fa0c6c0eb300750fd928a354d09adba20207a174fcf9db19bda87dd0e39a2397a6c3d7974b352399e3f386f0aec4b571a6cc8db7c871fcaa83",
                "ec1881a6171c5b8ef10ed154d940e7830a2bf7314ae1246a92aea31d195892f4e3d7e7b34d168738eb891a63fbb18d7a788eb9d17570ea476489bc433f5cbd34",
            ],
            "2f41cf7bb4b73a2696369fad07bed87459f4a695abcdb9efe62771241989940095d2f8a2e42d8d85524bf75c46b178adafc170ef34607a9929096a180c055d6e",
        );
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
