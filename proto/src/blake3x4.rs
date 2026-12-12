use core::arch::wasm32::*;

const IV: [u32; 8] = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];
const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const ROOT: u32 = 8;
const KEYED_HASH: u32 = 16;
const BLOCK_LEN: u32 = 64;
const LEAF_TAIL_LEN: u32 = 9;

const fn message_schedule() -> [[usize; 16]; 7] {
    let mut schedule = [[0usize; 16]; 7];
    let mut i = 0;
    while i < 16 {
        schedule[0][i] = i;
        i += 1;
    }
    let mut round = 1;
    while round < 7 {
        let mut i = 0;
        while i < 16 {
            schedule[round][i] = schedule[round - 1][MSG_PERMUTATION[i]];
            i += 1;
        }
        round += 1;
    }
    schedule
}

const SCHEDULE: [[usize; 16]; 7] = message_schedule();

#[inline(always)]
fn rotate_right_16(x: v128) -> v128 {
    i8x16_shuffle::<2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13>(x, x)
}

#[inline(always)]
fn rotate_right_12(x: v128) -> v128 {
    v128_or(u32x4_shr(x, 12), u32x4_shl(x, 20))
}

#[inline(always)]
fn rotate_right_8(x: v128) -> v128 {
    i8x16_shuffle::<1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12>(x, x)
}

#[inline(always)]
fn rotate_right_7(x: v128) -> v128 {
    v128_or(u32x4_shr(x, 7), u32x4_shl(x, 25))
}

#[inline(always)]
fn mix(v: &mut [v128; 16], a: usize, b: usize, c: usize, d: usize, x: v128, y: v128) {
    v[a] = u32x4_add(u32x4_add(v[a], v[b]), x);
    v[d] = rotate_right_16(v128_xor(v[d], v[a]));
    v[c] = u32x4_add(v[c], v[d]);
    v[b] = rotate_right_12(v128_xor(v[b], v[c]));
    v[a] = u32x4_add(u32x4_add(v[a], v[b]), y);
    v[d] = rotate_right_8(v128_xor(v[d], v[a]));
    v[c] = u32x4_add(v[c], v[d]);
    v[b] = rotate_right_7(v128_xor(v[b], v[c]));
}

#[inline(always)]
fn round(v: &mut [v128; 16], m: &[v128; 16], r: usize) {
    let s = &SCHEDULE[r];
    mix(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
    mix(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
    mix(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
    mix(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
    mix(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
    mix(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    mix(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
    mix(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
}

#[inline(always)]
fn compress(cv: &mut [v128; 8], m: &[v128; 16], block_len: u32, flags: u32) {
    let mut v = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        u32x4_splat(IV[0]),
        u32x4_splat(IV[1]),
        u32x4_splat(IV[2]),
        u32x4_splat(IV[3]),
        u32x4_splat(0),
        u32x4_splat(0),
        u32x4_splat(block_len),
        u32x4_splat(flags),
    ];
    round(&mut v, m, 0);
    round(&mut v, m, 1);
    round(&mut v, m, 2);
    round(&mut v, m, 3);
    round(&mut v, m, 4);
    round(&mut v, m, 5);
    round(&mut v, m, 6);
    for i in 0..8 {
        cv[i] = v128_xor(v[i], v[i + 8]);
    }
}

#[inline(always)]
fn transpose(rows: [v128; 4]) -> [v128; 4] {
    let ab_low = i32x4_shuffle::<0, 4, 1, 5>(rows[0], rows[1]);
    let ab_high = i32x4_shuffle::<2, 6, 3, 7>(rows[0], rows[1]);
    let cd_low = i32x4_shuffle::<0, 4, 1, 5>(rows[2], rows[3]);
    let cd_high = i32x4_shuffle::<2, 6, 3, 7>(rows[2], rows[3]);
    [
        i64x2_shuffle::<0, 2>(ab_low, cd_low),
        i64x2_shuffle::<1, 3>(ab_low, cd_low),
        i64x2_shuffle::<0, 2>(ab_high, cd_high),
        i64x2_shuffle::<1, 3>(ab_high, cd_high),
    ]
}

#[inline(always)]
fn load(bytes: &[u8], offset: usize) -> v128 {
    let chunk: &[u8; 16] = bytes[offset..offset + 16].try_into().unwrap();
    unsafe { v128_load(chunk.as_ptr() as *const v128) }
}

#[inline(always)]
fn transposed_words(rows: [[v128; 4]; 4]) -> [v128; 16] {
    let mut m = [u32x4_splat(0); 16];
    for q in 0..4 {
        let words = transpose([rows[0][q], rows[1][q], rows[2][q], rows[3][q]]);
        m[4 * q..4 * q + 4].copy_from_slice(&words);
    }
    m
}

#[inline(always)]
fn finish(cv: &[v128; 8], out: &mut [[u8; 32]; 4]) {
    let low = transpose([cv[0], cv[1], cv[2], cv[3]]);
    let high = transpose([cv[4], cv[5], cv[6], cv[7]]);
    for lane in 0..4 {
        unsafe {
            v128_store(out[lane].as_mut_ptr() as *mut v128, low[lane]);
            v128_store(out[lane][16..].as_mut_ptr() as *mut v128, high[lane]);
        }
    }
}

pub fn leaves(indices: [u64; 4], data: [&[u8; 256]; 4], out: &mut [[u8; 32]; 4]) {
    let mut cv = IV.map(|word| u32x4_splat(word));
    let header = |lane: usize| {
        let first = u64::from_le_bytes(data[lane][..8].try_into().unwrap());
        u64x2(b'L' as u64 | indices[lane] << 8, indices[lane] >> 56 | first << 8)
    };
    let rows = std::array::from_fn(|lane| [header(lane), load(data[lane], 7), load(data[lane], 23), load(data[lane], 39)]);
    compress(&mut cv, &transposed_words(rows), BLOCK_LEN, CHUNK_START);
    for block in 1..4 {
        let rows = std::array::from_fn(|lane| std::array::from_fn(|q| load(data[lane], 64 * block + 16 * q - 9)));
        compress(&mut cv, &transposed_words(rows), BLOCK_LEN, 0);
    }
    let zero = u32x4_splat(0);
    let rows = std::array::from_fn(|lane| {
        let tail = i8x16_shuffle::<7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 16, 16, 16, 16, 16, 16>(load(data[lane], 240), zero);
        [tail, zero, zero, zero]
    });
    compress(&mut cv, &transposed_words(rows), LEAF_TAIL_LEN, CHUNK_END | ROOT);
    finish(&cv, out);
}

pub fn nodes(key: &[u8; 32], left: [&[u8; 32]; 4], right: [&[u8; 32]; 4], out: &mut [[u8; 32]; 4]) {
    let mut cv: [v128; 8] = std::array::from_fn(|i| u32x4_splat(u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap())));
    let rows = std::array::from_fn(|lane| [load(left[lane], 0), load(left[lane], 16), load(right[lane], 0), load(right[lane], 16)]);
    compress(&mut cv, &transposed_words(rows), BLOCK_LEN, KEYED_HASH | CHUNK_START | CHUNK_END | ROOT);
    finish(&cv, out);
}
