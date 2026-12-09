use std::time::Instant;

fn main() {
    let n = 2_000_000u64;
    let blocks = [[7u8; 64]; 4];
    let started = Instant::now();
    let mut acc = 0u8;
    for i in 0..n {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"L");
        hasher.update(&i.to_le_bytes());
        for b in &blocks {
            hasher.update(b);
        }
        acc ^= hasher.finalize().as_bytes()[0];
    }
    let streaming = started.elapsed().as_nanos() as f64 / n as f64;
    let started = Instant::now();
    let mut buf = [0u8; 265];
    for i in 0..n {
        buf[0] = b'L';
        buf[1..9].copy_from_slice(&i.to_le_bytes());
        for (k, b) in blocks.iter().enumerate() {
            buf[9 + 64 * k..9 + 64 * (k + 1)].copy_from_slice(b);
        }
        acc ^= blake3::hash(&buf).as_bytes()[0];
    }
    let oneshot = started.elapsed().as_nanos() as f64 / n as f64;
    std::hint::black_box(acc);
    println!("leaf hash 265 B: Hasher {streaming:.1} ns, blake3::hash {oneshot:.1} ns");
}
