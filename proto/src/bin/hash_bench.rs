use std::time::Instant;

fn main() {
    let n: u64 = 5_000_000;
    let mut state = [1u8; 32];
    let block = [9u8; 64];
    let started = Instant::now();
    for _ in 0..n {
        state = *blake3::keyed_hash(&state, &block).as_bytes();
    }
    let keyed = started.elapsed().as_nanos() as f64 / n as f64;
    let started = Instant::now();
    let mut out = [0u8; 64];
    for _ in 0..n {
        let mut hasher = blake3::Hasher::new_keyed(&state);
        hasher.update(&out);
        hasher.finalize_xof().fill(&mut out);
        state[0] ^= out[0];
    }
    let xof = started.elapsed().as_nanos() as f64 / n as f64;
    std::hint::black_box((state, out));
    println!("blake3 keyed_hash 64B -> 32B: {:.1} ns", keyed);
    println!("blake3 keyed xof 64B -> 64B: {:.1} ns", xof);
}
