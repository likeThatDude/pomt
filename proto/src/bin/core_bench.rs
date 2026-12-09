use std::time::Instant;

use proto::{Mix, fill_arena, run_steps};

fn measure_mode(arena: &mut proto::Arena, mix: Mix, steps: u64, reads: u32) -> f64 {
    let start_state = [7u8; 64];
    run_steps(arena, start_state, steps / 10, reads, mix);
    let started = Instant::now();
    let end_state = run_steps(arena, start_state, steps, reads, mix);
    let ns = started.elapsed().as_nanos() as f64 / steps as f64;
    std::hint::black_box(end_state);
    ns
}

fn main() {
    let log_blocks: u32 = std::env::args().nth(1).map(|v| v.parse().unwrap()).unwrap_or(24);
    let reads: u32 = std::env::args().nth(2).map(|v| v.parse().unwrap()).unwrap_or(8);
    let seed = [42u8; 32];
    let started = Instant::now();
    let mut arena = fill_arena(&seed, log_blocks);
    let fill_s = started.elapsed().as_secs_f64();
    println!(
        "arena={} MB blocks=2^{} fill={:.2} s ({:.0} ns/block) reads/step={}",
        arena.bytes() >> 20,
        log_blocks,
        fill_s,
        fill_s * 1e9 / arena.len() as f64,
        reads
    );
    for mix in [Mix::ChaseOnly, Mix::Light, Mix::Blake3] {
        let ns = measure_mode(&mut arena, mix, 1_000_000, reads);
        println!(
            "mix={:<9?} step={:7.1} ns  per access={:6.1} ns",
            mix,
            ns,
            ns / (reads as f64 + 1.0)
        );
    }
}
