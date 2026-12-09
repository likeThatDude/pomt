use std::time::Instant;

use proto::{Arena, Mix, State, WriteMix, fill_arena, run_steps_interleaved, run_steps_with_write};

fn fill_arenas(count: usize, log_blocks: u32) -> Vec<Arena> {
    (0..count)
        .map(|i| fill_arena(&[i as u8 + 1; 32], log_blocks))
        .collect()
}

fn measure_write_modes(log_blocks: u32) {
    let mut arena = fill_arena(&[3u8; 32], log_blocks);
    for (mix, write_mix) in [
        (Mix::Light, WriteMix::Blake3),
        (Mix::Light, WriteMix::Light),
        (Mix::ChaseOnly, WriteMix::Light),
    ] {
        let steps = 1_000_000u64;
        run_steps_with_write(&mut arena, [1u8; 64], steps / 10, 8, mix, write_mix);
        let started = Instant::now();
        let out = run_steps_with_write(&mut arena, [1u8; 64], steps, 8, mix, write_mix);
        std::hint::black_box(out);
        let ns = started.elapsed().as_nanos() as f64 / steps as f64;
        println!("read={:<9?} write={:<6?} step={:7.1} ns", mix, write_mix, ns);
    }
}

fn measure_interleaved(log_blocks: u32, sessions_per_thread: usize, threads: usize) {
    let steps = 300_000u64;
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            std::thread::spawn(move || {
                let mut arenas = fill_arenas(sessions_per_thread, log_blocks);
                let mut states: Vec<State> = (0..sessions_per_thread).map(|i| [i as u8; 64]).collect();
                run_steps_interleaved(&mut arenas, &mut states, steps / 10, 8);
                let started = Instant::now();
                run_steps_interleaved(&mut arenas, &mut states, steps, 8);
                let elapsed = started.elapsed().as_secs_f64();
                std::hint::black_box(&states);
                elapsed
            })
        })
        .collect();
    let worst = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .fold(0.0f64, f64::max);
    let sessions = sessions_per_thread * threads;
    println!(
        "threads={:2} sessions/thread={:2} total sessions={:3} memory={:5} MB  per-session step={:7.1} ns  total={:6.2} M steps/s",
        threads,
        sessions_per_thread,
        sessions,
        (sessions << (log_blocks + 6)) >> 20,
        worst * 1e9 / steps as f64,
        sessions as f64 * steps as f64 / worst / 1e6
    );
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "write".to_string());
    if mode == "write" {
        measure_write_modes(24);
        return;
    }
    let log_blocks: u32 = std::env::args().nth(2).map(|v| v.parse().unwrap()).unwrap_or(22);
    for (threads, per_thread) in [(1, 1), (1, 4), (1, 8), (1, 16), (2, 8), (4, 8), (8, 4), (10, 3)] {
        measure_interleaved(log_blocks, per_thread, threads);
    }
}
