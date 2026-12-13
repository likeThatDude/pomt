use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
#[cfg(target_os = "macos")]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use proto::{Arena, Seed, State, fill_arena, run_round};

const READS: u32 = 8;

fn open_uncached(path: &Path, write: bool) -> File {
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .create(write)
        .truncate(false)
        .open(path)
        .unwrap();
    #[cfg(target_os = "macos")]
    unsafe {
        libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1);
    }
    file
}

fn save_arena(arena: &Arena, path: &Path) {
    let mut file = open_uncached(path, true);
    file.seek(SeekFrom::Start(0)).unwrap();
    file.write_all(arena.as_bytes()).unwrap();
    file.sync_data().unwrap();
}

fn load_arena(arena: &mut Arena, path: &Path) {
    let mut file = open_uncached(path, false);
    file.read_exact(arena.as_bytes_mut()).unwrap();
}

fn measure_ssd(arena: &mut Arena, path: &Path) {
    let started = Instant::now();
    save_arena(arena, path);
    let save_s = started.elapsed().as_secs_f64();
    let started = Instant::now();
    load_arena(arena, path);
    let load_s = started.elapsed().as_secs_f64();
    let mb = arena.bytes() as f64 / 1048576.0;
    println!("SSD save {:.0} MB: {:.3} s ({:.0} MB/s)", mb, save_s, mb / save_s);
    println!("SSD load {:.0} MB: {:.3} s ({:.0} MB/s)", mb, load_s, mb / load_s);
    let file = open_uncached(path, false);
    let mut buf = [0u8; 64];
    let samples = 3000u64;
    let blocks = arena.len() as u64;
    let mut offset = 12345u64;
    let started = Instant::now();
    for _ in 0..samples {
        offset = (offset.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407) >> 1) % blocks;
        file.read_exact_at(&mut buf, offset * 64).unwrap();
        offset ^= buf[0] as u64;
    }
    let us = started.elapsed().as_secs_f64() * 1e6 / samples as f64;
    println!(
        "SSD dependent random 64B read: {:.1} us  => one step (9 reads) ~ {:.0} us, vs ~0.94 us in RAM",
        us,
        us * 9.0
    );
}

struct TempFiles {
    paths: Vec<PathBuf>,
}

impl Drop for TempFiles {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct Session {
    path: PathBuf,
    state: State,
    challenge: Seed,
    deadline: Instant,
    rounds_done: u32,
    failed: bool,
}

fn next_challenge(seed: u64, round: u32) -> Seed {
    let mut input = [0u8; 12];
    input[..8].copy_from_slice(&seed.to_le_bytes());
    input[8..].copy_from_slice(&round.to_le_bytes());
    *blake3::hash(&input).as_bytes()
}

fn simulate(arena: &mut Arena, dir: &Path, sessions_count: usize, rounds: u32, steps: u64, window: Duration) -> (u32, u32, f64) {
    let mut sessions: Vec<Session> = (0..sessions_count)
        .map(|i| {
            let path = dir.join(format!("session_{i}.bin"));
            Session {
                path,
                state: [i as u8; 64],
                challenge: next_challenge(i as u64, 0),
                deadline: Instant::now(),
                rounds_done: 0,
                failed: false,
            }
        })
        .collect();
    let _cleanup = TempFiles {
        paths: sessions.iter().map(|s| s.path.clone()).collect(),
    };
    for (i, session) in sessions.iter().enumerate() {
        let fresh = fill_arena(&[i as u8 + 100; 32], arena.len().trailing_zeros());
        save_arena(&fresh, &session.path);
    }
    load_arena(arena, &sessions[0].path);
    let mut resident: Option<usize> = Some(0);
    let started = Instant::now();
    for session in sessions.iter_mut() {
        session.deadline = Instant::now() + window;
    }
    loop {
        let pick = sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.failed && s.rounds_done < rounds)
            .min_by_key(|(_, s)| s.deadline)
            .map(|(i, _)| i);
        let Some(i) = pick else { break };
        if resident != Some(i) {
            if let Some(j) = resident {
                save_arena(arena, &sessions[j].path);
            }
            load_arena(arena, &sessions[i].path);
            resident = Some(i);
        }
        let session = &mut sessions[i];
        session.state = run_round(arena, &session.state, &session.challenge, steps, READS);
        let now = Instant::now();
        if now > session.deadline {
            session.failed = true;
            continue;
        }
        session.rounds_done += 1;
        session.challenge = next_challenge(i as u64, session.rounds_done);
        session.deadline = now + window;
    }
    let passed = sessions.iter().filter(|s| !s.failed).count() as u32;
    let rounds_total: u32 = sessions.iter().map(|s| s.rounds_done).sum();
    (passed, rounds_total, started.elapsed().as_secs_f64())
}

fn main() {
    let log_blocks: u32 = std::env::args().nth(1).map(|v| v.parse().unwrap()).unwrap_or(24);
    let steps: u64 = std::env::args().nth(2).map(|v| v.parse().unwrap()).unwrap_or(500_000);
    let rounds: u32 = std::env::args().nth(3).map(|v| v.parse().unwrap()).unwrap_or(10);
    let dir = PathBuf::from(std::env::var("PARK_DIR").unwrap_or_else(|_| "/tmp".to_string()));
    let mut arena = fill_arena(&[1u8; 32], log_blocks);
    {
        let probe = TempFiles {
            paths: vec![dir.join("ssd_probe.bin")],
        };
        measure_ssd(&mut arena, &probe.paths[0]);
    }
    let warm = run_round(&mut arena, &[0u8; 64], &[1u8; 32], steps, READS);
    std::hint::black_box(warm);
    let started = Instant::now();
    let probe = run_round(&mut arena, &[0u8; 64], &[2u8; 32], steps, READS);
    std::hint::black_box(probe);
    let honest = started.elapsed();
    println!(
        "honest round: {} steps in {:.3} s (arena {} MB)",
        steps,
        honest.as_secs_f64(),
        arena.bytes() >> 20
    );
    for slack in [1.25f64, 2.0, 3.0, 5.0, 7.0] {
        let window = honest.mul_f64(slack);
        for sessions_count in [1usize, 2, 3] {
            let (passed, rounds_total, elapsed) = simulate(&mut arena, &dir, sessions_count, rounds, steps, window);
            println!(
                "window={:.2}x ({:.3} s) sessions_per_RAM_slot={} passed={}/{} rounds_done={} elapsed={:.1} s",
                slack,
                window.as_secs_f64(),
                sessions_count,
                passed,
                sessions_count,
                rounds_total,
                elapsed
            );
        }
    }
}
