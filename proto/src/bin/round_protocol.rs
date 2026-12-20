use std::time::Instant;

use proto::StepKind;
use proto::protocol::{Client, ServerSession, SweepPlan};

fn challenge_for(round: u32) -> [u8; 64] {
    let mut out = [0u8; 64];
    blake3::Hasher::new().update(&round.to_le_bytes()).finalize_xof().fill(&mut out);
    out
}

fn main() {
    let megabytes: u64 = std::env::args().nth(1).map(|v| v.parse().unwrap()).unwrap_or(256);
    let block_count = megabytes * 1024 * 1024 / 64;
    let session_steps: u32 = std::env::args().nth(2).map(|v| v.parse().unwrap()).unwrap_or(400_000);
    let checks: usize = std::env::args().nth(3).map(|v| v.parse().unwrap()).unwrap_or(8);
    let chunks: u32 = std::env::args().nth(4).map(|v| v.parse().unwrap()).unwrap_or(16);
    let session_rounds: u32 = std::env::args().nth(5).map(|v| v.parse().unwrap()).unwrap_or(3);
    let sweep = SweepPlan {
        chunk_steps: (block_count / 4 / chunks as u64) as u32,
        first_refs: 8,
        second_refs: 4,
    };
    let mut server = ServerSession::new(block_count, 8, session_steps, sweep).unwrap();
    let started = Instant::now();
    let mut client = Client::new(&server.seed(), block_count);
    println!(
        "arena {} MB, zero arena + tree {:.2} s, sweep chunk {} steps x {} rounds per pass",
        megabytes,
        started.elapsed().as_secs_f64(),
        sweep.chunk_steps,
        chunks
    );
    let total_rounds = 2 * chunks + session_rounds;
    let mut sweep_compute = 0.0;
    let mut sweep_commit = 0.0;
    let mut sweep_proof = 0usize;
    let mut sweep_verify = 0.0;
    let fill_started = Instant::now();
    for round in 0..total_rounds {
        let challenge = challenge_for(round);
        let plan = server.begin_round(&challenge).unwrap();
        let t0 = Instant::now();
        client.run_round(&plan, &challenge);
        let t_steps = t0.elapsed().as_secs_f64();
        let t1 = Instant::now();
        let commitment = client.commit();
        let t_commit = t1.elapsed().as_secs_f64();
        let round_checks = server.accept_commitment(commitment, checks);
        let answer = client.answer(&round_checks);
        let t3 = Instant::now();
        let verdict = server.verify(&answer);
        let t_verify = t3.elapsed().as_secs_f64();
        if let Err(e) = &verdict {
            println!("round {round}: REJECTED {e}");
            return;
        }
        match plan.kind {
            StepKind::Sweep { .. } => {
                sweep_compute += t_steps;
                sweep_commit += t_commit;
                sweep_proof += answer.wire_bytes();
                sweep_verify += t_verify;
                if round + 1 == 2 * chunks {
                    println!(
                        "fill (2 passes, {} rounds): compute {:.2} s, commit {:.2} s, wall {:.2} s, proofs {:.0} KB total, server verify {:.1} ms total",
                        2 * chunks,
                        sweep_compute,
                        sweep_commit,
                        fill_started.elapsed().as_secs_f64(),
                        sweep_proof as f64 / 1024.0,
                        sweep_verify * 1e3
                    );
                }
            }
            StepKind::Session { .. } => println!(
                "session round {}: steps {:.3} s | commit {:.3} s | proof {:.0} KB | verify {:.2} ms | client memory {} MB",
                round,
                t_steps,
                t_commit,
                answer.wire_bytes() as f64 / 1024.0,
                t_verify * 1e3,
                client.memory_bytes() >> 20
            ),
        }
    }
}
