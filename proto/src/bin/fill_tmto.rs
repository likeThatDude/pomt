use std::collections::HashMap;

use proto::{fill_arena, fill_reference};

struct Cost {
    hashes: u64,
    depth: u32,
}

fn recompute_cost(
    index: u64,
    blocks: &[[u8; 64]],
    kept: &dyn Fn(u64) -> bool,
    knows_reference: bool,
    memo: &mut HashMap<u64, (u64, u32)>,
    budget: &mut u64,
) -> Option<(u64, u32)> {
    if kept(index) {
        return Some((0, 0));
    }
    if let Some(&cached) = memo.get(&index) {
        return Some(cached);
    }
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    let result = if index < 2 {
        (1, 1)
    } else {
        let before_previous = if knows_reference {
            (0, 0)
        } else {
            recompute_cost(index - 2, blocks, kept, knows_reference, memo, budget)?
        };
        let previous = recompute_cost(index - 1, blocks, kept, knows_reference, memo, budget)?;
        let reference = fill_reference(index, &blocks[index as usize - 2]);
        let referenced = recompute_cost(reference, blocks, kept, knows_reference, memo, budget)?;
        let hashes = 1 + before_previous.0 + previous.0 + referenced.0;
        let depth = 1 + before_previous.1.max(previous.1).max(referenced.1 + 1);
        (hashes, depth)
    };
    memo.insert(index, result);
    Some(result)
}

fn evaluate(name: &str, blocks: &[[u8; 64]], kept: &dyn Fn(u64) -> bool, knows_reference: bool) {
    let n = blocks.len() as u64;
    let mut costs: Vec<Cost> = Vec::new();
    let mut failed = 0u64;
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut kept_count = 0u64;
    for i in 0..n {
        if kept(i) {
            kept_count += 1;
        }
    }
    for _ in 0..20000 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let index = (state >> 11) % n;
        if kept(index) {
            continue;
        }
        let mut memo = HashMap::new();
        let mut budget = 100_000u64;
        match recompute_cost(index, blocks, kept, knows_reference, &mut memo, &mut budget) {
            Some((hashes, depth)) => costs.push(Cost { hashes, depth }),
            None => failed += 1,
        }
    }
    costs.sort_by_key(|c| c.hashes);
    let mean_h = costs.iter().map(|c| c.hashes).sum::<u64>() as f64 / costs.len().max(1) as f64;
    let mean_d = costs.iter().map(|c| c.depth as u64).sum::<u64>() as f64 / costs.len().max(1) as f64;
    let p50 = costs.get(costs.len() / 2).map_or(0, |c| c.hashes);
    let p99 = costs.get(costs.len() * 99 / 100).map_or(0, |c| c.hashes);
    println!(
        "{:<28} kept={:5.1}%  dropped-block recompute: mean {:8.1} hashes (p50 {:5}, p99 {:7}), mean sequential depth {:6.1}, over-budget {}",
        name,
        kept_count as f64 * 100.0 / n as f64,
        mean_h,
        p50,
        p99,
        mean_d,
        failed
    );
}

fn run_all() {
    let log_blocks: u32 = std::env::args().nth(1).map(|v| v.parse().unwrap()).unwrap_or(20);
    let arena = fill_arena(&[3u8; 32], log_blocks);
    let blocks = arena.blocks();
    for knows_reference in [false, true] {
        println!("--- attacker also stores reference index of dropped blocks (4 B each): {}", knows_reference);
        evaluate("keep every 2nd", blocks, &|i| i % 2 == 0, knows_reference);
        evaluate("keep every 4th", blocks, &|i| i % 4 == 0, knows_reference);
        evaluate("keep 2 of every 3", blocks, &|i| i % 3 != 2, knows_reference);
        evaluate("keep 3 of every 4", blocks, &|i| i % 4 != 3, knows_reference);
    }
}

fn main() {
    std::thread::Builder::new()
        .stack_size(2 << 30)
        .spawn(run_all)
        .unwrap()
        .join()
        .unwrap();
}
