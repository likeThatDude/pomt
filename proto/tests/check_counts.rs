// Audit 2026-12-13 (В-1): the random part of the fill checks is the only coverage of inner steps; pin its size.
use std::collections::BTreeSet;

use proto::protocol::{Commitment, ServerSession, SweepPlan};

#[test]
fn fill_round_gets_first_last_and_the_requested_random_steps() {
    let sweep = SweepPlan { chunk_steps: 256, first_refs: 8, second_refs: 4 };
    for _ in 0..20 {
        let mut server = ServerSession::new(1 << 12, 8, 1024, sweep).unwrap();
        let plan = server.begin_round(&[5u8; 32]).unwrap();
        let checks = server.accept_commitment(Commitment { final_state: [0u8; 64], arena_root: [0u8; 32] }, 3);
        let distinct: BTreeSet<u32> = checks.steps.iter().copied().collect();
        assert_eq!(distinct.len(), 5, "{:?}", checks.steps);
        assert!(distinct.contains(&0) && distinct.contains(&(plan.steps - 1)));
    }
}
