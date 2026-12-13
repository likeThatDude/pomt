use std::collections::BTreeSet;

use proto::hold::{HoldClient, HoldParams, mini_absorb, mini_key, tag_key, tag_of};
use proto::hold_server::{HoldConfig, HoldServer};
use proto::merkle::{Hash, HashTree, LEAF_BLOCKS, collect_multiproof, collect_window_proof, hash_leaf};
use proto::pipeline::ToClient;
use proto::protocol::{Answer, Client, Commitment, LeafOpening, RoundPlan, StepProof, TreeProofs, TreeSide, collect_claims, initial_state, write_window, written_before};
use proto::{Block, Seed, State, fill_arena, plan_step_core};
use proto::protocol::lines_to_node;

const LOG_BLOCKS: u32 = 13;
const BC: u64 = 1 << LOG_BLOCKS;
const SEED: Seed = [7u8; 32];

fn config() -> HoldConfig {
    HoldConfig {
        reads: 8,
        macro_steps: 1000,
        mini_steps: 125,
        random_checks: 3,
        boundary_checks: 7,
        period_ms: 10.0,
        max_in_flight: 64,
        max_unverified_macros: 3,
        window_min_ms: 60.0,
        window_max_ms: 600.0,
        median_factor: 1.5,
        warmup_tags: 16,
        fee_per_s: 1.0,
        fee_base_ms: 60.0,
        stretch_max: 11.0,
        hard_ms: 3000.0,
        answer_ms: 2000.0,
        hold_ms: 1500.0,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Reads {
    Honest,
    Stale,
    Folded,
}

struct Trace {
    plan: RoundPlan,
    first_mini: u64,
    start_state: State,
    old: Vec<Block>,
    new: Vec<Block>,
    final_state: State,
    reads: Vec<Vec<(TreeSide, u64)>>,
}

struct Sim {
    arena: Vec<Block>,
    state: State,
    params: HoldParams,
    tag_key: Seed,
    mode: Reads,
    trace: Option<Trace>,
}

impl Sim {
    fn run_mini(&mut self, mini: u64, challenge: &Seed) -> Hash {
        let p = self.params;
        let per = p.minis_per_macro();
        let position = mini % per;
        if position == 0 {
            self.trace = Some(Trace {
                plan: p.macro_plan(mini / per),
                first_mini: mini,
                start_state: self.state,
                old: self.arena.clone(),
                new: Vec::new(),
                final_state: [0; 64],
                reads: Vec::new(),
            });
        }
        let trace = self.trace.as_mut().unwrap();
        let plan = trace.plan;
        let key = mini_key(challenge, mini);
        let mut state = mini_absorb(&self.state, challenge, mini);
        let first = position as u32 * p.mini_steps;
        let window = write_window(&plan, BC);
        for j in first..first + p.mini_steps {
            let mut specs = Vec::new();
            let arena = &self.arena;
            let old = &trace.old;
            let mode = self.mode;
            let written = plan_step_core(
                &plan.kind,
                j,
                &mut state,
                BC,
                key,
                |a, _| {
                    let honest_side = if written_before(a, j, &plan, BC) { TreeSide::New } else { TreeSide::Old };
                    match mode {
                        Reads::Honest => {
                            specs.push((honest_side, a));
                            Some(std::slice::from_ref(&arena[a as usize]))
                        }
                        Reads::Stale => {
                            specs.push((TreeSide::Old, a));
                            Some(std::slice::from_ref(&old[a as usize]))
                        }
                        Reads::Folded => {
                            let a2 = a % (BC / 2);
                            if honest_side == TreeSide::Old && !window.contains(a2) && !window.contains(a) {
                                specs.push((TreeSide::Old, a2));
                                Some(std::slice::from_ref(&old[a2 as usize]))
                            } else {
                                specs.push((honest_side, a));
                                Some(std::slice::from_ref(&arena[a as usize]))
                            }
                        }
                    }
                },
                |w, _| Some(lines_to_node(std::slice::from_ref(&arena[w as usize]))),
            )
            .unwrap();
            self.arena[written.addr as usize] = written.new[0];
            trace.reads.push(specs);
        }
        self.state = state;
        let last = plan.kind.write_position(first + p.mini_steps - 1, BC);
        if position + 1 == per {
            trace.new = self.arena.clone();
            trace.final_state = self.state;
        }
        tag_of(&self.tag_key, mini, &self.arena[last as usize])
    }
}

fn leaf(blocks: &[Block], i: u64) -> Vec<Block> {
    blocks[i as usize * LEAF_BLOCKS..(i as usize + 1) * LEAF_BLOCKS].to_vec()
}

fn tree(blocks: &[Block]) -> HashTree {
    let n = blocks.len() as u64 / LEAF_BLOCKS as u64;
    HashTree::from_leaves((0..n).map(|i| hash_leaf(i, &leaf(blocks, i))).collect())
}

struct Forge<'a> {
    commit_new: &'a [Block],
    open_new: &'a [Block],
    window_old_from_commit: bool,
}

fn build_answer(t: &Trace, checks: &[u32], f: &Forge) -> Answer {
    let old_tree = tree(&t.old);
    let new_tree = tree(f.commit_new);
    let open = |side: TreeSide, addr: u64| {
        let l = addr / LEAF_BLOCKS as u64;
        LeafOpening {
            side,
            leaf: l,
            blocks: match side {
                TreeSide::Old => leaf(&t.old, l),
                TreeSide::New => leaf(f.open_new, l),
            },
        }
    };
    let steps: Vec<StepProof> = checks
        .iter()
        .map(|&j| {
            let w = t.plan.kind.write_position(j, BC);
            StepProof {
                index: j,
                before: (j > 0).then(|| open(TreeSide::New, t.plan.kind.write_position(j - 1, BC))),
                reads: t.reads[j as usize].iter().map(|&(s, a)| open(s, a)).collect(),
                old: open(TreeSide::Old, w),
                after: open(TreeSide::New, w),
            }
        })
        .collect();
    let claims = collect_claims(&steps).expect("consistent claims");
    let leaves = BC / LEAF_BLOCKS as u64;
    let proofs = TreeProofs {
        old_arena: collect_multiproof(leaves, &claims.old_arena.keys().copied().collect::<BTreeSet<_>>(), |d, i| old_tree.node(d, i)),
        new_arena: collect_multiproof(leaves, &claims.new_arena.keys().copied().collect::<BTreeSet<_>>(), |d, i| new_tree.node(d, i)),
    };
    let old_src = if f.window_old_from_commit { &new_tree } else { &old_tree };
    let window = collect_window_proof(
        &write_window(&t.plan, BC),
        |d, i| old_src.node(d, i),
        |d, i| new_tree.node(d, i),
        |l| leaf(&t.old, l),
        |l| leaf(f.commit_new, l),
    );
    Answer { steps, window, proofs }
}

fn fresh_source() -> impl FnMut() -> Seed {
    let mut n = 0u64;
    move || {
        n += 1;
        *blake3::hash(&n.to_le_bytes()).as_bytes()
    }
}

struct Run {
    server: HoldServer,
    sim: Sim,
    now: f64,
    fresh: Box<dyn FnMut() -> Seed>,
    inbox: Vec<ToClient>,
}

fn start(mode: Reads, cfg: HoldConfig) -> (Run, HoldClient) {
    let arena = fill_arena(&SEED, LOG_BLOCKS);
    let blocks = arena.blocks().to_vec();
    let fill = Client::from_arena(arena, &SEED);
    let root = fill.arena_root();
    let params = cfg.params(BC);
    let real = HoldClient::from_fill(fill, &SEED, params).unwrap();
    let mut fresh: Box<dyn FnMut() -> Seed> = Box::new(fresh_source());
    let mut server = HoldServer::new(cfg, BC, &SEED, root, initial_state(&SEED), 0.0);
    let inbox = server.release_due(0.0, &mut *fresh);
    let sim = Sim {
        arena: blocks,
        state: initial_state(&SEED),
        params,
        tag_key: tag_key(&SEED),
        mode,
        trace: None,
    };
    (Run { server, sim, now: 0.0, fresh, inbox }, real)
}

fn done(out: &[ToClient]) -> Option<String> {
    out.iter().find_map(|m| match m {
        ToClient::Done { accepted, detail } => Some(format!("{accepted}: {detail}")),
        _ => None,
    })
}

fn play_macro0(
    run: &mut Run,
    mut real: Option<&mut HoldClient>,
    commit: impl FnOnce(&Trace) -> Commitment,
    answer: impl FnOnce(&Trace, &[u32]) -> Answer,
) -> Result<(), String> {
    let per = run.sim.params.minis_per_macro();
    let mut tagged = 0;
    while tagged < per {
        let messages = std::mem::take(&mut run.inbox);
        if messages.is_empty() {
            run.now += 10.0;
            assert!(run.now < 100_000.0, "runaway");
            run.inbox = if run.server.outcome().is_some() {
                run.server.release_due(run.now, &mut *run.fresh)
            } else {
                run.server.tick(run.now, &mut *run.fresh)
            };
            continue;
        }
        for m in messages {
            if let ToClient::Mini { index, challenge, .. } = m {
                if index >= per {
                    continue;
                }
                let tag = run.sim.run_mini(index, &challenge);
                if let Some(c) = real.as_deref_mut() {
                    let (g, real_tag) = c.run_mini(&challenge).unwrap();
                    assert_eq!((g, real_tag), (index, tag), "model diverges from the real client");
                }
                let out = run.server.on_tag(index, tag, run.now, &mut *run.fresh);
                if let Some(d) = done(&out) {
                    return Err(d);
                }
                run.inbox.extend(out);
                tagged += 1;
            }
        }
    }
    let trace = run.sim.trace.as_ref().unwrap();
    let commitment = commit(trace);
    if let Some(c) = real.as_deref_mut() {
        let (_, real_commitment) = c.commit().unwrap();
        assert_eq!(real_commitment.arena_root, commitment.arena_root);
        assert_eq!(real_commitment.final_state, commitment.final_state);
    }
    let out = run.server.on_commit(0, commitment, run.now, &mut *run.fresh);
    let steps = out
        .iter()
        .find_map(|m| match m {
            ToClient::MacroChecks { steps, .. } => Some(steps.clone()),
            _ => None,
        })
        .ok_or_else(|| done(&out).unwrap_or_default())?;
    let out = run.server.on_answer(0, &answer(trace, &steps), run.now, &mut *run.fresh);
    if let Some(Err(e)) = run.server.outcome() {
        return Err(e.clone());
    }
    let _ = out;
    assert_eq!(run.server.verified_macros(), 1);
    Ok(())
}

fn honest_commit(t: &Trace) -> Commitment {
    Commitment {
        final_state: t.final_state,
        arena_root: tree(&t.new).root(),
    }
}

fn honest_answer(t: &Trace, checks: &[u32]) -> Answer {
    build_answer(t, checks, &Forge { commit_new: &t.new, open_new: &t.new, window_old_from_commit: false })
}

fn verdict(mode: Reads, commit: impl FnOnce(&Trace) -> Commitment, answer: impl FnOnce(&Trace, &[u32]) -> Answer) -> Result<(), String> {
    let (mut run, _) = start(mode, config());
    play_macro0(&mut run, None, commit, answer)
}

fn assert_rejected(r: Result<(), String>, needle: &str) {
    match r {
        Err(e) => assert!(e.contains(needle), "rejected for another reason: {e}"),
        Ok(()) => panic!("attack accepted"),
    }
}

const FAR_BLOCK: u64 = BC - 7;

fn outside_window_zeroed(t: &Trace) -> Vec<Block> {
    let mut forged = t.new.clone();
    forged[FAR_BLOCK as usize] = [0u8; 64];
    forged
}

#[test]
fn honest_model_matches_real_client_and_is_accepted() {
    let (mut run, mut real) = start(Reads::Honest, config());
    play_macro0(&mut run, Some(&mut real), honest_commit, honest_answer).unwrap();
}

#[test]
fn commit_with_block_changed_outside_window_is_rejected() {
    let r = verdict(
        Reads::Honest,
        |t| Commitment { final_state: t.final_state, arena_root: tree(&outside_window_zeroed(t)).root() },
        |t, c| {
            let forged = outside_window_zeroed(t);
            build_answer(t, c, &Forge { commit_new: &forged, open_new: &forged, window_old_from_commit: false })
        },
    );
    assert_rejected(r, "arena changed outside the write window");
}

#[test]
fn window_proof_built_from_the_forged_tree_is_rejected() {
    let r = verdict(
        Reads::Honest,
        |t| Commitment { final_state: t.final_state, arena_root: tree(&outside_window_zeroed(t)).root() },
        |t, c| {
            let forged = outside_window_zeroed(t);
            build_answer(t, c, &Forge { commit_new: &forged, open_new: &forged, window_old_from_commit: true })
        },
    );
    assert_rejected(r, "does not match previous arena root");
}

#[test]
fn writes_opened_but_not_committed_are_rejected() {
    let r = verdict(
        Reads::Honest,
        |t| Commitment { final_state: t.final_state, arena_root: tree(&t.old).root() },
        |t, c| build_answer(t, c, &Forge { commit_new: &t.old, open_new: &t.new, window_old_from_commit: false }),
    );
    assert_rejected(r, "new openings not in new arena root");
}

#[test]
fn committed_last_block_differing_from_the_computed_one_is_rejected() {
    let tamper = |t: &Trace| {
        let mut forged = t.new.clone();
        let w = t.plan.kind.write_position(t.plan.steps - 1, BC) as usize;
        forged[w][0] ^= 1;
        forged
    };
    let r = verdict(
        Reads::Honest,
        |t| Commitment { final_state: t.final_state, arena_root: tree(&tamper(t)).root() },
        |t, c| {
            let forged = tamper(t);
            build_answer(t, c, &Forge { commit_new: &forged, open_new: &forged, window_old_from_commit: false })
        },
    );
    assert_rejected(r, "written block not in new arena root");
}

#[test]
fn every_check_answered_with_the_proof_of_step_zero_is_rejected() {
    let r = verdict(Reads::Honest, honest_commit, |t, c| {
        let mut answer = honest_answer(t, &vec![0; c.len()]);
        answer.proofs = honest_answer(t, &[0]).proofs;
        answer
    });
    assert_rejected(r, "answer for wrong step");
}

#[test]
fn answer_without_step_proofs_is_rejected() {
    let r = verdict(Reads::Honest, honest_commit, |t, _| honest_answer(t, &[]));
    assert_rejected(r, "answer does not match checks");
}

#[test]
fn committed_final_state_not_produced_by_the_last_step_is_rejected() {
    let r = verdict(
        Reads::Honest,
        |t| {
            let mut c = honest_commit(t);
            c.final_state[0] ^= 1;
            c
        },
        honest_answer,
    );
    assert_rejected(r, "last step does not match final state");
}

#[test]
fn stale_reads_opened_in_the_old_root_are_rejected() {
    let r = verdict(Reads::Stale, honest_commit, honest_answer);
    assert_rejected(r, "bad read or old value");
}

#[test]
fn reads_served_from_another_leaf_with_the_same_offset_are_rejected() {
    let r = verdict(Reads::Folded, honest_commit, honest_answer);
    assert_rejected(r, "bad read or old value");
}

#[test]
fn step_zero_with_a_previous_block_is_rejected() {
    let r = verdict(Reads::Honest, honest_commit, |t, c| {
        let mut answer = honest_answer(t, c);
        let k = c.iter().position(|&j| j == 0).unwrap();
        answer.steps[k].before = Some(answer.steps[k].after.clone());
        answer
    });
    assert_rejected(r, "bad previous state");
}

#[test]
fn failed_hold_session_ignores_further_messages_and_stays_failed() -> () {
    let mut cfg = config();
    cfg.hold_ms = 40.0;
    let (mut run, _) = start(Reads::Honest, cfg);
    let first = run.inbox.iter().find_map(|m| match m {
        ToClient::Mini { index, challenge, .. } => Some((*index, *challenge)),
        _ => None,
    });
    let (index, challenge) = first.expect("first mini-round released");
    let out = run.server.on_tag(5, [9u8; 32], run.now, &mut *run.fresh);
    assert!(matches!(run.server.outcome(), Some(Err(_))), "{:?}", done(&out));
    let tag = run.sim.run_mini(index, &challenge);
    assert!(run.server.on_tag(index, tag, run.now, &mut *run.fresh).is_empty());
    for step in 1..=400 {
        let now = run.now + step as f64 * 10.0;
        assert!(run.server.release_due(now, &mut *run.fresh).is_empty());
        assert!(run.server.tick(now, &mut *run.fresh).is_empty());
    }
    let commitment = Commitment { final_state: [0; 64], arena_root: [0; 32] };
    assert!(run.server.on_commit(0, commitment, run.now + 4000.0, &mut *run.fresh).is_empty());
    let empty = Answer { steps: Vec::new(), window: Default::default(), proofs: TreeProofs { old_arena: Vec::new(), new_arena: Vec::new() } };
    assert!(run.server.on_answer(0, &empty, run.now + 4000.0, &mut *run.fresh).is_empty());
    assert!(matches!(run.server.outcome(), Some(Err(_))), "failed hold session became {:?}", run.server.outcome());
}
