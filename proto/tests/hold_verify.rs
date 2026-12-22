use std::cell::RefCell;
use std::collections::{BTreeSet, VecDeque};
use std::rc::Rc;

use proto::hold::{HoldClient, HoldParams, mini_absorb, mini_keys, tag_key, tag_of_root};
use proto::hold_server::{HoldConfig, HoldServer};
use proto::merkle::{Hash, HashTree, LEAF_BLOCKS, collect_multiproof, collect_window_proof, combine_level, hash_leaf};
use proto::pipeline::ToClient;
use proto::protocol::{Answer, Client, Commitment, LeafOpening, RoundPlan, StepProof, TreeProofs, TreeSide, collect_claims, write_window, written_before};
use proto::{Block, Seed, SessionId, SessionLabels, State, read_session_labels, generate_random_arena, plan_step_core, state_after_write};
use proto::protocol::lines_to_node;
use proto::wire::{ClientMessage, decode_client, encode_client};

const LOG_BLOCKS: u32 = 13;
const BC: u64 = 1 << LOG_BLOCKS;
const SEED: SessionId = {
    let mut id = [0u8; 64];
    let mut k = 0;
    while k < id.len() {
        id[k] = k as u8 * 3 + 7;
        k += 1;
    }
    id
};

fn config() -> HoldConfig {
    HoldConfig {
        reads: 8,
        macro_steps: 1024,
        mini_steps: 128,
        random_checks: 7,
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
    index: u64,
    plan: RoundPlan,
    old: Vec<Block>,
    new: Vec<Block>,
    reads: Vec<Vec<(TreeSide, u64)>>,
}

struct Sim {
    arena: Vec<Block>,
    state: State,
    prev_root: Hash,
    prev_root_forge: Option<Box<dyn Fn(u64, Hash) -> Hash>>,
    params: HoldParams,
    tag_key: Seed,
    labels: SessionLabels,
    mode: Reads,
    trace: Option<Trace>,
    tag_root: Option<Box<dyn Fn(u64, Hash) -> Hash>>,
    forge_step: Option<u32>,
}

impl Sim {
    fn run_mini(&mut self, mini: u64, challenge: &Seed) -> Hash {
        let p = self.params;
        let per = p.minis_per_macro();
        let position = mini % per;
        if position == 0 {
            self.trace = Some(Trace {
                index: mini / per,
                plan: p.macro_plan(mini / per),
                old: self.arena.clone(),
                new: Vec::new(),
                reads: Vec::new(),
            });
        }
        let trace = self.trace.as_mut().unwrap();
        let plan = trace.plan;
        let prev_root = self.prev_root_forge.as_ref().map_or(self.prev_root, |forge| forge(mini, self.prev_root));
        let key = mini_keys(challenge, mini, &prev_root);
        let mut state = mini_absorb(&self.state, challenge, mini, &prev_root);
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
                &self.labels,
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
            let mut new = written.new[0];
            if self.forge_step == Some(j) {
                new[0] ^= 1;
                state = state_after_write(&new);
            }
            self.arena[written.addr as usize] = new;
            trace.reads.push(specs);
        }
        self.state = state;
        if position + 1 == per {
            trace.new = self.arena.clone();
        }
        let root = mini_root(&p, &self.arena, mini / per, position);
        self.prev_root = root;
        let root = self.tag_root.as_ref().map_or(root, |forge| forge(mini, root));
        tag_of_root(&self.tag_key, mini, &root)
    }
}

fn leaf(blocks: &[Block], i: u64) -> Vec<Block> {
    blocks[i as usize * LEAF_BLOCKS..(i as usize + 1) * LEAF_BLOCKS].to_vec()
}

fn mini_root(p: &HoldParams, blocks: &[Block], index: u64, position: u64) -> Hash {
    let per_leaves = p.mini_steps as u64 / LEAF_BLOCKS as u64;
    let node = p.mini_node(index, position);
    let level = (node * per_leaves..(node + 1) * per_leaves).map(|l| hash_leaf(l, &leaf(blocks, l))).collect();
    combine_level(level, p.mini_depth()).unwrap()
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
    let mut window = collect_window_proof(
        &write_window(&t.plan, BC),
        |d, i| old_src.node(d, i),
        |d, i| new_tree.node(d, i),
        |l| leaf(&t.old, l),
        |l| leaf(f.commit_new, l),
    );
    let params = config().params(BC);
    window.minis = (0..params.minis_per_macro()).map(|pos| mini_root(&params, f.commit_new, t.index, pos)).collect();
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
    later: Vec<ToClient>,
}

fn start(mode: Reads, cfg: HoldConfig) -> (Run, HoldClient) {
    let arena = generate_random_arena(&[7u8; 32], LOG_BLOCKS);
    let blocks = arena.blocks().to_vec();
    let fill = Client::from_arena(arena, &SEED);
    let root = fill.arena_root();
    let params = cfg.params(BC);
    let real = HoldClient::from_fill(fill, &SEED, params).unwrap();
    let mut fresh: Box<dyn FnMut() -> Seed> = Box::new(fresh_source());
    let mut server = HoldServer::new(cfg, BC, &SEED, root, SEED, 0.0);
    let inbox = server.release_due(0.0, &mut *fresh);
    let sim = Sim {
        arena: blocks,
        state: SEED,
        prev_root: root,
        prev_root_forge: None,
        params,
        tag_key: tag_key(&SEED),
        labels: read_session_labels(&SEED),
        mode,
        trace: None,
        tag_root: None,
        forge_step: None,
    };
    (Run { server, sim, now: 0.0, fresh, inbox, later: Vec::new() }, real)
}

fn done(out: &[ToClient]) -> Option<String> {
    out.iter().find_map(|m| match m {
        ToClient::Done { accepted, detail } => Some(format!("{accepted}: {detail}")),
        _ => None,
    })
}

fn play_macro(
    run: &mut Run,
    macro_index: u64,
    mut real: Option<&mut HoldClient>,
    commit: impl FnOnce(&Trace) -> Commitment,
    answer: impl FnOnce(&Trace, &[u32]) -> Answer,
) -> Result<(), String> {
    let per = run.sim.params.minis_per_macro();
    let minis = macro_index * per..(macro_index + 1) * per;
    run.inbox.append(&mut run.later);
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
                if !minis.contains(&index) {
                    run.later.push(m);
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
    }
    let out = run.server.on_commit(macro_index, commitment, run.now, &mut *run.fresh);
    let steps = out
        .iter()
        .find_map(|m| match m {
            ToClient::MacroChecks { steps, .. } => Some(steps.clone()),
            _ => None,
        })
        .ok_or_else(|| done(&out).unwrap_or_default())?;
    if let Some(c) = real.as_deref_mut() {
        c.answer(macro_index, &steps).unwrap();
    }
    let out = run.server.on_answer(macro_index, &answer(trace, &steps), run.now, &mut *run.fresh);
    if let Some(Err(e)) = run.server.outcome() {
        return Err(e.clone());
    }
    run.inbox.extend(out);
    assert_eq!(run.server.verified_macros(), macro_index + 1);
    Ok(())
}

fn honest_commit(t: &Trace) -> Commitment {
    Commitment {
        arena_root: tree(&t.new).root(),
    }
}

fn honest_answer(t: &Trace, checks: &[u32]) -> Answer {
    build_answer(t, checks, &Forge { commit_new: &t.new, open_new: &t.new, window_old_from_commit: false })
}

fn verdict(mode: Reads, commit: impl FnOnce(&Trace) -> Commitment, answer: impl FnOnce(&Trace, &[u32]) -> Answer) -> Result<(), String> {
    let (mut run, _) = start(mode, config());
    play_macro(&mut run, 0, None, commit, answer)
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
    play_macro(&mut run, 0, Some(&mut real), honest_commit, honest_answer).unwrap();
}

#[test]
fn commit_with_block_changed_outside_window_is_rejected() {
    let r = verdict(
        Reads::Honest,
        |t| Commitment { arena_root: tree(&outside_window_zeroed(t)).root() },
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
        |t| Commitment { arena_root: tree(&outside_window_zeroed(t)).root() },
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
        |t| Commitment { arena_root: tree(&t.old).root() },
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
    let mut forged_roots = Vec::new();
    verdict(Reads::Honest, honest_commit, |t, c| {
        forged_roots = mini_roots_of(&tamper(t));
        honest_answer(t, c)
    })
    .unwrap();
    let r = verdict_with_tag_roots(
        move |mini, _| forged_roots[mini as usize],
        |t| Commitment { arena_root: tree(&tamper(t)).root() },
        |t, c| {
            let forged = tamper(t);
            build_answer(t, c, &Forge { commit_new: &forged, open_new: &forged, window_old_from_commit: false })
        },
    );
    assert_rejected(r, "macro-round 0: step 1023: written block not in new arena root");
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
fn macro_round_started_from_an_invented_state_is_rejected_at_its_first_step() {
    let (mut run, _) = start(Reads::Honest, config());
    for index in 0..2 {
        play_macro(&mut run, index, None, honest_commit, honest_answer).unwrap();
    }
    run.sim.state[0] ^= 1;
    let r = play_macro(&mut run, 2, None, honest_commit, honest_answer);
    assert_rejected(r, "macro-round 2: step 0: ");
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
fn hold_step_after_the_first_without_its_previous_block_is_rejected() {
    let r = verdict(Reads::Honest, honest_commit, |t, c| {
        let mut answer = honest_answer(t, c);
        let k = c.iter().position(|&j| j == 1023).unwrap();
        answer.steps[k].before = None;
        reprove(t, answer)
    });
    assert_rejected(r, "macro-round 0: step 1023: bad previous state");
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
    let commitment = Commitment { arena_root: [0; 32] };
    assert!(run.server.on_commit(0, commitment, run.now + 4000.0, &mut *run.fresh).is_empty());
    let empty = Answer { steps: Vec::new(), window: Default::default(), proofs: TreeProofs { old_arena: Vec::new(), new_arena: Vec::new() } };
    assert!(run.server.on_answer(0, &empty, run.now + 4000.0, &mut *run.fresh).is_empty());
    assert!(matches!(run.server.outcome(), Some(Err(_))), "failed hold session became {:?}", run.server.outcome());
}

fn splice(real_old: &[Block], computed: &[Block], window: &proto::merkle::BlockWindow) -> Vec<Block> {
    (0..real_old.len()).map(|i| if window.contains(i as u64) { computed[i] } else { real_old[i] }).collect()
}

/// Answer whose old-side openings come from the attacker's invented arena, while the window proof
/// is built honestly from the real previous tree, so only the membership of old openings can catch it.
fn answer_with_invented_old(t: &Trace, checks: &[u32], real_old: &[Block]) -> Answer {
    let window = write_window(&t.plan, BC);
    let commit_new = splice(real_old, &t.new, &window);
    let mut answer = build_answer(t, checks, &Forge { commit_new: &commit_new, open_new: &commit_new, window_old_from_commit: false });
    let real_tree = tree(real_old);
    let new_tree = tree(&commit_new);
    let mut proof = collect_window_proof(&window, |d, i| real_tree.node(d, i), |d, i| new_tree.node(d, i), |l| leaf(real_old, l), |l| leaf(&commit_new, l));
    proof.minis = answer.window.minis.clone();
    answer.window = proof;
    answer
}

#[test]
fn old_openings_invented_outside_the_previous_root_are_rejected() {
    let (mut run, _) = start(Reads::Honest, config());
    let window = write_window(&run.sim.params.macro_plan(0), BC);
    let real_old = run.sim.arena.clone();
    for (i, b) in run.sim.arena.iter_mut().enumerate() {
        if !window.contains(i as u64) {
            *b = [0x5a; 64];
        }
    }
    let r = play_macro(
        &mut run,
        0,
        None,
        |t| Commitment { arena_root: tree(&splice(&real_old, &t.new, &write_window(&t.plan, BC))).root() },
        |t, c| answer_with_invented_old(t, c, &real_old),
    );
    assert_rejected(r, "old openings not in previous arena root");
}

fn reprove(t: &Trace, mut answer: Answer) -> Answer {
    let claims = collect_claims(&answer.steps).expect("consistent claims");
    let leaves = BC / LEAF_BLOCKS as u64;
    let (old_tree, new_tree) = (tree(&t.old), tree(&t.new));
    answer.proofs = TreeProofs {
        old_arena: collect_multiproof(leaves, &claims.old_arena.keys().copied().collect::<BTreeSet<_>>(), |d, i| old_tree.node(d, i)),
        new_arena: collect_multiproof(leaves, &claims.new_arena.keys().copied().collect::<BTreeSet<_>>(), |d, i| new_tree.node(d, i)),
    };
    answer
}

fn old_side(t: &Trace, opening: &LeafOpening) -> LeafOpening {
    LeafOpening { side: TreeSide::Old, leaf: opening.leaf, blocks: leaf(&t.old, opening.leaf) }
}

#[test]
fn previous_block_opened_on_the_old_side_is_rejected() {
    let r = verdict(Reads::Honest, honest_commit, |t, c| {
        let mut answer = honest_answer(t, c);
        let k = c.iter().position(|&j| j > 0).unwrap();
        let before = answer.steps[k].before.take().unwrap();
        answer.steps[k].before = Some(old_side(t, &before));
        reprove(t, answer)
    });
    assert_rejected(r, "bad previous block");
}

#[test]
fn old_value_opened_on_the_new_side_is_rejected() {
    let r = verdict(Reads::Honest, honest_commit, |t, c| {
        let mut answer = honest_answer(t, c);
        let k = c.iter().position(|&j| j > 0).unwrap();
        answer.steps[k].old = answer.steps[k].after.clone();
        reprove(t, answer)
    });
    assert_rejected(r, "bad read or old value");
}

fn seeded_source(seed: u64) -> impl FnMut() -> Seed {
    let mut n = 0u64;
    move || {
        n += 1;
        *blake3::hash(&[seed.to_le_bytes(), n.to_le_bytes()].concat()).as_bytes()
    }
}

fn checks_and_verdict(seed: u64, forge_step: Option<u32>) -> (Vec<u32>, Result<(), String>) {
    let (mut run, _) = start(Reads::Honest, config());
    run.fresh = Box::new(seeded_source(seed));
    run.sim.forge_step = forge_step;
    let mut seen = Vec::new();
    let r = play_macro(&mut run, 0, None, honest_commit, |t, c| {
        seen = c.to_vec();
        honest_answer(t, c)
    });
    (seen, r)
}

#[test]
fn macro_round_checks_are_first_last_and_seven_fresh_random_steps_anywhere() {
    let mut sets = BTreeSet::new();
    let mut mini_firsts = 0;
    let mut mini_lasts = 0;
    let mut inner = 0;
    for seed in 0..200 {
        let (checks, verdict) = checks_and_verdict(seed, None);
        verdict.unwrap();
        let distinct: BTreeSet<u32> = checks.iter().copied().collect();
        assert_eq!(distinct.len(), 9, "seed {seed}: {checks:?}");
        assert!(distinct.contains(&0) && distinct.contains(&1023), "seed {seed}: {checks:?}");
        for &j in checks.iter().filter(|&&j| j != 0 && j != 1023) {
            match j % 128 {
                0 => mini_firsts += 1,
                127 => mini_lasts += 1,
                _ => inner += 1,
            }
        }
        sets.insert(distinct);
    }
    assert_eq!(sets.len(), 200, "the same checks were chosen for different sessions");
    assert_eq!(mini_firsts + mini_lasts + inner, 200 * 7);
    assert!(mini_firsts > 0 && mini_lasts > 0, "first {mini_firsts}, last {mini_lasts} steps of mini-rounds never checked");
}

#[test]
fn one_forged_step_inside_a_mini_round_is_caught_exactly_when_a_random_check_lands_on_it() {
    let is_inner = |j: u32| j % 128 != 0 && j % 128 != 127;
    let (seed, checks) = (0..50)
        .map(|seed| (seed, checks_and_verdict(seed, None).0))
        .find(|(_, checks)| checks.iter().any(|&j| is_inner(j)))
        .unwrap();
    let hit = *checks.iter().find(|&&j| is_inner(j)).unwrap();
    let (forged_checks, verdict) = checks_and_verdict(seed, Some(hit));
    assert_eq!(forged_checks, checks);
    assert_rejected(verdict, &format!("macro-round 0: step {hit}: written block not in new arena root"));
    let miss = (hit + 1..1023).find(|&j| is_inner(j) && !checks.contains(&j)).unwrap();
    let (forged_checks, verdict) = checks_and_verdict(seed, Some(miss));
    assert_eq!(forged_checks, checks);
    assert_eq!(verdict, Ok(()), "forged step {miss} is not checked, so nothing else catches it");
}

fn invented_root(mini: u64) -> Hash {
    *blake3::hash(&[b"invented".as_slice(), &mini.to_le_bytes()].concat()).as_bytes()
}

fn mini_roots_of(blocks: &[Block]) -> Vec<Hash> {
    let params = config().params(BC);
    (0..params.minis_per_macro()).map(|pos| mini_root(&params, blocks, 0, pos)).collect()
}

fn answer_with_roots(t: &Trace, checks: &[u32], roots: Vec<Hash>) -> Answer {
    let mut answer = honest_answer(t, checks);
    answer.window.minis = roots;
    answer
}

fn verdict_with_tag_roots(
    tag_root: impl Fn(u64, Hash) -> Hash + 'static,
    commit: impl FnOnce(&Trace) -> Commitment,
    answer: impl FnOnce(&Trace, &[u32]) -> Answer,
) -> Result<(), String> {
    let (mut run, _) = start(Reads::Honest, config());
    run.sim.tag_root = Some(Box::new(tag_root));
    play_macro(&mut run, 0, None, commit, answer)
}

#[test]
fn tags_of_invented_roots_answered_with_those_roots_are_rejected_by_the_window() {
    let r = verdict_with_tag_roots(
        |mini, _| invented_root(mini),
        honest_commit,
        |t, c| answer_with_roots(t, c, (0..8).map(invented_root).collect()),
    );
    assert_rejected(r, "macro-round 0: mini-round roots do not match the new window");
}

#[test]
fn tags_of_invented_roots_answered_with_the_real_roots_are_rejected() {
    let r = verdict_with_tag_roots(|mini, _| invented_root(mini), honest_commit, honest_answer);
    assert_rejected(r, "macro-round 0: mini-round 0: tag does not match the mini-round subtree");
}

#[test]
fn answer_missing_one_mini_round_root_is_rejected() {
    let r = verdict(Reads::Honest, honest_commit, |t, c| {
        let mut roots = mini_roots_of(&t.new);
        roots.pop();
        answer_with_roots(t, c, roots)
    });
    assert_rejected(r, "macro-round 0: wrong number of mini-round roots");
}

#[test]
fn answer_with_one_extra_mini_round_root_is_rejected() {
    let r = verdict(Reads::Honest, honest_commit, |t, c| {
        let mut roots = mini_roots_of(&t.new);
        roots.push(roots[0]);
        answer_with_roots(t, c, roots)
    });
    assert_rejected(r, "macro-round 0: wrong number of mini-round roots");
}

#[test]
fn answer_with_two_mini_round_roots_swapped_is_rejected() {
    let r = verdict(Reads::Honest, honest_commit, |t, c| {
        let mut roots = mini_roots_of(&t.new);
        roots.swap(2, 5);
        answer_with_roots(t, c, roots)
    });
    assert_rejected(r, "macro-round 0: mini-round 2: tag does not match the mini-round subtree");
}

#[test]
fn tags_of_swapped_real_roots_are_rejected_by_the_window() {
    let mut real = Vec::new();
    verdict(Reads::Honest, honest_commit, |t, c| {
        real = mini_roots_of(&t.new);
        honest_answer(t, c)
    })
    .unwrap();
    let mut swapped = real.clone();
    swapped.swap(2, 5);
    let tagged = swapped.clone();
    let r = verdict_with_tag_roots(
        move |mini, _| tagged[mini as usize],
        honest_commit,
        |t, c| {
            assert_eq!(mini_roots_of(&t.new), real, "second run differs from the first");
            answer_with_roots(t, c, swapped)
        },
    );
    assert_rejected(r, "macro-round 0: mini-round roots do not match the new window");
}

fn middle_of_mini_round_changed(t: &Trace) -> Vec<Block> {
    let mini_steps = config().mini_steps;
    let mut changed = t.new.clone();
    let w = t.plan.kind.write_position(3 * mini_steps + mini_steps / 2, BC) as usize;
    changed[w][0] ^= 1;
    changed
}

#[test]
fn block_changed_inside_a_mini_round_after_its_tag_is_rejected() {
    let r = verdict(
        Reads::Honest,
        |t| Commitment { arena_root: tree(&middle_of_mini_round_changed(t)).root() },
        |t, c| {
            let changed = middle_of_mini_round_changed(t);
            let mut answer = build_answer(t, c, &Forge { commit_new: &changed, open_new: &changed, window_old_from_commit: false });
            answer.window.minis = mini_roots_of(&t.new);
            answer
        },
    );
    assert_rejected(r, "macro-round 0: mini-round roots do not match the new window");
}

fn params(block_count: u64, mini_steps: u32, macro_steps: u32) -> HoldParams {
    HoldParams { block_count, reads: 8, mini_steps, macro_steps }
}

#[test]
fn block_count_not_a_multiple_of_macro_steps_is_rejected() {
    for block_count in [300u64 << 14, (256 << 14) + 4096] {
        assert_eq!(params(block_count, 4096, 131_072).validate(), Err("block count must be a multiple of macro steps".to_string()), "{block_count} blocks");
    }
}

#[test]
fn block_count_a_multiple_of_macro_steps_is_accepted() {
    for megabytes in [64u64, 128, 256, 264, 512] {
        assert_eq!(params(megabytes << 14, 4096, 131_072).validate(), Ok(()), "{megabytes} MB");
    }
}

#[test]
fn more_mini_rounds_per_macro_round_than_a_message_carries_are_rejected() {
    for (block_count, mini_steps, macro_steps) in [(2056u64, 4u32, 1028u32), (1 << 20, 256, 131_072)] {
        let e = params(block_count, mini_steps, macro_steps).validate().expect_err("accepted");
        assert!(e.contains("mini-rounds per macro-round fit in a message"), "{macro_steps}/{mini_steps}: {e}");
    }
    assert_eq!(params(2048, 4, 1024).validate(), Ok(()));
}

#[test]
fn honest_session_with_256_mini_rounds_per_macro_round_is_accepted_through_the_wire() {
    let cfg = HoldConfig { mini_steps: 4, macro_steps: 1024, ..config() };
    let p = cfg.params(BC);
    let (mut run, mut real) = start(Reads::Honest, cfg);
    let through_wire = |t: &Trace, c: &[u32]| {
        let mut answer = honest_answer(t, c);
        answer.window.minis = (0..256).map(|pos| mini_root(&p, &t.new, 0, pos)).collect();
        match decode_client(&encode_client(&ClientMessage::MacroAnswer { index: 0, answer })) {
            Ok(ClientMessage::MacroAnswer { answer, .. }) => answer,
            other => panic!("answer did not survive the wire: {:?}", other.err()),
        }
    };
    play_macro(&mut run, 0, Some(&mut real), honest_commit, through_wire).unwrap();
}

fn fresh_with_forced_checks(seed: u64, forced: Rc<RefCell<VecDeque<u32>>>) -> impl FnMut() -> Seed {
    let mut base = seeded_source(seed);
    move || match forced.borrow_mut().pop_front() {
        Some(j) => {
            let mut out = [0u8; 32];
            out[..8].copy_from_slice(&(j as u64).to_le_bytes());
            out
        }
        None => base(),
    }
}

fn verdict_with_forged_prev_root(target_mini: u64, forged: Hash, checks: &[u32]) -> Result<(), String> {
    let (mut run, _) = start(Reads::Honest, config());
    let forced = Rc::new(RefCell::new(VecDeque::new()));
    run.fresh = Box::new(fresh_with_forced_checks(3, forced.clone()));
    run.sim.prev_root_forge = Some(Box::new(move |mini, real| if mini == target_mini { forged } else { real }));
    let checks = checks.to_vec();
    play_macro(
        &mut run,
        0,
        None,
        |t| {
            forced.borrow_mut().extend(checks);
            honest_commit(t)
        },
        honest_answer,
    )
}

#[test]
fn mini_round_started_without_the_previous_root_is_caught_by_any_check_inside_it() {
    let inside: Vec<u32> = (384..512).collect();
    for &j in &inside {
        match verdict_with_forged_prev_root(3, [0u8; 32], &[j, 1, 2, 3, 4, 5, 6]) {
            Err(e) => assert!(e.starts_with(&format!("macro-round 0: step {j}: ")), "check {j} rejected for another reason: {e}"),
            Ok(()) => panic!("check {j} inside the forged mini-round accepted"),
        }
    }
    assert_eq!(verdict_with_forged_prev_root(3, [0u8; 32], &[1, 2, 3, 4, 5, 6, 383]), Ok(()), "checks outside mini-round 3 see only honest steps");
    assert_eq!(verdict_with_forged_prev_root(99, [0u8; 32], &[384, 450, 511, 1, 2, 3, 4]), Ok(()), "honest mini-round 3 checked inside");
}

#[test]
fn first_mini_round_of_a_macro_round_keyed_without_the_last_root_of_the_previous_one_is_rejected() {
    let (mut run, mut real) = start(Reads::Honest, config());
    play_macro(&mut run, 0, Some(&mut real), honest_commit, honest_answer).unwrap();
    play_macro(&mut run, 1, Some(&mut real), honest_commit, honest_answer).unwrap();

    let (mut run, _) = start(Reads::Honest, config());
    let fill_root = run.sim.prev_root;
    run.sim.prev_root_forge = Some(Box::new(move |mini, real| if mini == 8 { fill_root } else { real }));
    play_macro(&mut run, 0, None, honest_commit, honest_answer).unwrap();
    let r = play_macro(&mut run, 1, None, honest_commit, honest_answer);
    match r {
        Err(e) => assert!(e.starts_with("macro-round 1: step 0: "), "rejected for another reason: {e}"),
        Ok(()) => panic!("macro-round 1 keyed with the fill root accepted"),
    }
}

#[test]
fn both_keys_of_a_mini_round_differ_and_change_with_the_mini_round() -> () {
    let mut seen = BTreeSet::new();
    for mini in 0..16u64 {
        for key in mini_keys(&[7u8; 32], mini, &[9u8; 32]) {
            assert!(seen.insert(key), "mini-round {mini}: key repeats");
        }
    }
}
