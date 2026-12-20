use std::collections::{BTreeSet, HashMap, VecDeque};
use std::time::Instant;

use proto::hold::{HoldClient, HoldParams, mini_absorb, mini_keys, tag_key, tag_of_root};
use proto::hold_server::{HoldConfig, HoldServer};
use proto::merkle::{Hash, HashTree, LEAF_BLOCKS, collect_multiproof, collect_window_proof, combine_level, hash_leaf};
use proto::pipeline::ToClient;
use proto::protocol::{
    Answer, Client, Commitment, LeafOpening, RoundPlan, StepProof, TreeProofs, TreeSide, collect_claims, lines_to_node,
    write_window, written_before,
};
use proto::{Block, Seed, SessionLabels, State, read_session_labels, fill_arena, plan_step_core, state_after_write};

fn env(name: &str, default: f64) -> f64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn prod_config() -> HoldConfig {
    let mini = env("AUDIT_MINI", 4096.0) as u32;
    let macro_steps = env("AUDIT_MACRO", 131_072.0) as u32;
    let per = (macro_steps / mini) as f64;
    HoldConfig {
        reads: 8,
        macro_steps,
        mini_steps: mini,
        random_checks: env("AUDIT_RANDOM", 7.0) as usize,
        period_ms: 2.6 * mini as f64 * 2250e-6 + 80.0 / per,
        max_in_flight: 64,
        max_unverified_macros: 3,
        window_min_ms: 100.0,
        window_max_ms: 300.0,
        median_factor: 1.5,
        warmup_tags: 64,
        fee_per_s: 1.0,
        fee_base_ms: 100.0,
        stretch_max: 2.0,
        hard_ms: 3000.0,
        answer_ms: 2000.0,
        hold_ms: env("AUDIT_HOLD_S", 20.0) * 1000.0,
    }
}

fn leaf(blocks: &[Block], i: u64) -> Vec<Block> {
    blocks[i as usize * LEAF_BLOCKS..(i as usize + 1) * LEAF_BLOCKS].to_vec()
}

fn tree(blocks: &[Block]) -> HashTree {
    let n = blocks.len() as u64 / LEAF_BLOCKS as u64;
    HashTree::from_leaves((0..n).map(|i| hash_leaf(i, &leaf(blocks, i))).collect())
}

fn mini_root(p: &HoldParams, blocks: &[Block], index: u64, position: u64) -> Hash {
    let per_leaves = p.mini_steps as u64 / LEAF_BLOCKS as u64;
    let node = p.mini_node(index, position);
    let level = (node * per_leaves..(node + 1) * per_leaves).map(|l| hash_leaf(l, &leaf(blocks, l))).collect();
    combine_level(level, p.mini_depth()).unwrap()
}

fn build_answer(
    minis: Vec<Hash>,
    plan: &RoundPlan,
    bc: u64,
    old: &[Block],
    new: &[Block],
    old_tree: &HashTree,
    new_tree: &HashTree,
    reads: &[Vec<(TreeSide, u64)>],
    checks: &[u32],
) -> Answer {
    let open = |side: TreeSide, addr: u64| {
        let l = addr / LEAF_BLOCKS as u64;
        LeafOpening {
            side,
            leaf: l,
            blocks: match side {
                TreeSide::Old => leaf(old, l),
                TreeSide::New => leaf(new, l),
            },
        }
    };
    let steps: Vec<StepProof> = checks
        .iter()
        .map(|&j| {
            let w = plan.kind.write_position(j, bc);
            StepProof {
                index: j,
                before: (j > 0).then(|| open(TreeSide::New, plan.kind.write_position(j - 1, bc))),
                reads: reads[j as usize].iter().map(|&(s, a)| open(s, a)).collect(),
                old: open(TreeSide::Old, w),
                after: open(TreeSide::New, w),
            }
        })
        .collect();
    let claims = collect_claims(&steps).expect("consistent claims");
    let leaves = bc / LEAF_BLOCKS as u64;
    let proofs = TreeProofs {
        old_arena: collect_multiproof(leaves, &claims.old_arena.keys().copied().collect::<BTreeSet<_>>(), |d, i| old_tree.node(d, i)),
        new_arena: collect_multiproof(leaves, &claims.new_arena.keys().copied().collect::<BTreeSet<_>>(), |d, i| new_tree.node(d, i)),
    };
    let mut window = collect_window_proof(
        &write_window(plan, bc),
        |d, i| old_tree.node(d, i),
        |d, i| new_tree.node(d, i),
        |l| leaf(old, l),
        |l| leaf(new, l),
    );
    window.minis = minis;
    Answer { steps, window, proofs }
}

struct Pending {
    index: u64,
    plan: RoundPlan,
    first_mini: u64,
    challenges: Vec<Seed>,
    prev_roots: Vec<Hash>,
    x: Vec<Block>,
    b: Vec<Block>,
}

struct Computed {
    index: u64,
    plan: RoundPlan,
    old: Vec<Block>,
    old_tree: HashTree,
    new_tree: HashTree,
    reads: Vec<Vec<(TreeSide, u64)>>,
}

#[derive(Default, Debug, Clone)]
struct LazyStats {
    tags: u64,
    attempts: u64,
    touched_blocks: u64,
    breaks: u64,
    bulk_ms: Vec<f64>,
    steps_ms: Vec<f64>,
    tag_us: f64,
}

struct Lazy {
    p: HoldParams,
    bc: u64,
    tag_key: Seed,
    labels: SessionLabels,
    arena: Vec<Block>,
    arena_tree: Option<HashTree>,
    state: State,
    last_root: Hash,
    pending: Vec<Pending>,
    forced: HashMap<u64, Block>,
    computed: Option<Computed>,
    stats: LazyStats,
}

impl Lazy {
    fn known(&self, a: u64, current: &Pending, j: u32, wp: u64, x: &Block) -> Option<Block> {
        if a == wp {
            return Some(*x);
        }
        if let Some(b) = self.forced.get(&a) {
            return Some(*b);
        }
        for pend in &self.pending {
            if pend.index == current.index {
                if written_before(a, j, &pend.plan, self.bc) {
                    return None;
                }
            } else if write_window(&pend.plan, self.bc).contains(a) {
                return None;
            }
        }
        Some(self.arena[a as usize])
    }

    fn tag(&mut self, g: u64, challenge: &Seed) -> Hash {
        let t0 = Instant::now();
        let per = self.p.minis_per_macro();
        let pos = g % per;
        if pos == 0 {
            let index = g / per;
            self.pending.push(Pending {
                index,
                plan: self.p.macro_plan(index),
                first_mini: g,
                challenges: Vec::new(),
                prev_roots: Vec::new(),
                x: Vec::new(),
                b: Vec::new(),
            });
        }
        let current_idx = self.pending.len() - 1;
        let plan = self.pending[current_idx].plan;
        let j = (pos as u32 + 1) * self.p.mini_steps - 1;
        assert!(j % self.p.mini_steps != 0);
        let w = plan.kind.write_position(j, self.bc);
        let wp = plan.kind.write_position(j - 1, self.bc);
        let key = mini_keys(challenge, g, &self.last_root);
        let mut attempt = 0u64;
        let (x, b) = loop {
            let x: Block = if attempt == 0 {
                self.arena[wp as usize]
            } else {
                let mut h = blake3::Hasher::new();
                h.update(&g.to_le_bytes());
                h.update(&attempt.to_le_bytes());
                let mut out = [0u8; 64];
                h.finalize_xof().fill(&mut out);
                out
            };
            attempt += 1;
            self.stats.attempts += 1;
            let mut state = state_after_write(&x);
            let touched = std::cell::Cell::new(1u64);
            let mut values: Vec<Block> = Vec::new();
            let current = &self.pending[current_idx];
            let mut ok = true;
            let mut probe = state;
            let _ = plan_step_core(
                &plan.kind,
                j,
                &mut probe,
                self.bc,
                key,
                &self.labels,
                |a, _| {
                    touched.set(touched.get() + 1);
                    match self.known(a, current, j, wp, &x) {
                        Some(v) => {
                            values.push(v);
                            Some(std::slice::from_ref(Box::leak(Box::new(v))))
                        }
                        None => {
                            ok = false;
                            None
                        }
                    }
                },
                |wa, _| {
                    touched.set(touched.get() + 1);
                    Some(lines_to_node(std::slice::from_ref(&self.arena[wa as usize])))
                },
            );
            self.stats.touched_blocks += touched.get();
            if !ok {
                continue;
            }
            let mut it = values.iter();
            let written = plan_step_core(
                &plan.kind,
                j,
                &mut state,
                self.bc,
                key,
                &self.labels,
                |_, _| it.next().map(std::slice::from_ref),
                |wa, _| Some(lines_to_node(std::slice::from_ref(&self.arena[wa as usize]))),
            )
            .unwrap();
            break (x, written.new[0]);
        };
        let pend = &mut self.pending[current_idx];
        pend.challenges.push(*challenge);
        pend.prev_roots.push(self.last_root);
        pend.x.push(x);
        pend.b.push(b);
        self.forced.insert(wp, x);
        self.forced.insert(w, b);
        self.stats.tags += 1;
        self.stats.tag_us += t0.elapsed().as_secs_f64() * 1e6;
        let mut image = self.arena.clone();
        for (&a, v) in &self.forced {
            image[a as usize] = *v;
        }
        self.last_root = mini_root(&self.p, &image, g / per, pos);
        tag_of_root(&self.tag_key, g, &self.last_root)
    }

    fn ready(&self) -> Option<&Pending> {
        self.pending.first().filter(|p| p.challenges.len() as u64 == self.p.minis_per_macro())
    }

    fn bulk(&mut self) -> (u64, Commitment) {
        let t0 = Instant::now();
        let keep_stale = std::env::var("AUDIT_KEEP_STALE").is_ok_and(|v| v == "1");
        let pend = self.pending.remove(0);
        let p = self.p;
        let bc = self.bc;
        let old = self.arena.clone();
        let old_tree = self.arena_tree.take().unwrap();
        let mut state = self.state;
        let mut reads = Vec::with_capacity(p.macro_steps as usize);
        for pos in 0..p.minis_per_macro() as usize {
            let g = pend.first_mini + pos as u64;
            let ch = pend.challenges[pos];
            let key = mini_keys(&ch, g, &pend.prev_roots[pos]);
            state = mini_absorb(&state, &ch, g, &pend.prev_roots[pos]);
            let first = pos as u32 * p.mini_steps;
            let jk = first + p.mini_steps - 1;
            for j in first..first + p.mini_steps {
                let mut specs = Vec::with_capacity(8);
                let arena = &self.arena;
                let written = plan_step_core(
                    &pend.plan.kind,
                    j,
                    &mut state,
                    bc,
                    key,
                    &self.labels,
                    |a, _| {
                        let side = if written_before(a, j, &pend.plan, bc) { TreeSide::New } else { TreeSide::Old };
                        specs.push((side, a));
                        Some(std::slice::from_ref(&arena[a as usize]))
                    },
                    |wa, _| Some(lines_to_node(std::slice::from_ref(&arena[wa as usize]))),
                )
                .unwrap();
                reads.push(specs);
                if j + 1 == jk {
                    self.arena[written.addr as usize] = pend.x[pos];
                    state = state_after_write(&pend.x[pos]);
                    self.stats.breaks += 1;
                } else if !keep_stale || j == jk {
                    self.arena[written.addr as usize] = written.new[0];
                }
                if j == jk {
                    assert_eq!(written.new[0], pend.b[pos], "boundary block differs from the one tagged");
                }
            }
        }
        self.stats.steps_ms.push(t0.elapsed().as_secs_f64() * 1e3);
        for pos in 0..p.minis_per_macro() as usize {
            let jk = (pos as u32 + 1) * p.mini_steps - 1;
            self.forced.remove(&pend.plan.kind.write_position(jk, bc));
            self.forced.remove(&pend.plan.kind.write_position(jk - 1, bc));
        }
        let new_tree = tree(&self.arena);
        let commitment = Commitment {
            final_state: state,
            arena_root: new_tree.root(),
        };
        self.state = state;
        self.computed = Some(Computed {
            index: pend.index,
            plan: pend.plan,
            old,
            old_tree,
            new_tree,
            reads,
        });
        self.stats.bulk_ms.push(t0.elapsed().as_secs_f64() * 1e3);
        (pend.index, commitment)
    }

    fn answer(&mut self, index: u64, checks: &[u32]) -> Answer {
        let c = self.computed.take().unwrap();
        assert_eq!(c.index, index);
        let per = self.p.minis_per_macro();
        let minis = (0..per).map(|pos| mini_root(&self.p, &self.arena, c.index, pos)).collect();
        let answer = build_answer(minis, &c.plan, self.bc, &c.old, &self.arena, &c.old_tree, &c.new_tree, &c.reads, checks);
        self.arena_tree = Some(c.new_tree);
        answer
    }
}

enum Agent {
    Lazy(Lazy),
    Honest(HoldClient, Vec<f64>),
}

struct Outcome {
    accepted: bool,
    detail: String,
    hold_s: f64,
}

fn fresh_source(salt: u64) -> impl FnMut() -> Seed {
    let mut n = 0u64;
    move || {
        n += 1;
        let mut h = blake3::Hasher::new();
        h.update(&salt.to_le_bytes());
        h.update(&n.to_le_bytes());
        *h.finalize().as_bytes()
    }
}

fn session(log_blocks: u32, salt: u64, honest: bool, defer_ms: f64, latency_ms: f64) -> (Outcome, Option<LazyStats>, Vec<f64>) {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&salt.to_le_bytes());
    seed[8] = 0xA5;
    let bc = 1u64 << log_blocks;
    let cfg = prod_config();
    cfg.validate(bc).unwrap();
    let p = cfg.params(bc);
    let arena = fill_arena(&seed, log_blocks);
    let id: [u8; 64] = std::array::from_fn(|b| seed[b % 32] ^ b as u8);
    let blocks = arena.blocks().to_vec();
    let fill = Client::from_arena(arena, &id);
    let root = fill.arena_root();
    let mut agent = if honest {
        Agent::Honest(HoldClient::from_fill(fill, &id, p).unwrap(), Vec::new())
    } else {
        drop(fill);
        let t = tree(&blocks);
        assert_eq!(t.root(), root);
        Agent::Lazy(Lazy {
            p,
            bc,
            tag_key: tag_key(&id),
            labels: read_session_labels(&id),
            arena: blocks,
            arena_tree: Some(t),
            state: id,
            last_root: root,
            pending: Vec::new(),
            forced: HashMap::new(),
            computed: None,
            stats: LazyStats::default(),
        })
    };
    let mut fresh = fresh_source(salt);
    let mut server = HoldServer::new(cfg, bc, &id, root, id, 0.0);
    let mut inbox: Vec<ToClient> = server.release_due(0.0, &mut fresh);
    let mut tags: VecDeque<(f64, u64, Hash)> = VecDeque::new();
    let mut honest_commit: VecDeque<(f64, u64, Commitment)> = VecDeque::new();
    let mut now = 0.0f64;
    let per = p.minis_per_macro();
    loop {
        let mut next = Vec::new();
        for m in inbox.drain(..) {
            match m {
                ToClient::Mini { index, challenge, .. } => match &mut agent {
                    Agent::Lazy(l) => tags.push_back((now + latency_ms, index, l.tag(index, &challenge))),
                    Agent::Honest(c, times) => {
                        if index % per == 0 && c.macro_complete() {
                            unreachable!("honest client commits right after its last mini-round");
                        }
                        let t0 = Instant::now();
                        let (g, tag) = c.run_mini(&challenge).unwrap();
                        times.push(t0.elapsed().as_secs_f64() * 1e3);
                        assert_eq!(g, index);
                        tags.push_back((now + latency_ms, index, tag));
                        if c.macro_complete() {
                            let (mi, commitment) = c.commit().unwrap();
                            honest_commit.push_back((now + latency_ms, mi, commitment));
                        }
                    }
                },
                ToClient::MacroChecks { index, steps } => {
                    let answer = match &mut agent {
                        Agent::Lazy(l) => l.answer(index, &steps),
                        Agent::Honest(c, _) => c.answer(index, &steps).unwrap(),
                    };
                    next.extend(server.on_answer(index, &answer, now, &mut fresh));
                }
                ToClient::Done { accepted, detail } => {
                    let stats = if let Agent::Lazy(l) = &agent { Some(l.stats.clone()) } else { None };
                    let times = if let Agent::Honest(_, t) = &agent { t.clone() } else { Vec::new() };
                    return (Outcome { accepted, detail, hold_s: now / 1000.0 }, stats, times);
                }
                _ => {}
            }
        }
        if !next.is_empty() {
            inbox = next;
            continue;
        }
        now += 1.0;
        while tags.front().is_some_and(|t| t.0 <= now) {
            let (_, index, tag) = tags.pop_front().unwrap();
            next.extend(server.on_tag(index, tag, now, &mut fresh));
        }
        while honest_commit.front().is_some_and(|t| t.0 <= now) && tags.is_empty() {
            let (_, mi, commitment) = honest_commit.pop_front().unwrap();
            next.extend(server.on_commit(mi, commitment, now, &mut fresh));
        }
        if let Agent::Lazy(l) = &mut agent {
            if let Some(pend) = l.ready() {
                let last_mini = pend.first_mini + per - 1;
                let due = server.nominal_release(last_mini) + defer_ms;
                if now >= due && tags.is_empty() && l.computed.is_none() {
                    let (mi, commitment) = l.bulk();
                    next.extend(server.on_commit(mi, commitment, now, &mut fresh));
                }
            }
        }
        next.extend(server.tick(now, &mut fresh));
        inbox = next;
        assert!(now < 200_000.0, "runaway");
    }
}

#[test]
#[ignore]
fn f1_lazy_attack_sessions() {
    let log_blocks = env("AUDIT_LOG_BLOCKS", 20.0) as u32;
    let sessions = env("AUDIT_SESSIONS", 10.0) as u64;
    let defer = env("AUDIT_DEFER_MS", 0.0);
    let latency = env("AUDIT_LATENCY_MS", 2.0);
    let honest = std::env::var("AUDIT_MODE").is_ok_and(|m| m == "honest");
    let cfg = prod_config();
    println!(
        "mode={} blocks=2^{log_blocks} sessions={sessions} defer={defer}ms latency={latency}ms period={:.2}ms macro={} mini={} checks: random {}",
        if honest { "honest" } else { "lazy" },
        cfg.period_ms,
        cfg.macro_steps,
        cfg.mini_steps,
        cfg.random_checks
    );
    let mut accepted = 0;
    for s in 0..sessions {
        let (o, stats, times) = session(log_blocks, 1000 + s, honest, defer, latency);
        if o.accepted {
            accepted += 1;
        }
        let tail = match stats {
            Some(st) => {
                let bulk: f64 = st.bulk_ms.iter().sum();
                format!(
                    "tags {} attempts/tag {:.2} blocks touched/tag {:.1} tag cpu {:.0} us; breaks {}; bulk passes {} mean {:.0} ms (steps only {:.0} ms) max {:.0} ms; bulk/hold {:.1}%, steps/hold {:.1}%",
                    st.tags,
                    st.attempts as f64 / st.tags as f64,
                    st.touched_blocks as f64 / st.tags as f64,
                    st.tag_us / st.tags as f64,
                    st.breaks,
                    st.bulk_ms.len(),
                    bulk / st.bulk_ms.len().max(1) as f64,
                    st.steps_ms.iter().sum::<f64>() / st.steps_ms.len().max(1) as f64,
                    st.bulk_ms.iter().cloned().fold(0.0, f64::max),
                    100.0 * bulk / (o.hold_s * 1000.0),
                    100.0 * st.steps_ms.iter().sum::<f64>() / (o.hold_s * 1000.0)
                )
            }
            None => {
                let sum: f64 = times.iter().sum();
                format!("honest minis {} mean {:.1} ms, cpu/hold {:.1}%", times.len(), sum / times.len().max(1) as f64, 100.0 * sum / (o.hold_s * 1000.0))
            }
        };
        println!("session {s}: accepted={} t={:.1}s | {} | {}", o.accepted, o.hold_s, o.detail, tail);
    }
    println!("RESULT accepted {accepted}/{sessions}");
    if !honest {
        assert_eq!(accepted, 0, "lazy sessions accepted");
    }
}
