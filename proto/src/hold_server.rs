use std::collections::{BTreeSet, HashSet};

use crate::hold::{HoldParams, mini_absorb, mini_key, tag_key, tag_of_root};
use crate::merkle::{Hash, LEAF_BLOCKS, combine_level, multiproof_reaches_root, window_rewritten_nodes, window_roots};
use crate::pipeline::ToClient;
use crate::protocol::{Answer, Commitment, LeafOpening, RoundPlan, StepProof, TreeSide, collect_claims, lines_to_node, write_window, written_before};
use crate::wire::HoldStatus;
use crate::{Block, Seed, State, Written, plan_step_core, state_after_write};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HoldConfig {
    pub reads: u32,
    pub macro_steps: u32,
    pub mini_steps: u32,
    pub random_checks: usize,
    pub boundary_checks: usize,
    pub period_ms: f64,
    pub max_in_flight: u64,
    pub max_unverified_macros: u64,
    pub window_min_ms: f64,
    pub window_max_ms: f64,
    pub median_factor: f64,
    pub warmup_tags: u64,
    pub fee_per_s: f64,
    pub fee_base_ms: f64,
    pub stretch_max: f64,
    pub hard_ms: f64,
    pub answer_ms: f64,
    pub hold_ms: f64,
}

impl HoldConfig {
    pub fn params(&self, block_count: u64) -> HoldParams {
        HoldParams {
            block_count,
            reads: self.reads,
            macro_steps: self.macro_steps,
            mini_steps: self.mini_steps,
        }
    }

    pub fn validate(&self, block_count: u64) -> Result<(), String> {
        self.params(block_count).validate()?;
        let positive = [self.period_ms, self.hard_ms, self.answer_ms, self.median_factor];
        if positive.iter().any(|v| !v.is_finite() || *v <= 0.0) {
            return Err("hold period, deadlines and median factor must be positive".to_string());
        }
        if !(self.window_min_ms > 0.0 && self.window_min_ms <= self.window_max_ms && self.window_max_ms.is_finite()) {
            return Err("tag window must satisfy 0 < min <= max".to_string());
        }
        if !(self.fee_per_s >= 0.0 && self.fee_per_s.is_finite() && self.fee_base_ms >= 0.0 && self.stretch_max >= 1.0 && self.hold_ms > 0.0) {
            return Err("fee must be non-negative, stretch at least 1 and hold time positive".to_string());
        }
        if 2 + self.boundary_checks + self.random_checks > 256 {
            return Err("at most 256 checks per macro-round fit in a message".to_string());
        }
        if self.max_in_flight == 0 || self.warmup_tags == 0 {
            return Err("in-flight limit and warm-up must be positive".to_string());
        }
        Ok(())
    }
}

struct MacroRecord {
    index: u64,
    plan: RoundPlan,
    first_mini: u64,
    challenges: Vec<Seed>,
    tags: Vec<Hash>,
    commitment: Option<Commitment>,
    checks: Vec<u32>,
}

struct HoldVerifier {
    params: HoldParams,
    tag_key: Seed,
    arena_root: Hash,
    final_state: State,
}

fn open_block(opening: &LeafOpening, side: TreeSide, addr: u64) -> Option<&Block> {
    if opening.side != side || opening.leaf != addr / LEAF_BLOCKS as u64 || opening.blocks.len() != LEAF_BLOCKS {
        return None;
    }
    Some(&opening.blocks[(addr % LEAF_BLOCKS as u64) as usize])
}

impl HoldVerifier {
    fn verify_step(&self, record: &MacroRecord, commitment: &Commitment, proof: &StepProof) -> Result<(), String> {
        let plan = &record.plan;
        let block_count = self.params.block_count;
        let mini_steps = self.params.mini_steps;
        let j = proof.index;
        let position = (j / mini_steps) as usize;
        let mini = record.first_mini + position as u64;
        let challenge = record.challenges.get(position).ok_or("no challenge for step")?;
        let w = plan.kind.write_position(j, block_count);
        let mut state = match (&proof.before, j) {
            (None, 0) => self.final_state,
            (Some(before), j) if j > 0 => {
                let previous = plan.kind.write_position(j - 1, block_count);
                state_after_write(open_block(before, TreeSide::New, previous).ok_or(format!("step {j}: bad previous block"))?)
            }
            _ => return Err(format!("step {j}: bad previous state")),
        };
        if j % mini_steps == 0 {
            state = mini_absorb(&state, challenge, mini);
        }
        if proof.reads.len() != plan.kind.reads_at(j) as usize {
            return Err(format!("step {j}: wrong number of reads"));
        }
        let mut reads = proof.reads.iter();
        let side_for = |addr: u64| if written_before(addr, j, plan, block_count) { TreeSide::New } else { TreeSide::Old };
        let result = plan_step_core(
            &plan.kind,
            j,
            &mut state,
            block_count,
            mini_key(challenge, mini),
            |a, _| reads.next().and_then(|o| open_block(o, side_for(a), a)).map(std::slice::from_ref),
            |addr, _| open_block(&proof.old, TreeSide::Old, addr).map(|b| lines_to_node(std::slice::from_ref(b))),
        );
        let Some(Written { addr: written, new: [new, ..], .. }) = result else {
            return Err(format!("step {j}: bad read or old value"));
        };
        if written != w || open_block(&proof.after, TreeSide::New, w) != Some(&new) {
            return Err(format!("step {j}: written block not in new arena root"));
        }
        if j + 1 == plan.steps && state != commitment.final_state {
            return Err("last step does not match final state".to_string());
        }
        Ok(())
    }

    /// Every tag must be the tag of its mini-round subtree root, and these roots must make up the new window
    /// that the window proof just tied to the new arena root. So all blocks of a mini-round are fixed when its tag arrives.
    fn verify_tags(&self, record: &MacroRecord, answer: &Answer) -> Result<(), String> {
        let p = self.params;
        let per = p.minis_per_macro();
        let minis = &answer.window.minis;
        if minis.len() as u64 != per {
            return Err("wrong number of mini-round roots".to_string());
        }
        for (position, (root, tag)) in minis.iter().zip(&record.tags).enumerate() {
            if tag_of_root(&self.tag_key, record.first_mini + position as u64, root) != *tag {
                return Err(format!("mini-round {}: tag does not match the mini-round subtree", record.first_mini + position as u64));
            }
        }
        let k = p.mini_depth();
        let nodes = window_rewritten_nodes(&crate::protocol::write_window(&record.plan, p.block_count)).ok_or("window not aligned to mini-rounds")?;
        if nodes.len() != answer.window.new_rewritten.len() {
            return Err("malformed write window proof".to_string());
        }
        let first_node = p.mini_node(record.index, 0);
        let nodes_total = p.block_count / p.mini_steps as u64;
        for (&(depth, index), claimed) in nodes.iter().zip(&answer.window.new_rewritten) {
            if depth < k {
                return Err("window not aligned to mini-rounds".to_string());
            }
            let lo = index << (depth - k);
            let hi = ((index + 1) << (depth - k)).min(nodes_total);
            let level: Vec<Hash> = (lo..hi)
                .map(|node| minis.get(((node + nodes_total - first_node) % nodes_total) as usize).copied())
                .collect::<Option<_>>()
                .ok_or("mini-round roots do not cover the window")?;
            if combine_level(level, depth - k) != Some(*claimed) {
                return Err("mini-round roots do not match the new window".to_string());
            }
        }
        Ok(())
    }

    fn verify_macro(&mut self, record: &MacroRecord, answer: &Answer) -> Result<(), String> {
        let commitment = record.commitment.as_ref().ok_or("no commitment")?;
        let block_count = self.params.block_count;
        let per = self.params.minis_per_macro() as usize;
        if record.challenges.len() != per || record.tags.len() != per {
            return Err("macro-round incomplete".to_string());
        }
        if answer.steps.len() != record.checks.len() {
            return Err("answer does not match checks".to_string());
        }
        let (old, new) = window_roots(&write_window(&record.plan, block_count), &answer.window).ok_or("malformed write window proof")?;
        if old != self.arena_root {
            return Err("write window proof does not match previous arena root".to_string());
        }
        if new != commitment.arena_root {
            return Err("arena changed outside the write window".to_string());
        }
        let claims = collect_claims(&answer.steps).ok_or("conflicting or malformed openings")?;
        let leaves = block_count / LEAF_BLOCKS as u64;
        if !multiproof_reaches_root(&self.arena_root, leaves, &claims.old_arena, &answer.proofs.old_arena) {
            return Err("old openings not in previous arena root".to_string());
        }
        if !multiproof_reaches_root(&commitment.arena_root, leaves, &claims.new_arena, &answer.proofs.new_arena) {
            return Err("new openings not in new arena root".to_string());
        }
        for (proof, &j) in answer.steps.iter().zip(&record.checks) {
            if proof.index != j {
                return Err("answer for wrong step".to_string());
            }
            self.verify_step(record, commitment, proof)?;
        }
        self.verify_tags(record, answer)?;
        self.arena_root = commitment.arena_root;
        self.final_state = commitment.final_state;
        Ok(())
    }
}

pub struct HoldServer {
    config: HoldConfig,
    params: HoldParams,
    verifier: HoldVerifier,
    hold_start: f64,
    released: u64,
    next_tag: u64,
    window_ms: f64,
    overdue_ms: f64,
    last_tag_at: f64,
    latency_sum: f64,
    latency_max: f64,
    last_latency: f64,
    latencies: Vec<f64>,
    macros: Vec<MacroRecord>,
    next_commit: u64,
    verified_macros: u64,
    pending_answer: Option<(u64, f64)>,
    outcome: Option<Result<String, String>>,
}

const WAKE_EPSILON_MS: f64 = 1e-3;

impl HoldServer {
    pub fn new(config: HoldConfig, block_count: u64, seed: &Seed, arena_root: Hash, final_state: State, now: f64) -> HoldServer {
        let params = config.params(block_count);
        HoldServer {
            config,
            params,
            verifier: HoldVerifier {
                params,
                tag_key: tag_key(seed),
                arena_root,
                final_state,
            },
            hold_start: now,
            released: 0,
            next_tag: 0,
            window_ms: config.window_max_ms,
            overdue_ms: 0.0,
            last_tag_at: now,
            latency_sum: 0.0,
            latency_max: 0.0,
            last_latency: 0.0,
            latencies: Vec::new(),
            macros: Vec::new(),
            next_commit: 0,
            verified_macros: 0,
            pending_answer: None,
            outcome: None,
        }
    }

    pub fn outcome(&self) -> Option<&Result<String, String>> {
        self.outcome.as_ref()
    }

    pub fn hold_start(&self) -> f64 {
        self.hold_start
    }

    pub fn tags_received(&self) -> u64 {
        self.next_tag
    }

    pub fn released(&self) -> u64 {
        self.released
    }

    pub fn verified_macros(&self) -> u64 {
        self.verified_macros
    }

    pub fn window_ms(&self) -> f64 {
        self.window_ms
    }

    pub fn latencies(&self) -> &[f64] {
        &self.latencies
    }

    pub fn mean_latency_ms(&self) -> f64 {
        if self.next_tag == 0 { 0.0 } else { self.latency_sum / self.next_tag as f64 }
    }

    pub fn max_latency_ms(&self) -> f64 {
        self.latency_max
    }

    pub fn fee(&self) -> f64 {
        self.config.fee_per_s * ((self.window_ms - self.config.fee_base_ms) / 1000.0).max(0.0)
    }

    pub fn nominal_release(&self, index: u64) -> f64 {
        self.hold_start + index as f64 * self.config.period_ms
    }

    pub fn overdue_ms(&self, now: f64) -> f64 {
        let mut total = self.overdue_ms;
        if self.next_tag < self.released || self.blocked_by_client() {
            let start = (self.nominal_release(self.next_tag) + self.window_ms).max(self.last_tag_at);
            total += (now - start).max(0.0);
        }
        total
    }

    pub fn credited_ms(&self, now: f64) -> f64 {
        let verified_until = self.nominal_release(self.verified_macros * self.params.minis_per_macro());
        (now.min(verified_until) - self.hold_start) - self.overdue_ms(now)
    }

    pub fn required_ms(&self) -> f64 {
        self.config.hold_ms * (1.0 + self.fee())
    }

    fn stretch_limit_at(&self) -> f64 {
        self.hold_start + self.config.hold_ms * self.config.stretch_max
    }

    fn macro_of(&self, mini: u64) -> u64 {
        mini / self.params.minis_per_macro()
    }

    fn blocked_by_client(&self) -> bool {
        self.released - self.next_tag >= self.config.max_in_flight
            || self.macro_of(self.released) > self.verified_macros + self.config.max_unverified_macros
    }

    fn enough_released(&self) -> bool {
        self.released % self.params.minis_per_macro() == 0
            && self.nominal_release(self.released) >= self.hold_start + self.required_ms() + self.overdue_ms
    }

    fn release_blocked(&self) -> bool {
        self.blocked_by_client() || self.enough_released()
    }

    fn credited_at(&self) -> Option<f64> {
        if self.pending_answer.is_some() || self.next_tag < self.released || self.blocked_by_client() {
            return None;
        }
        let at = self.hold_start + self.required_ms() + self.overdue_ms;
        let verified_until = self.nominal_release(self.verified_macros * self.params.minis_per_macro());
        (at <= verified_until).then_some(at)
    }

    fn commit_deadline(&self) -> Option<f64> {
        let last_mini = (self.next_commit + 1) * self.params.minis_per_macro() - 1;
        (last_mini < self.released).then(|| self.nominal_release(last_mini) + self.config.hard_ms)
    }

    pub fn next_wakeup(&self) -> f64 {
        let mut at = self.stretch_limit_at() + WAKE_EPSILON_MS;
        if !self.release_blocked() {
            at = at.min(self.nominal_release(self.released));
        }
        if self.next_tag < self.released {
            at = at.min(self.nominal_release(self.next_tag) + self.config.hard_ms + WAKE_EPSILON_MS);
        }
        if let Some((_, deadline)) = self.pending_answer {
            at = at.min(deadline + WAKE_EPSILON_MS);
        }
        if let Some(deadline) = self.commit_deadline() {
            at = at.min(deadline + WAKE_EPSILON_MS);
        }
        if let Some(credited_at) = self.credited_at() {
            at = at.min(credited_at + WAKE_EPSILON_MS);
        }
        at
    }

    pub fn status(&self, now: f64) -> HoldStatus {
        HoldStatus {
            window_ms: self.window_ms.round().clamp(0.0, u16::MAX as f64) as u16,
            fee_permille: (self.fee() * 1000.0).round().clamp(0.0, u16::MAX as f64) as u16,
            overdue_ms: self.overdue_ms(now).round().clamp(0.0, u32::MAX as f64) as u32,
            tags_received: self.next_tag.min(u32::MAX as u64) as u32,
            last_latency_ms: self.last_latency.round().clamp(0.0, u16::MAX as f64) as u16,
        }
    }

    fn fail(&mut self, reason: String) -> Vec<ToClient> {
        if self.outcome.is_none() {
            self.outcome = Some(Err(reason.clone()));
        }
        vec![ToClient::Done {
            accepted: false,
            detail: reason,
        }]
    }

    fn record_mut(&mut self, index: u64) -> Option<&mut MacroRecord> {
        self.macros.iter_mut().find(|r| r.index == index)
    }

    pub fn release_due(&mut self, now: f64, fresh: &mut dyn FnMut() -> Seed) -> Vec<ToClient> {
        let mut out = Vec::new();
        if self.outcome.is_some() {
            return out;
        }
        while self.nominal_release(self.released) <= now && !self.release_blocked() {
            let index = self.released;
            let macro_index = self.macro_of(index);
            if index % self.params.minis_per_macro() == 0 {
                self.macros.push(MacroRecord {
                    index: macro_index,
                    plan: self.params.macro_plan(macro_index),
                    first_mini: index,
                    challenges: Vec::new(),
                    tags: Vec::new(),
                    commitment: None,
                    checks: Vec::new(),
                });
            }
            let challenge = fresh();
            if let Some(record) = self.record_mut(macro_index) {
                record.challenges.push(challenge);
            }
            self.released += 1;
            out.push(ToClient::Mini {
                index,
                challenge,
                status: self.status(now),
            });
        }
        out
    }

    pub fn tick(&mut self, now: f64, fresh: &mut dyn FnMut() -> Seed) -> Vec<ToClient> {
        if self.outcome.is_some() {
            return Vec::new();
        }
        if self.next_tag < self.released {
            let late = now - self.nominal_release(self.next_tag);
            if late > self.config.hard_ms {
                return self.fail(format!("mini-round {}: no tag {late:.0} ms after release", self.next_tag));
            }
        }
        if now > self.stretch_limit_at() {
            return self.fail(self.stretch_failure(now));
        }
        if self.commit_deadline().is_some_and(|deadline| now > deadline) {
            return self.fail(format!("macro-round {}: commitment deadline missed", self.next_commit));
        }
        if let Some((index, deadline)) = self.pending_answer {
            if now > deadline {
                return self.fail(format!("macro-round {index}: answer deadline missed"));
            }
        }
        if let Some(done) = self.accept_if_credited(now) {
            return done;
        }
        self.release_due(now, fresh)
    }

    fn stretch_failure(&self, now: f64) -> String {
        format!(
            "hold not credited in time: {:.1} s of {:.1} s credited, overdue {:.0} ms, window {:.0} ms",
            self.credited_ms(now) / 1000.0,
            self.required_ms() / 1000.0,
            self.overdue_ms(now),
            self.window_ms
        )
    }

    fn choose_checks(&mut self, fresh: &mut dyn FnMut() -> Seed) -> Vec<u32> {
        let mut random = || u64::from_le_bytes(fresh()[..8].try_into().unwrap());
        let macro_steps = self.params.macro_steps as u64;
        let mini_steps = self.params.mini_steps as u64;
        let per = self.params.minis_per_macro();
        let mut seen: HashSet<u64> = HashSet::new();
        let mut out: Vec<u64> = Vec::new();
        for forced in [0, macro_steps - 1] {
            if seen.insert(forced) {
                out.push(forced);
            }
        }
        let boundaries = (per - 1).min(self.config.boundary_checks as u64);
        let mut picked: BTreeSet<u64> = BTreeSet::new();
        while (picked.len() as u64) < boundaries {
            picked.insert(random() % (per - 1));
        }
        for position in picked {
            let j = (position + 1) * mini_steps - 1;
            if seen.insert(j) {
                out.push(j);
            }
        }
        let target = (out.len() + self.config.random_checks).min(macro_steps as usize);
        while out.len() < target {
            let j = random() % macro_steps;
            if seen.insert(j) {
                out.push(j);
            }
        }
        out.into_iter().map(|j| j as u32).collect()
    }

    pub fn on_tag(&mut self, index: u64, tag: Hash, now: f64, fresh: &mut dyn FnMut() -> Seed) -> Vec<ToClient> {
        if self.outcome.is_some() {
            return Vec::new();
        }
        if index != self.next_tag {
            return self.fail(format!("tag for mini-round {index}, expected {}", self.next_tag));
        }
        if index >= self.released {
            return self.fail(format!("tag for unreleased mini-round {index}"));
        }
        let released_at = self.nominal_release(index);
        let latency = now - released_at;
        if latency > self.config.hard_ms {
            return self.fail(format!("mini-round {index}: tag {latency:.0} ms after release"));
        }
        let overdue_from = (released_at + self.window_ms).max(self.last_tag_at);
        self.overdue_ms += (now - overdue_from).max(0.0);
        self.last_tag_at = now;
        self.latency_sum += latency;
        self.latency_max = self.latency_max.max(latency);
        self.last_latency = latency;
        self.latencies.push(latency);
        if self.latencies.len() as u64 == self.config.warmup_tags {
            let mut sorted = self.latencies.clone();
            sorted.sort_by(f64::total_cmp);
            let median = sorted[sorted.len() / 2];
            self.window_ms = (self.config.median_factor * median).clamp(self.config.window_min_ms, self.config.window_max_ms);
        }
        self.next_tag = index + 1;
        let macro_index = self.macro_of(index);
        match self.record_mut(macro_index) {
            Some(record) => record.tags.push(tag),
            None => return self.fail("tag for unknown macro-round".to_string()),
        }
        self.release_due(now, fresh)
    }

    pub fn on_commit(&mut self, index: u64, commitment: Commitment, now: f64, fresh: &mut dyn FnMut() -> Seed) -> Vec<ToClient> {
        if self.outcome.is_some() {
            return Vec::new();
        }
        if index != self.next_commit {
            return self.fail(format!("commitment for macro-round {index}, expected {}", self.next_commit));
        }
        if self.commit_deadline().is_some_and(|deadline| now > deadline) {
            return self.fail(format!("macro-round {index}: commitment deadline missed"));
        }
        if self.pending_answer.is_some() {
            return self.fail("commitment before previous macro-round was answered".to_string());
        }
        let per = self.params.minis_per_macro() as usize;
        if !self.record_mut(index).is_some_and(|r| r.tags.len() == per) {
            return self.fail(format!("macro-round {index}: commitment before all tags"));
        }
        let checks = self.choose_checks(fresh);
        let record = self.record_mut(index).unwrap();
        record.commitment = Some(commitment);
        record.checks = checks.clone();
        self.next_commit += 1;
        self.pending_answer = Some((index, now + self.config.answer_ms));
        vec![ToClient::MacroChecks { index, steps: checks }]
    }

    pub fn on_answer(&mut self, index: u64, answer: &Answer, now: f64, fresh: &mut dyn FnMut() -> Seed) -> Vec<ToClient> {
        if self.outcome.is_some() {
            return Vec::new();
        }
        let Some((pending, deadline)) = self.pending_answer else {
            return self.fail("answer without checks".to_string());
        };
        if pending != index {
            return self.fail(format!("answer for macro-round {index}, expected {pending}"));
        }
        if now > deadline {
            return self.fail(format!("macro-round {index}: answer deadline missed"));
        }
        self.pending_answer = None;
        let position = self.macros.iter().position(|r| r.index == index).unwrap();
        let record = self.macros.remove(position);
        if let Err(e) = self.verifier.verify_macro(&record, answer) {
            return self.fail(format!("macro-round {index}: {e}"));
        }
        self.verified_macros = index + 1;
        if let Some(done) = self.accept_if_credited(now) {
            return done;
        }
        self.release_due(now, fresh)
    }

    fn accept_if_credited(&mut self, now: f64) -> Option<Vec<ToClient>> {
        if self.outcome.is_some() || self.credited_ms(now) < self.required_ms() {
            return None;
        }
        let detail = format!(
            "accepted after {} macro-rounds ({} mini-rounds), hold {:.1} s, window {:.0} ms, fee {:.1}%, overdue {:.0} ms, latency mean {:.0} max {:.0} ms",
            self.verified_macros,
            self.next_tag,
            (now - self.hold_start) / 1000.0,
            self.window_ms,
            100.0 * self.fee(),
            self.overdue_ms(now),
            self.mean_latency_ms(),
            self.latency_max
        );
        self.outcome = Some(Ok(detail.clone()));
        Some(vec![ToClient::Done { accepted: true, detail }])
    }
}
