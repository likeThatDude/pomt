use crate::merkle::Hash;
use crate::protocol::{
    Answer, BlockHistory, Bracket, Checks, Commitment, EntryOpening, LeafOpening, LeafProof, Provenance, RoundPlan, Source, StepLeaf,
    StepProof, TreeProofs,
};
use crate::{BLOCK_BYTES, Block, STATE_BYTES, Seed, State, StepKind};

pub const MAX_MESSAGE_BYTES: usize = 4 << 20;
const MAX_CHECKS: usize = 256;
const MAX_READS: usize = 16;
const MAX_LEAF_BLOCKS: usize = 4;
const MAX_PROOF_HASHES: usize = 1 << 17;
const MAX_TEXT: usize = 1024;

pub enum ServerMessage {
    Hello { seed: Seed, block_count: u64 },
    Challenge { round: u32, challenge: Seed, plan: RoundPlan, deadline_ms: u32 },
    Checks(Checks),
    Done { accepted: bool, detail: String },
}

pub enum ClientMessage {
    Ready,
    Commit(Commitment),
    Answer(Answer),
}

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }
    fn len(&mut self, n: usize) {
        self.u32(n as u32);
    }
}

pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

type WireResult<T> = Result<T, String>;

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> WireResult<&'a [u8]> {
        if self.data.len() - self.pos < n {
            return Err("message truncated".to_string());
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }
    fn u8(&mut self) -> WireResult<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> WireResult<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> WireResult<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn array<const N: usize>(&mut self) -> WireResult<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn len(&mut self, max: usize) -> WireResult<usize> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(format!("list of {n} exceeds limit {max}"));
        }
        Ok(n)
    }
    fn finish(&self) -> WireResult<()> {
        if self.pos != self.data.len() {
            return Err("trailing bytes in message".to_string());
        }
        Ok(())
    }
}

fn write_plan(w: &mut Writer, plan: &RoundPlan) {
    match plan.kind {
        StepKind::Session { reads } => {
            w.u8(0);
            w.u32(reads);
            w.u64(0);
        }
        StepKind::Sweep { refs, start } => {
            w.u8(1);
            w.u32(refs);
            w.u64(start);
        }
    }
    w.u32(plan.steps);
}

fn read_plan(r: &mut Reader) -> WireResult<RoundPlan> {
    let tag = r.u8()?;
    let count = r.u32()?;
    let start = r.u64()?;
    let kind = match tag {
        0 => StepKind::Session { reads: count },
        1 => StepKind::Sweep { refs: count, start },
        _ => return Err("unknown step kind".to_string()),
    };
    Ok(RoundPlan { kind, steps: r.u32()? })
}

fn write_step_leaf(w: &mut Writer, leaf: &StepLeaf) {
    w.u32(leaf.index);
    w.bytes(&leaf.state_after);
    w.u64(leaf.w);
    w.bytes(&leaf.new);
}

fn read_step_leaf(r: &mut Reader) -> WireResult<StepLeaf> {
    Ok(StepLeaf {
        index: r.u32()?,
        state_after: r.array::<STATE_BYTES>()?,
        w: r.u64()?,
        new: r.array::<BLOCK_BYTES>()?,
    })
}

fn write_option<T>(w: &mut Writer, value: &Option<T>, write: impl Fn(&mut Writer, &T)) {
    match value {
        Some(v) => {
            w.u8(1);
            write(w, v);
        }
        None => w.u8(0),
    }
}

fn read_option<T>(r: &mut Reader, read: impl Fn(&mut Reader) -> WireResult<T>) -> WireResult<Option<T>> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(read(r)?)),
        _ => Err("bad option tag".to_string()),
    }
}

fn write_entry(w: &mut Writer, e: &EntryOpening) {
    w.u32(e.position);
    w.u64(e.addr);
    w.u32(e.step);
}

fn read_entry(r: &mut Reader) -> WireResult<EntryOpening> {
    Ok(EntryOpening {
        position: r.u32()?,
        addr: r.u64()?,
        step: r.u32()?,
    })
}

fn write_bracket(w: &mut Writer, b: &Bracket) {
    write_option(w, &b.below, write_entry);
    write_option(w, &b.above, write_entry);
}

fn read_bracket(r: &mut Reader) -> WireResult<Bracket> {
    Ok(Bracket {
        below: read_option(r, read_entry)?,
        above: read_option(r, read_entry)?,
    })
}

fn write_leaf_opening(w: &mut Writer, o: &LeafOpening) {
    w.u64(o.leaf);
    w.len(o.blocks.len());
    for block in &o.blocks {
        w.bytes(block);
    }
}

fn read_leaf_opening(r: &mut Reader) -> WireResult<LeafOpening> {
    let leaf = r.u64()?;
    let n = r.len(MAX_LEAF_BLOCKS)?;
    let mut blocks: Vec<Block> = Vec::with_capacity(n);
    for _ in 0..n {
        blocks.push(r.array::<BLOCK_BYTES>()?);
    }
    Ok(LeafOpening { leaf, blocks })
}

fn write_provenance(w: &mut Writer, p: &Provenance) {
    write_bracket(w, &p.bracket);
    match &p.source {
        Source::Start(o) => {
            w.u8(0);
            write_leaf_opening(w, o);
        }
        Source::InRound(l) => {
            w.u8(1);
            write_step_leaf(w, l);
        }
    }
}

fn read_provenance(r: &mut Reader) -> WireResult<Provenance> {
    let bracket = read_bracket(r)?;
    let source = match r.u8()? {
        0 => Source::Start(read_leaf_opening(r)?),
        1 => Source::InRound(read_step_leaf(r)?),
        _ => return Err("bad source tag".to_string()),
    };
    Ok(Provenance { bracket, source })
}

fn write_hashes(w: &mut Writer, hashes: &[Hash]) {
    w.len(hashes.len());
    for h in hashes {
        w.bytes(h);
    }
}

fn read_hashes(r: &mut Reader) -> WireResult<Vec<Hash>> {
    let n = r.len(MAX_PROOF_HASHES)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(r.array::<32>()?);
    }
    Ok(out)
}

fn write_answer(w: &mut Writer, a: &Answer) {
    w.len(a.steps.len());
    for s in &a.steps {
        w.u32(s.index);
        write_option(w, &s.before, write_step_leaf);
        w.len(s.reads.len());
        for p in &s.reads {
            write_provenance(w, p);
        }
        write_provenance(w, &s.old);
        write_step_leaf(w, &s.after);
        write_bracket(w, &s.write_bracket);
        write_option(w, &s.final_leaf, write_leaf_opening);
    }
    w.len(a.leaves.len());
    for l in &a.leaves {
        w.u64(l.leaf);
        write_leaf_opening(w, &l.old);
        write_leaf_opening(w, &l.new);
        w.len(l.history.len());
        for h in &l.history {
            write_bracket(w, &h.bracket);
            write_option(w, &h.writer, write_step_leaf);
        }
    }
    write_hashes(w, &a.proofs.transcript);
    write_hashes(w, &a.proofs.sorted);
    write_hashes(w, &a.proofs.old_arena);
    write_hashes(w, &a.proofs.new_arena);
}

fn read_answer(r: &mut Reader) -> WireResult<Answer> {
    let n = r.len(MAX_CHECKS)?;
    let mut steps = Vec::with_capacity(n);
    for _ in 0..n {
        let index = r.u32()?;
        let before = read_option(r, read_step_leaf)?;
        let reads_n = r.len(MAX_READS)?;
        let mut reads = Vec::with_capacity(reads_n);
        for _ in 0..reads_n {
            reads.push(read_provenance(r)?);
        }
        steps.push(StepProof {
            index,
            before,
            reads,
            old: read_provenance(r)?,
            after: read_step_leaf(r)?,
            write_bracket: read_bracket(r)?,
            final_leaf: read_option(r, read_leaf_opening)?,
        });
    }
    let n = r.len(MAX_CHECKS)?;
    let mut leaves = Vec::with_capacity(n);
    for _ in 0..n {
        let leaf = r.u64()?;
        let old = read_leaf_opening(r)?;
        let new = read_leaf_opening(r)?;
        let hn = r.len(MAX_LEAF_BLOCKS)?;
        let mut history = Vec::with_capacity(hn);
        for _ in 0..hn {
            history.push(BlockHistory {
                bracket: read_bracket(r)?,
                writer: read_option(r, read_step_leaf)?,
            });
        }
        leaves.push(LeafProof { leaf, old, new, history });
    }
    let proofs = TreeProofs {
        transcript: read_hashes(r)?,
        sorted: read_hashes(r)?,
        old_arena: read_hashes(r)?,
        new_arena: read_hashes(r)?,
    };
    Ok(Answer { steps, leaves, proofs })
}

pub fn encode_server(message: &ServerMessage) -> Vec<u8> {
    let mut w = Writer { buf: Vec::new() };
    match message {
        ServerMessage::Hello { seed, block_count } => {
            w.u8(1);
            w.bytes(seed);
            w.u64(*block_count);
        }
        ServerMessage::Challenge {
            round,
            challenge,
            plan,
            deadline_ms,
        } => {
            w.u8(2);
            w.u32(*round);
            w.bytes(challenge);
            write_plan(&mut w, plan);
            w.u32(*deadline_ms);
        }
        ServerMessage::Checks(c) => {
            w.u8(3);
            w.len(c.steps.len());
            for s in &c.steps {
                w.u32(*s);
            }
            w.len(c.leaves.len());
            for l in &c.leaves {
                w.u64(*l);
            }
        }
        ServerMessage::Done { accepted, detail } => {
            w.u8(4);
            w.u8(u8::from(*accepted));
            let text = detail.as_bytes();
            let text = &text[..text.len().min(MAX_TEXT)];
            w.len(text.len());
            w.bytes(text);
        }
    }
    w.buf
}

pub fn decode_server(data: &[u8]) -> WireResult<ServerMessage> {
    let mut r = Reader { data, pos: 0 };
    let message = match r.u8()? {
        1 => ServerMessage::Hello {
            seed: r.array::<32>()?,
            block_count: r.u64()?,
        },
        2 => ServerMessage::Challenge {
            round: r.u32()?,
            challenge: r.array::<32>()?,
            plan: read_plan(&mut r)?,
            deadline_ms: r.u32()?,
        },
        3 => {
            let n = r.len(MAX_CHECKS)?;
            let mut steps = Vec::with_capacity(n);
            for _ in 0..n {
                steps.push(r.u32()?);
            }
            let n = r.len(MAX_CHECKS)?;
            let mut leaves = Vec::with_capacity(n);
            for _ in 0..n {
                leaves.push(r.u64()?);
            }
            ServerMessage::Checks(Checks { steps, leaves })
        }
        4 => {
            let accepted = r.u8()? == 1;
            let n = r.len(MAX_TEXT)?;
            let detail = String::from_utf8_lossy(r.take(n)?).into_owned();
            ServerMessage::Done { accepted, detail }
        }
        _ => return Err("unknown server message".to_string()),
    };
    r.finish()?;
    Ok(message)
}

pub fn encode_client(message: &ClientMessage) -> Vec<u8> {
    let mut w = Writer { buf: Vec::new() };
    match message {
        ClientMessage::Ready => w.u8(3),
        ClientMessage::Commit(c) => {
            w.u8(1);
            w.bytes(&c.final_state);
            w.bytes(&c.transcript_root);
            w.bytes(&c.sorted_root);
            w.bytes(&c.arena_root);
        }
        ClientMessage::Answer(a) => {
            w.u8(2);
            write_answer(&mut w, a);
        }
    }
    w.buf
}

pub fn decode_client(data: &[u8]) -> WireResult<ClientMessage> {
    if data.len() > MAX_MESSAGE_BYTES {
        return Err("message too large".to_string());
    }
    let mut r = Reader { data, pos: 0 };
    let message = match r.u8()? {
        1 => {
            let final_state: State = r.array::<STATE_BYTES>()?;
            ClientMessage::Commit(Commitment {
                final_state,
                transcript_root: r.array::<32>()?,
                sorted_root: r.array::<32>()?,
                arena_root: r.array::<32>()?,
            })
        }
        2 => ClientMessage::Answer(read_answer(&mut r)?),
        3 => ClientMessage::Ready,
        _ => return Err("unknown client message".to_string()),
    };
    r.finish()?;
    Ok(message)
}
