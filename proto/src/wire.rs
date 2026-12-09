use crate::merkle::{Hash, WindowProof};
use crate::protocol::{Answer, Checks, Commitment, LeafOpening, RoundPlan, StepProof, TreeProofs, TreeSide};
use crate::{BLOCK_BYTES, Block, MAX_SESSION_READS, STATE_BYTES, Seed, State, StepKind};

pub const MAX_MESSAGE_BYTES: usize = 4 << 20;
const MAX_CHECKS: usize = 256;
const MAX_LEAF_BLOCKS: usize = 4;
const MAX_PROOF_HASHES: usize = 1 << 17;
const MAX_WINDOW_HASHES: usize = 256;
const MAX_EDGE_LEAVES: usize = 2;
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
        StepKind::Session { reads, start } => {
            w.u8(0);
            w.u32(reads);
            w.u64(start);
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
        0 => StepKind::Session { reads: count, start },
        1 => StepKind::Sweep { refs: count, start },
        _ => return Err("unknown step kind".to_string()),
    };
    Ok(RoundPlan { kind, steps: r.u32()? })
}

fn write_opening(w: &mut Writer, o: &LeafOpening) {
    w.u8(match o.side {
        TreeSide::Old => 0,
        TreeSide::New => 1,
    });
    w.u64(o.leaf);
    write_blocks(w, &o.blocks);
}

fn read_opening(r: &mut Reader) -> WireResult<LeafOpening> {
    let side = match r.u8()? {
        0 => TreeSide::Old,
        1 => TreeSide::New,
        _ => return Err("bad tree side".to_string()),
    };
    let leaf = r.u64()?;
    let blocks = read_blocks(r)?;
    Ok(LeafOpening { side, leaf, blocks })
}

fn write_blocks(w: &mut Writer, blocks: &[Block]) {
    w.len(blocks.len());
    for block in blocks {
        w.bytes(block);
    }
}

fn read_blocks(r: &mut Reader) -> WireResult<Vec<Block>> {
    let n = r.len(MAX_LEAF_BLOCKS)?;
    let mut blocks: Vec<Block> = Vec::with_capacity(n);
    for _ in 0..n {
        blocks.push(r.array::<BLOCK_BYTES>()?);
    }
    Ok(blocks)
}

fn write_edges(w: &mut Writer, edges: &[Vec<Block>]) {
    w.len(edges.len());
    for blocks in edges {
        write_blocks(w, blocks);
    }
}

fn read_edges(r: &mut Reader) -> WireResult<Vec<Vec<Block>>> {
    let n = r.len(MAX_EDGE_LEAVES)?;
    let mut edges = Vec::with_capacity(n);
    for _ in 0..n {
        edges.push(read_blocks(r)?);
    }
    Ok(edges)
}

fn write_hashes(w: &mut Writer, hashes: &[Hash]) {
    w.len(hashes.len());
    for h in hashes {
        w.bytes(h);
    }
}

fn read_hashes(r: &mut Reader, max: usize) -> WireResult<Vec<Hash>> {
    let n = r.len(max)?;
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
        match &s.before {
            Some(o) => {
                w.u8(1);
                write_opening(w, o);
            }
            None => w.u8(0),
        }
        w.len(s.reads.len());
        for o in &s.reads {
            write_opening(w, o);
        }
        write_opening(w, &s.old);
        write_opening(w, &s.after);
    }
    write_hashes(w, &a.window.untouched);
    write_hashes(w, &a.window.old_rewritten);
    write_hashes(w, &a.window.new_rewritten);
    write_edges(w, &a.window.old_edges);
    write_edges(w, &a.window.new_edges);
    write_hashes(w, &a.proofs.old_arena);
    write_hashes(w, &a.proofs.new_arena);
}

fn read_answer(r: &mut Reader) -> WireResult<Answer> {
    let n = r.len(MAX_CHECKS)?;
    let mut steps = Vec::with_capacity(n);
    for _ in 0..n {
        let index = r.u32()?;
        let before = match r.u8()? {
            0 => None,
            1 => Some(read_opening(r)?),
            _ => return Err("bad option tag".to_string()),
        };
        let reads_n = r.len(MAX_SESSION_READS as usize)?;
        let mut reads = Vec::with_capacity(reads_n);
        for _ in 0..reads_n {
            reads.push(read_opening(r)?);
        }
        steps.push(StepProof {
            index,
            before,
            reads,
            old: read_opening(r)?,
            after: read_opening(r)?,
        });
    }
    let window = WindowProof {
        untouched: read_hashes(r, MAX_WINDOW_HASHES)?,
        old_rewritten: read_hashes(r, MAX_WINDOW_HASHES)?,
        new_rewritten: read_hashes(r, MAX_WINDOW_HASHES)?,
        old_edges: read_edges(r)?,
        new_edges: read_edges(r)?,
    };
    let proofs = TreeProofs {
        old_arena: read_hashes(r, MAX_PROOF_HASHES)?,
        new_arena: read_hashes(r, MAX_PROOF_HASHES)?,
    };
    Ok(Answer { steps, window, proofs })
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
            ServerMessage::Checks(Checks { steps })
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
