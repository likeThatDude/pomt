use crate::merkle::{Hash, WindowProof};
use crate::protocol::{Answer, Checks, Commitment, LeafOpening, RoundPlan, StepProof, TreeProofs, TreeSide};
use crate::{BLOCK_BYTES, Block, MAX_SESSION_READS, ReadRange, RoundNumber, Seed, SessionId, StepKind};

pub const PROTOCOL_VERSION: u32 = 9;
pub const MAX_MESSAGE_BYTES: usize = 4 << 20;
const LEGACY_VERSION: u32 = 1;
const MAX_CHECKS: usize = 256;
const MAX_LEAF_BLOCKS: usize = 4;
const MAX_PROOF_HASHES: usize = 1 << 17;
pub const MAX_WINDOW_HASHES: usize = 256;
const MAX_EDGE_LEAVES: usize = 2;
const MAX_TEXT: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RoundChallenge {
    pub round: u32,
    pub challenge: RoundNumber,
    pub plan: RoundPlan,
    pub deadline_ms: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HoldShape {
    pub reads: u32,
    pub mini_steps: u32,
    pub macro_steps: u32,
    pub period_us: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HoldStatus {
    pub window_ms: u16,
    pub fee_permille: u16,
    pub overdue_ms: u32,
    pub tags_received: u32,
    pub last_latency_ms: u16,
}

pub enum ServerMessage {
    Hello { version: u32, seed: SessionId, block_count: u64, hold: HoldShape },
    Challenge(RoundChallenge),
    ChecksAndNext { round: u32, checks: Checks, next: Option<RoundChallenge> },
    Mini { index: u64, challenge: Seed, status: HoldStatus },
    MacroChecks { index: u32, checks: Checks },
    Done { accepted: bool, detail: String },
}

pub enum ClientMessage {
    Ready { version: u32 },
    Commit { round: u32, commitment: Commitment },
    Answer { round: u32, answer: Answer },
    Tag { index: u64, tag: Hash },
    MacroCommit { index: u32, commitment: Commitment },
    MacroAnswer { index: u32, answer: Answer },
}

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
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
    fn u16(&mut self) -> WireResult<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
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
    fn at_end(&self) -> bool {
        self.pos == self.data.len()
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
        StepKind::Sweep { refs, start, read_range } => {
            w.u8(1);
            w.u32(refs);
            w.u64(start);
            w.u8(match read_range {
                ReadRange::EarlierNodes => 0,
                ReadRange::AllNodes => 1,
            });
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
        1 => StepKind::Sweep {
            refs: count,
            start,
            read_range: match r.u8()? {
                0 => ReadRange::EarlierNodes,
                1 => ReadRange::AllNodes,
                _ => return Err("unknown read range".to_string()),
            },
        },
        _ => return Err("unknown step kind".to_string()),
    };
    Ok(RoundPlan { kind, steps: r.u32()? })
}

fn write_challenge(w: &mut Writer, c: &RoundChallenge) {
    w.u32(c.round);
    w.bytes(&c.challenge);
    write_plan(w, &c.plan);
    w.u32(c.deadline_ms);
}

fn read_challenge(r: &mut Reader) -> WireResult<RoundChallenge> {
    Ok(RoundChallenge {
        round: r.u32()?,
        challenge: r.array::<64>()?,
        plan: read_plan(r)?,
        deadline_ms: r.u32()?,
    })
}

fn write_checks(w: &mut Writer, c: &Checks) {
    w.len(c.steps.len());
    for s in &c.steps {
        w.u32(*s);
    }
}

fn read_checks(r: &mut Reader) -> WireResult<Checks> {
    let n = r.len(MAX_CHECKS)?;
    let mut steps = Vec::with_capacity(n);
    for _ in 0..n {
        steps.push(r.u32()?);
    }
    Ok(Checks { steps })
}

fn read_version(r: &mut Reader) -> WireResult<u32> {
    if r.at_end() {
        return Ok(LEGACY_VERSION);
    }
    r.u32()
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
    let mut out = Vec::with_capacity(n.min((r.data.len() - r.pos) / 32));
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
    write_hashes(w, &a.window.minis);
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
        minis: read_hashes(r, MAX_WINDOW_HASHES)?,
    };
    let proofs = TreeProofs {
        old_arena: read_hashes(r, MAX_PROOF_HASHES)?,
        new_arena: read_hashes(r, MAX_PROOF_HASHES)?,
    };
    Ok(Answer { steps, window, proofs })
}

fn read_commitment(r: &mut Reader) -> WireResult<Commitment> {
    Ok(Commitment {
        arena_root: r.array::<32>()?,
    })
}

pub fn encode_server(message: &ServerMessage) -> Vec<u8> {
    let mut w = Writer { buf: Vec::new() };
    match message {
        ServerMessage::Hello { version, seed, block_count, hold } => {
            w.u8(1);
            w.bytes(seed);
            w.u64(*block_count);
            w.u32(*version);
            w.u32(hold.reads);
            w.u32(hold.mini_steps);
            w.u32(hold.macro_steps);
            w.u32(hold.period_us);
        }
        ServerMessage::Challenge(c) => {
            w.u8(2);
            write_challenge(&mut w, c);
        }
        ServerMessage::ChecksAndNext { round, checks, next } => {
            w.u8(5);
            w.u32(*round);
            match next {
                Some(c) => {
                    w.u8(1);
                    write_challenge(&mut w, c);
                }
                None => w.u8(0),
            }
            write_checks(&mut w, checks);
        }
        ServerMessage::Mini { index, challenge, status } => {
            w.u8(6);
            w.u64(*index);
            w.bytes(challenge);
            w.u16(status.window_ms);
            w.u16(status.fee_permille);
            w.u32(status.overdue_ms);
            w.u32(status.tags_received);
            w.u16(status.last_latency_ms);
        }
        ServerMessage::MacroChecks { index, checks } => {
            w.u8(7);
            w.u32(*index);
            write_checks(&mut w, checks);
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
        1 => {
            let seed = r.array::<64>()?;
            let block_count = r.u64()?;
            let version = read_version(&mut r)?;
            if version != PROTOCOL_VERSION {
                return Ok(ServerMessage::Hello {
                    version,
                    seed,
                    block_count,
                    hold: HoldShape::default(),
                });
            }
            let hold = HoldShape {
                reads: r.u32()?,
                mini_steps: r.u32()?,
                macro_steps: r.u32()?,
                period_us: r.u32()?,
            };
            ServerMessage::Hello {
                version,
                seed,
                block_count,
                hold,
            }
        }
        2 => ServerMessage::Challenge(read_challenge(&mut r)?),
        5 => {
            let round = r.u32()?;
            let next = match r.u8()? {
                0 => None,
                1 => Some(read_challenge(&mut r)?),
                _ => return Err("bad option tag".to_string()),
            };
            ServerMessage::ChecksAndNext {
                round,
                next,
                checks: read_checks(&mut r)?,
            }
        }
        6 => ServerMessage::Mini {
            index: r.u64()?,
            challenge: r.array::<32>()?,
            status: HoldStatus {
                window_ms: r.u16()?,
                fee_permille: r.u16()?,
                overdue_ms: r.u32()?,
                tags_received: r.u32()?,
                last_latency_ms: r.u16()?,
            },
        },
        7 => ServerMessage::MacroChecks {
            index: r.u32()?,
            checks: read_checks(&mut r)?,
        },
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
        ClientMessage::Ready { version } => {
            w.u8(3);
            w.u32(*version);
        }
        ClientMessage::Commit { round, commitment } => {
            w.u8(1);
            w.u32(*round);
            w.bytes(&commitment.arena_root);
        }
        ClientMessage::Answer { round, answer } => {
            w.u8(2);
            w.u32(*round);
            write_answer(&mut w, answer);
        }
        ClientMessage::Tag { index, tag } => {
            w.u8(4);
            w.u64(*index);
            w.bytes(tag);
        }
        ClientMessage::MacroCommit { index, commitment } => {
            w.u8(5);
            w.u32(*index);
            w.bytes(&commitment.arena_root);
        }
        ClientMessage::MacroAnswer { index, answer } => {
            w.u8(6);
            w.u32(*index);
            write_answer(&mut w, answer);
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
        1 => ClientMessage::Commit {
            round: r.u32()?,
            commitment: read_commitment(&mut r)?,
        },
        2 => ClientMessage::Answer {
            round: r.u32()?,
            answer: read_answer(&mut r)?,
        },
        3 => ClientMessage::Ready {
            version: read_version(&mut r)?,
        },
        4 => ClientMessage::Tag {
            index: r.u64()?,
            tag: r.array::<32>()?,
        },
        5 => ClientMessage::MacroCommit {
            index: r.u32()?,
            commitment: read_commitment(&mut r)?,
        },
        6 => ClientMessage::MacroAnswer {
            index: r.u32()?,
            answer: read_answer(&mut r)?,
        },
        _ => return Err("unknown client message".to_string()),
    };
    r.finish()?;
    Ok(message)
}
