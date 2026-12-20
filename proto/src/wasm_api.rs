use std::sync::Mutex;

use crate::driver::{ClientDriver, DriverOutcome};
use crate::{Mix, WriteMix, fill_arena, run_steps_with_write, sweep_line_step_core};

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn host_now_ms() -> f64;
    fn host_hash_groups(epoch: u32, first_group: u32, groups: u32, ptr: *const u8, len: u32, leaf_count: u32, base: u32) -> u32;
}

fn wasm_sink(c: &crate::feed::GroupChunk, bytes: &[u8]) -> bool {
    unsafe { host_hash_groups(c.epoch, c.first_group as u32, c.groups, bytes.as_ptr(), bytes.len() as u32, c.leaf_count as u32, c.base) == 1 }
}

static HASHER_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn sink_now() -> Option<crate::feed::HashSink> {
    HASHER_ON.load(std::sync::atomic::Ordering::Relaxed).then_some(wasm_sink as crate::feed::HashSink)
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_set_hasher(on: u32) {
    HASHER_ON.store(on != 0, std::sync::atomic::Ordering::Relaxed);
    if let Some(driver) = DRIVER.lock().unwrap().as_mut() {
        driver.set_sink(sink_now());
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_force_commit() -> i32 {
    match DRIVER.lock().unwrap().as_mut() {
        Some(driver) => {
            driver.force_commit();
            (driver.continue_ready()) as i32
        }
        None => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_hash_result(epoch: u32, first_group: u32, groups: u32) -> i32 {
    let inbox = std::mem::take(&mut *INBOX.lock().unwrap());
    let (roots, _) = inbox.as_chunks::<32>();
    if roots.len() != groups as usize {
        return 0;
    }
    match DRIVER.lock().unwrap().as_mut() {
        Some(driver) => (driver.deliver_roots(epoch, first_group as u64, roots) == DriverOutcome::Busy) as i32,
        None => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_hasher_groups(leaf_count: u32, base: u32, first_group: u32) -> u32 {
    let inbox = INBOX.lock().unwrap();
    let mut roots = Vec::new();
    crate::merkle::group_roots_from_bytes(leaf_count as u64, base as usize, first_group as u64, &inbox, &mut roots);
    *OUTBOX.lock().unwrap() = roots.as_flattened().to_vec();
    roots.len() as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_hasher_failures() -> u32 {
    DRIVER.lock().unwrap().as_ref().map_or(0, |d| d.hasher_failures)
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_hasher_restarted() {
    if let Some(driver) = DRIVER.lock().unwrap().as_mut() {
        driver.hasher_restarted();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_hasher_lagging() -> i32 {
    DRIVER.lock().unwrap().as_ref().is_some_and(|d| d.hasher_lagging) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_waiting_hashes() -> i32 {
    DRIVER.lock().unwrap().as_ref().is_some_and(ClientDriver::waiting_for_hashes) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_last_wait_ms() -> f64 {
    DRIVER.lock().unwrap().as_ref().map_or(0.0, |d| d.last_wait_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_last_feed(field: u32) -> f64 {
    DRIVER.lock().unwrap().as_ref().map_or(0.0, |d| {
        let f = d.last_feed;
        [f.groups, f.sent, f.delivered, f.chunks, f.sent_bytes][field.min(4) as usize] as f64
    })
}

fn browser_now_ms() -> f64 {
    unsafe { host_now_ms() }
}

static DRIVER: Mutex<Option<ClientDriver>> = Mutex::new(None);
static INBOX: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static OUTBOX: Mutex<Vec<u8>> = Mutex::new(Vec::new());

#[unsafe(no_mangle)]
pub extern "C" fn pow_inbox(len: u32) -> *mut u8 {
    let mut inbox = INBOX.lock().unwrap();
    inbox.clear();
    inbox.resize(len as usize, 0);
    inbox.as_mut_ptr()
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_outbox_ptr() -> *const u8 {
    OUTBOX.lock().unwrap().as_ptr()
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_outbox_len() -> u32 {
    OUTBOX.lock().unwrap().len() as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_memory_mb() -> u32 {
    DRIVER.lock().unwrap().as_ref().map_or(0, |d| (d.memory_bytes() >> 20) as u32)
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_last_steps_ms() -> f64 {
    DRIVER.lock().unwrap().as_ref().map_or(0.0, |d| d.last_steps_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_last_commit_ms() -> f64 {
    DRIVER.lock().unwrap().as_ref().map_or(0.0, |d| d.last_commit_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_last_answer_ms() -> f64 {
    DRIVER.lock().unwrap().as_ref().map_or(0.0, |d| d.last_answer_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_next_out() -> i32 {
    let next = DRIVER.lock().unwrap().as_mut().and_then(ClientDriver::take_outgoing);
    match next {
        Some(bytes) => {
            *OUTBOX.lock().unwrap() = bytes;
            1
        }
        None => 0,
    }
}

fn deliver(outcome: Result<DriverOutcome, String>, driver: &mut Option<ClientDriver>) -> i32 {
    match outcome {
        Ok(DriverOutcome::Idle) => 0,
        Ok(DriverOutcome::Busy) => 1,
        Ok(DriverOutcome::Finished { accepted, detail }) => {
            *OUTBOX.lock().unwrap() = detail.into_bytes();
            *driver = None;
            if accepted { 2 } else { 3 }
        }
        Err(error) => {
            *OUTBOX.lock().unwrap() = error.into_bytes();
            *driver = None;
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_handle() -> i32 {
    let inbox = std::mem::take(&mut *INBOX.lock().unwrap());
    let mut guard = DRIVER.lock().unwrap();
    let outcome = guard
        .get_or_insert_with(|| {
            let mut driver = ClientDriver::with_clock(browser_now_ms);
            driver.set_sink(sink_now());
            driver
        })
        .handle_server_bytes(&inbox);
    deliver(outcome, &mut guard)
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_continue() -> i32 {
    let mut guard = DRIVER.lock().unwrap();
    let outcome = match guard.as_mut() {
        Some(driver) => driver.continue_work(),
        None => Ok(DriverOutcome::Idle),
    };
    deliver(outcome, &mut guard)
}

static BENCH_ARENA: Mutex<Option<crate::Arena>> = Mutex::new(None);
static BENCH_STATE: Mutex<[u8; 64]> = Mutex::new([5u8; 64]);

fn mix_from_code(code: u32) -> (Mix, WriteMix) {
    match code {
        0 => (Mix::ChaseOnly, WriteMix::Light),
        1 => (Mix::Light, WriteMix::Light),
        2 => (Mix::Light, WriteMix::Blake3),
        _ => (Mix::Blake3, WriteMix::Blake3),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_fill(log_blocks: u32) -> u32 {
    let arena = fill_arena(&[42u8; 32], log_blocks);
    let first = arena.block(0)[0] as u32;
    *BENCH_ARENA.lock().unwrap() = Some(arena);
    first
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_run(steps: u32, reads: u32, mode: u32) -> u32 {
    let (mix, write_mix) = mix_from_code(mode);
    let mut guard = BENCH_ARENA.lock().unwrap();
    let arena = guard.as_mut().unwrap();
    let mut state = BENCH_STATE.lock().unwrap();
    *state = run_steps_with_write(arena, *state, steps as u64, reads, mix, write_mix);
    state[0] as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_free() {
    *BENCH_ARENA.lock().unwrap() = None;
}

#[unsafe(no_mangle)]
pub extern "C" fn pow_sweep_bench(steps: u32, refs: u32, read_span: u32) -> u32 {
    let mut guard = BENCH_ARENA.lock().unwrap();
    let arena = guard.as_mut().unwrap();
    let mut state = BENCH_STATE.lock().unwrap();
    let block_count = arena.block_count();
    let first = block_count / 2;
    let span = if read_span == 0 { block_count } else { read_span as u64 };
    for step in 0..steps as u64 {
        let index = first + step % (block_count - first);
        let (written, _, new) = sweep_line_step_core(&mut state, index, refs, [0, 0], |a| Some(arena.block(a % span)), |w| Some(*arena.block(w))).unwrap();
        arena.set_block(written, new);
    }
    state[0] as u32
}
