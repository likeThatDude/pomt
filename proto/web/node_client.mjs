import { readFile } from "node:fs/promises";

const url = process.argv[2] ?? "ws://127.0.0.1:8080/ws";
const sendDelayMs = Number(process.argv[3] ?? 0);
const bytes = await readFile(new URL(process.argv[4] ?? "./proto.wasm", import.meta.url));
const { instance } = await WebAssembly.instantiate(bytes, { env: { host_now_ms: () => performance.now(), host_hash_groups: () => 0 } });
const api = instance.exports;
const ws = new WebSocket(url);
ws.binaryType = "arraybuffer";
const started = performance.now();
let compute = 0, peak = 0, stepsMs = 0, sent = 0, received = 0, tags = 0, holdStarted = 0, finished = false, scheduled = false;
let status = { window: 0, fee: 0, overdue: 0, latency: 0 };
const outbox = () => new Uint8Array(api.memory.buffer, api.pow_outbox_ptr(), api.pow_outbox_len()).slice();
const send = (data) => {
  sent += data.length;
  if (sendDelayMs > 0 && data[0] >= 4) setTimeout(() => ws.send(data), sendDelayMs);
  else ws.send(data);
};
const timed = (call) => {
  const t0 = performance.now();
  const code = call();
  compute += performance.now() - t0;
  peak = Math.max(peak, api.pow_memory_mb());
  return code;
};
const flush = () => {
  while (api.pow_next_out() === 1) {
    const out = outbox();
    if (out[0] === 4) {
      tags += 1;
      stepsMs += api.pow_last_steps_ms();
    }
    send(out);
  }
};
const settle = (code) => {
  if (code === 2 || code === 3 || code === -1) {
    finished = true;
    const holdS = holdStarted ? ((performance.now() - holdStarted) / 1000).toFixed(1) : "0";
    console.log(`${code === 2 ? "ACCEPTED" : code === 3 ? "REJECTED" : "ERROR"} after ${((performance.now() - started) / 1000).toFixed(1)} s (hold ${holdS} s, ${tags} mini-rounds), wasm compute ${(compute / 1000).toFixed(1)} s (mini steps ${(stepsMs / 1000).toFixed(1)} s), peak ${peak} MB, sent ${(sent / 1048576).toFixed(2)} MB, received ${(received / 1048576).toFixed(2)} MB, last window ${status.window} ms, overdue ${status.overdue} ms, fee ${(status.fee / 10).toFixed(1)}%, hold send delay ${sendDelayMs} ms: ${new TextDecoder().decode(outbox())}`);
    ws.close();
    return;
  }
  flush();
  if (code === 1 && !scheduled) {
    scheduled = true;
    setTimeout(() => {
      scheduled = false;
      if (!finished) settle(timed(api.pow_continue));
    }, 0);
  }
};
ws.onmessage = (event) => {
  if (finished) return;
  const data = new Uint8Array(event.data);
  received += data.length;
  if (data[0] === 6) {
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    if (!holdStarted) holdStarted = performance.now();
    status = { window: view.getUint16(41, true), fee: view.getUint16(43, true), overdue: view.getUint32(45, true), latency: view.getUint16(53, true) };
  }
  const ptr = api.pow_inbox(data.length);
  new Uint8Array(api.memory.buffer, ptr, data.length).set(data);
  settle(timed(api.pow_handle));
};
ws.onclose = () => {
  if (!finished) console.log("CLOSED without result");
};
