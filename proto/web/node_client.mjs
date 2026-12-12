import { readFile } from "node:fs/promises";

const url = process.argv[2] ?? "ws://127.0.0.1:8080/ws";
const bytes = await readFile(new URL("./proto.wasm", import.meta.url));
const { instance } = await WebAssembly.instantiate(bytes, { env: { host_now_ms: () => performance.now() } });
const api = instance.exports;
const ws = new WebSocket(url);
ws.binaryType = "arraybuffer";
const started = performance.now();
let compute = 0, peak = 0, stepsMs = 0, commitMs = 0;
const outbox = () => new Uint8Array(api.memory.buffer, api.pow_outbox_ptr(), api.pow_outbox_len()).slice();
const timed = (call) => {
  const t0 = performance.now();
  const code = call();
  compute += performance.now() - t0;
  peak = Math.max(peak, api.pow_memory_mb());
  return code;
};
const step = (code, computed) => {
  if (computed && (code === 1 || code === 4)) { stepsMs += api.pow_last_steps_ms(); commitMs += api.pow_last_commit_ms(); }
  const out = outbox();
  if (code === 1 || code === 4) ws.send(out);
  if (code === 4) setTimeout(() => step(timed(api.pow_continue), true), 0);
  if (code === 2 || code === 3 || code === -1) {
    console.log(`${code === 2 ? "ACCEPTED" : code === 3 ? "REJECTED" : "ERROR"} after ${((performance.now() - started) / 1000).toFixed(1)} s, wasm compute ${(compute / 1000).toFixed(1)} s (steps ${(stepsMs / 1000).toFixed(1)} s, hashes ${(commitMs / 1000).toFixed(1)} s), peak ${peak} MB, wasm memory ${(api.memory.buffer.byteLength / 1048576).toFixed(0)} MB: ${new TextDecoder().decode(out)}`);
    ws.close();
  }
};
ws.onmessage = (event) => {
  const data = new Uint8Array(event.data);
  const ptr = api.pow_inbox(data.length);
  new Uint8Array(api.memory.buffer, ptr, data.length).set(data);
  step(timed(api.pow_handle), data[0] === 2);
};
