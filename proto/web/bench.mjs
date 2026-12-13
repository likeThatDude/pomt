const MODES = ["ChaseOnly", "Light/Light", "Light/Blake3", "Blake3/Blake3"];

export async function runWasmBench(wasmBytes, logBlocks, log) {
  const { instance } = await WebAssembly.instantiate(wasmBytes, { env: { host_now_ms: () => performance.now(), host_hash_groups: () => 0 } });
  const api = instance.exports;
  let t0 = performance.now();
  api.pow_fill(logBlocks);
  const fillMs = performance.now() - t0;
  log(`WASM arena=${(64 * 2 ** logBlocks) / 1048576} MB fill=${(fillMs / 1000).toFixed(2)} s (${((fillMs * 1e6) / 2 ** logBlocks).toFixed(0)} ns/block)`);
  const steps = 1_000_000;
  for (let mode = 0; mode < MODES.length; mode++) {
    api.pow_run(steps / 10, 8, mode);
    t0 = performance.now();
    api.pow_run(steps, 8, mode);
    const ns = ((performance.now() - t0) * 1e6) / steps;
    log(`WASM mode=${MODES[mode].padEnd(13)} step=${ns.toFixed(1)} ns`);
  }
  api.pow_free();
}
