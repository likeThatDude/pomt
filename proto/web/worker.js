let api = null;

function post(type, payload) {
  self.postMessage({ type, ...payload });
}

function planOf(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const kind = bytes[37] === 1 ? "заполнение" : "сессия";
  const steps = view.getUint32(50, true);
  const deadline = view.getUint32(54, true);
  return { kind, steps, deadline };
}

async function run(url, module) {
  const wasmBytes = await (await fetch(module, { cache: "no-store" })).arrayBuffer();
  const { instance } = await WebAssembly.instantiate(wasmBytes, { env: { host_now_ms: () => performance.now() } });
  post("status", { text: "модуль " + module });
  api = instance.exports;
  const ws = new WebSocket(url);
  ws.binaryType = "arraybuffer";
  let round = 0;
  let pending = null;
  ws.onopen = () => post("status", { text: "подключено" });
  ws.onclose = (event) => post("closed", { code: event.code, reason: event.reason });
  ws.onerror = () => post("error", { text: "ошибка WebSocket: соединение с сервером не установлено или прервано" });
  ws.onmessage = (event) => {
    try {
      handle(event);
    } catch (e) {
      post("error", { text: "сбой обработки сообщения: " + String(e) });
      ws.close();
    }
  };
  const handle = (event) => {
    const data = new Uint8Array(event.data);
    const tag = data[0];
    if (tag === 2) {
      pending = planOf(data);
    }
    const ptr = api.pow_inbox(data.length);
    new Uint8Array(api.memory.buffer, ptr, data.length).set(data);
    const t0 = performance.now();
    const code = api.pow_handle();
    const ms = performance.now() - t0;
    const out = new Uint8Array(api.memory.buffer, api.pow_outbox_ptr(), api.pow_outbox_len()).slice();
    if (code === 1) {
      ws.send(out);
    }
    if (tag === 1) {
      post("status", { text: `подготовка ${ms.toFixed(0)} мс, память ${api.pow_memory_mb()} МБ` });
    }
    if (tag === 2 && pending) {
      post("round", { round, kind: pending.kind, steps: pending.steps, deadline: pending.deadline, computeMs: ms, stepsMs: api.pow_last_steps_ms(), commitMs: api.pow_last_commit_ms(), memoryMb: api.pow_memory_mb() });
      round += 1;
    } else if (tag === 3) {
      post("answer", { computeMs: ms, bytes: out.length });
    }
    if (code === 2 || code === 3) {
      post("done", { accepted: code === 2, text: new TextDecoder().decode(out) });
    } else if (code === -1) {
      post("error", { text: new TextDecoder().decode(out) });
    }
  };
}

self.onmessage = (event) => {
  run(event.data.url, event.data.module).catch((e) => post("error", { text: String(e) }));
};
