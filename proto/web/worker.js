let api = null;

const traffic = { sent: 0, received: 0 };

function post(type, payload) {
  self.postMessage({ type, ...payload, traffic: { ...traffic } });
}

function challengeAt(bytes, offset) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const round = view.getUint32(offset, true);
  const steps = view.getUint32(offset + 49, true);
  const deadline = view.getUint32(offset + 53, true);
  return { round, kind: "заполнение", steps, deadline };
}

function nextChallenge(bytes) {
  if (bytes[0] === 2) return challengeAt(bytes, 1);
  if (bytes[0] === 5 && bytes[5] === 1) return challengeAt(bytes, 6);
  return null;
}

function holdStatus(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    index: Number(view.getBigUint64(1, true)),
    window: view.getUint16(41, true),
    fee: view.getUint16(43, true) / 1000,
    overdue: view.getUint32(45, true),
    tags: view.getUint32(49, true),
    latency: view.getUint16(53, true),
  };
}

async function run(url, module) {
  const wasmBytes = await (await fetch(module, { cache: "no-store" })).arrayBuffer();
  const { instance } = await WebAssembly.instantiate(wasmBytes, { env: { host_now_ms: () => performance.now() } });
  post("status", { text: "модуль " + module });
  api = instance.exports;
  const ws = new WebSocket(url);
  ws.binaryType = "arraybuffer";
  ws.onopen = () => post("status", { text: "подключено" });
  ws.onclose = (event) => post("closed", { code: event.code, reason: event.reason });
  ws.onerror = () => post("error", { text: "ошибка WebSocket: соединение с сервером не установлено или прервано" });
  let stopped = false;
  const guarded = (work) => {
    if (stopped) return;
    try {
      work();
    } catch (e) {
      stopped = true;
      post("error", { text: "сбой обработки сообщения: " + String(e) });
      ws.close();
    }
  };
  const send = (bytes) => {
    traffic.sent += bytes.length;
    ws.send(bytes);
  };
  const outbox = () => new Uint8Array(api.memory.buffer, api.pow_outbox_ptr(), api.pow_outbox_len()).slice();
  let lastCommit = null;
  let fillChallenge = null;
  let window = 0;
  const flush = (ms) => {
    while (api.pow_next_out() === 1) {
      const out = outbox();
      send(out);
      const view = new DataView(out.buffer);
      if (out[0] === 1) {
        lastCommit = { at: performance.now(), kind: "заполнение", round: fillChallenge.round, computeMs: ms, deadline: fillChallenge.deadline };
        post("round", { round: fillChallenge.round, kind: "заполнение", steps: fillChallenge.steps, deadline: fillChallenge.deadline, computeMs: ms, stepsMs: api.pow_last_steps_ms(), commitMs: api.pow_last_commit_ms(), memoryMb: api.pow_memory_mb() });
      } else if (out[0] === 2) {
        post("answer", { computeMs: ms, bytes: out.length });
      } else if (out[0] === 4) {
        const stepsMs = api.pow_last_steps_ms();
        post("round", { round: Number(view.getBigUint64(1, true)), kind: "удержание", steps: 0, deadline: window, computeMs: stepsMs, stepsMs, commitMs: 0, memoryMb: api.pow_memory_mb() });
      } else if (out[0] === 5) {
        post("macro", { macro: view.getUint32(1, true), commitMs: api.pow_last_commit_ms() });
      } else if (out[0] === 6) {
        post("answer", { macro: view.getUint32(1, true), computeMs: api.pow_last_answer_ms(), bytes: out.length });
      }
    }
  };
  const finish = (code) => {
    if (code === 2 || code === 3) {
      stopped = true;
      post("done", { accepted: code === 2, text: new TextDecoder().decode(outbox()) });
      return true;
    }
    if (code === -1) {
      stopped = true;
      post("error", { text: new TextDecoder().decode(outbox()) });
      ws.close();
      return true;
    }
    return false;
  };
  const channel = new MessageChannel();
  let scheduled = false;
  const schedule = () => {
    if (scheduled || stopped) return;
    scheduled = true;
    channel.port2.postMessage(0);
  };
  channel.port1.onmessage = () => {
    scheduled = false;
    guarded(() => step(() => api.pow_continue()));
  };
  const step = (call) => {
    const t0 = performance.now();
    const code = call();
    const ms = performance.now() - t0;
    if (finish(code)) return;
    flush(ms);
    if (code === 1) schedule();
  };
  const handle = (data) => {
    if (lastCommit) {
      post("network", { ...lastCommit, networkMs: performance.now() - lastCommit.at });
      lastCommit = null;
    }
    const challenge = nextChallenge(data);
    if (challenge) fillChallenge = challenge;
    if (data[0] === 6) {
      const status = holdStatus(data);
      window = status.window;
      post("hold", status);
    }
    const ptr = api.pow_inbox(data.length);
    new Uint8Array(api.memory.buffer, ptr, data.length).set(data);
    const t0 = performance.now();
    step(() => api.pow_handle());
    if (data[0] === 1) {
      post("status", { text: `подготовка ${(performance.now() - t0).toFixed(0)} мс, память ${api.pow_memory_mb()} МБ` });
    }
  };
  ws.onmessage = (event) => {
    traffic.received += event.data.byteLength;
    guarded(() => handle(new Uint8Array(event.data)));
  };
}

self.onmessage = (event) => {
  run(event.data.url, event.data.module).catch((e) => post("error", { text: String(e) }));
};
