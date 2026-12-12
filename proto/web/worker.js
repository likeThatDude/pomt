let api = null;

const traffic = { sent: 0, received: 0 };

function post(type, payload) {
  self.postMessage({ type, ...payload, traffic: { ...traffic } });
}

function challengeAt(bytes, offset) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const round = view.getUint32(offset, true);
  const kind = bytes[offset + 36] === 1 ? "заполнение" : "сессия";
  const steps = view.getUint32(offset + 49, true);
  const deadline = view.getUint32(offset + 53, true);
  return { round, kind, steps, deadline };
}

function nextChallenge(bytes) {
  if (bytes[0] === 2) return challengeAt(bytes, 1);
  if (bytes[0] === 5 && bytes[5] === 1) return challengeAt(bytes, 6);
  return null;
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
  const guarded = (work) => {
    try {
      work();
    } catch (e) {
      post("error", { text: "сбой обработки сообщения: " + String(e) });
      ws.close();
    }
  };
  ws.onmessage = (event) => {
    traffic.received += event.data.byteLength;
    guarded(() => handle(new Uint8Array(event.data)));
  };
  const send = (bytes) => {
    traffic.sent += bytes.length;
    ws.send(bytes);
  };
  const outbox = () => new Uint8Array(api.memory.buffer, api.pow_outbox_ptr(), api.pow_outbox_len()).slice();
  const finish = (code, out) => {
    if (code === 2 || code === 3) {
      post("done", { accepted: code === 2, text: new TextDecoder().decode(out) });
    } else if (code === -1) {
      post("error", { text: new TextDecoder().decode(out) });
    }
  };
  let lastCommit = null;
  const reportRound = (challenge, ms) => {
    lastCommit = { at: performance.now(), kind: challenge.kind, round: challenge.round, computeMs: ms, deadline: challenge.deadline };
    post("round", { round: challenge.round, kind: challenge.kind, steps: challenge.steps, deadline: challenge.deadline, computeMs: ms, stepsMs: api.pow_last_steps_ms(), commitMs: api.pow_last_commit_ms(), memoryMb: api.pow_memory_mb() });
  };
  const continueRound = (challenge) => {
    const t0 = performance.now();
    const code = api.pow_continue();
    const ms = performance.now() - t0;
    const out = outbox();
    if (code === 1) {
      send(out);
      reportRound(challenge, ms);
    }
    finish(code, out);
  };
  const handle = (data) => {
    const tag = data[0];
    if (lastCommit) {
      post("network", { ...lastCommit, networkMs: performance.now() - lastCommit.at });
      lastCommit = null;
    }
    const challenge = nextChallenge(data);
    const ptr = api.pow_inbox(data.length);
    new Uint8Array(api.memory.buffer, ptr, data.length).set(data);
    const t0 = performance.now();
    const code = api.pow_handle();
    const ms = performance.now() - t0;
    const out = outbox();
    if (code === 1 || code === 4) {
      send(out);
    }
    if (tag === 1) {
      post("status", { text: `подготовка ${ms.toFixed(0)} мс, память ${api.pow_memory_mb()} МБ` });
    } else if (tag === 2 && code === 1) {
      reportRound(challenge, ms);
    } else if (tag === 5 && (code === 1 || code === 4)) {
      post("answer", { computeMs: ms, bytes: out.length });
    }
    if (code === 4) {
      setTimeout(() => guarded(() => continueRound(challenge)), 0);
    }
    finish(code, out);
  };
}

self.onmessage = (event) => {
  run(event.data.url, event.data.module).catch((e) => post("error", { text: String(e) }));
};
