importScripts("hasher_client.js");
let api = null;

const traffic = { sent: 0, received: 0 };

function post(type, payload) {
  self.postMessage({ type, ...payload, traffic: { ...traffic } });
}

function challengeAt(bytes, offset) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const round = view.getUint32(offset, true);
  const start = Number(view.getBigUint64(offset + 73, true));
  const pass = view.getUint8(offset + 81) + 1;
  const steps = view.getUint32(offset + 82, true);
  const deadline = view.getUint32(offset + 86, true);
  return { round, kind: "заполнение", start, pass, steps, deadline };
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

async function run(url, module, useHasher) {
  const wasmBytes = await (await fetch(module, { cache: "no-store" })).arrayBuffer();
  let onHasherRoots = () => {};
  let lostEarly = null;
  let onHasherLost = (why) => {
    lostEarly = why;
  };
  const onHasherRestart = () => {
    if (api) api.pow_hasher_restarted();
    postHashing();
  };
  const hasher = useHasher ? createHasher("hasher.js", module, (...a) => onHasherRoots(...a), (why) => onHasherLost(why), () => onHasherRestart()) : null;
  const hostHash = hasher ? hasher.importFn(() => api.memory) : () => 0;
  const { instance } = await WebAssembly.instantiate(wasmBytes, { env: { host_now_ms: () => performance.now(), host_hash_groups: hostHash } });
  api = instance.exports;
  if (hasher) api.pow_set_hasher(1);
  const hashing = { on: hasher !== null, reason: useHasher ? (hasher ? "" : "нет Worker") : "отключён", hashedAside: 0, groups: 0 };
  const postHashing = () => post("hashing", { ...hashing, restarts: hasher ? hasher.stats.restarts : 0 });
  const dropHasher = (reason) => {
    if (!hashing.on) return;
    hashing.on = false;
    hashing.reason = reason;
    postHashing();
    hasher.terminate();
  };
  post("status", { text: "модуль " + module + (hasher ? ", хеширование во втором потоке" : ", однопоточное хеширование") });
  postHashing();
  const ws = new WebSocket(url);
  ws.binaryType = "arraybuffer";
  ws.onopen = () => post("status", { text: "подключено" });
  ws.onclose = (event) => {
    if (hasher) hasher.terminate();
    post("closed", { code: event.code, reason: event.reason });
  };
  ws.onerror = () => post("error", { text: "ошибка WebSocket: соединение с сервером не установлено или прервано" });
  let stopped = false;
  const guarded = (work) => {
    if (stopped) return;
    try {
      work();
    } catch (e) {
      stopped = true;
      if (hasher) hasher.terminate();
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
      if (out[0] === 1 || out[0] === 5) {
        hashing.hashedAside += api.pow_last_feed(2);
        hashing.groups += api.pow_last_feed(0);
        postHashing();
      }
      if (out[0] === 1) {
        if (api.pow_hasher_lagging() === 1) dropHasher("отставание");
        else if (hashing.on && hasher.warming) api.pow_hasher_restarted();
        else if (hashing.on && api.pow_last_feed(2) * 5 < api.pow_last_feed(0) * 4) hasher.restart();
        const computeMs = api.pow_last_steps_ms() + api.pow_last_wait_ms() + api.pow_last_commit_ms();
        lastCommit = { at: performance.now(), kind: "заполнение", round: fillChallenge.round, computeMs, deadline: fillChallenge.deadline };
        post("round", { round: fillChallenge.round, kind: "заполнение", pass: fillChallenge.pass, steps: fillChallenge.steps, deadline: fillChallenge.deadline, computeMs, stepsMs: api.pow_last_steps_ms(), commitMs: api.pow_last_commit_ms(), waitMs: api.pow_last_wait_ms(), hashedAside: api.pow_last_feed(2), groups: api.pow_last_feed(0), memoryMb: api.pow_memory_mb() });
      } else if (out[0] === 2) {
        post("answer", { computeMs: ms, bytes: out.length });
      } else if (out[0] === 4) {
        const stepsMs = api.pow_last_steps_ms();
        post("round", { round: Number(view.getBigUint64(1, true)), kind: "удержание", steps: 0, deadline: window, computeMs: stepsMs, stepsMs, commitMs: 0, memoryMb: api.pow_memory_mb() });
      } else if (out[0] === 5) {
        post("macro", { macro: view.getUint32(1, true), commitMs: api.pow_last_commit_ms(), hashedAside: api.pow_last_feed(2), groups: api.pow_last_feed(0) });
      } else if (out[0] === 6) {
        post("answer", { macro: view.getUint32(1, true), computeMs: api.pow_last_answer_ms(), bytes: out.length });
      }
    }
  };
  const finish = (code) => {
    if (code === 2 || code === 3) {
      stopped = true;
      if (hasher) hasher.terminate();
      post("done", { accepted: code === 2, text: new TextDecoder().decode(outbox()), hashing: { ...hashing } });
      return true;
    }
    if (code === -1) {
      stopped = true;
      if (hasher) hasher.terminate();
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
  let forceTimer = null;
  const armForce = (budgetMs) => {
    if (forceTimer !== null) return;
    forceTimer = setTimeout(() => {
      forceTimer = null;
      guarded(() => {
        if (api.pow_waiting_hashes() === 1 && api.pow_force_commit() === 1) schedule();
      });
    }, budgetMs);
  };
  const step = (call) => {
    const t0 = performance.now();
    const code = call();
    const ms = performance.now() - t0;
    if (finish(code)) return;
    flush(ms);
    if (code === 1) schedule();
    else if (hasher && api.pow_waiting_hashes() === 1) armForce(Math.max(30, 0.5 * api.pow_last_steps_ms()));
  };
  const handle = (data) => {
    if (lastCommit) {
      post("network", { ...lastCommit, networkMs: performance.now() - lastCommit.at });
      lastCommit = null;
    }
    const challenge = nextChallenge(data);
    if (challenge) {
      fillChallenge = challenge;
      if (challenge.start === 0) post("pass", { pass: challenge.pass });
    }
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
  onHasherRoots = (epoch, first, groups, roots) => {
    guarded(() => {
      const ptr = api.pow_inbox(roots.length);
      new Uint8Array(api.memory.buffer, ptr, roots.length).set(roots);
      if (api.pow_hash_result(epoch, first, groups) === 1) schedule();
      if (api.pow_hasher_failures() > 0) dropHasher("сбой: неверные корни");
    });
  };
  onHasherLost = (why) => {
    guarded(() => {
      if (hashing.on) {
        hashing.on = false;
        hashing.reason = "сбой: " + why;
        postHashing();
      }
      post("status", { text: "второй поток отключён (" + hashing.reason + "), считаю в основном" });
      api.pow_set_hasher(0);
      schedule();
    });
  };
  if (lostEarly !== null) onHasherLost(lostEarly);
  ws.onmessage = (event) => {
    traffic.received += event.data.byteLength;
    guarded(() => handle(new Uint8Array(event.data)));
  };
}

self.onmessage = (event) => {
  run(event.data.url, event.data.module, event.data.hasher !== false).catch((e) => post("error", { text: String(e) }));
};
