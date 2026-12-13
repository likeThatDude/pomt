let api = null;
let ready = null;

function load(module) {
  return fetch(module)
    .then((r) => r.arrayBuffer())
    .then((bytes) => WebAssembly.instantiate(bytes, { env: { host_now_ms: () => performance.now(), host_hash_groups: () => 0 } }))
    .then(({ instance }) => {
      api = instance.exports;
      self.postMessage({ ready: true });
    });
}

function hash(m) {
  const t0 = performance.now();
  const ptr = api.pow_inbox(m.len);
  new Uint8Array(api.memory.buffer, ptr, m.len).set(new Uint8Array(m.buf, 0, m.len));
  const groups = api.pow_hasher_groups(m.leafCount, m.base, m.first);
  const roots = new Uint8Array(api.memory.buffer, api.pow_outbox_ptr(), groups * 32).slice();
  self.postMessage({ epoch: m.epoch, first: m.first, groups, len: m.len, roots: roots.buffer, buf: m.buf, ms: performance.now() - t0 }, [roots.buffer, m.buf]);
}

self.onmessage = (event) => {
  const m = event.data;
  if (m.module) {
    ready = load(m.module).catch((e) => self.postMessage({ error: "hasher load: " + String(e) }));
    return;
  }
  ready.then(() => {
    try {
      if (!api) return;
      hash(m);
    } catch (e) {
      self.postMessage({ error: "hasher: " + String(e) });
    }
  });
};
