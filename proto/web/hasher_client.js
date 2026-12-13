function createHasher(hasherUrl, moduleUrl, onRoots, onLost, onRestart) {
  if (typeof Worker === "undefined") return null;
  const pool = [];
  const stats = { chunks: 0, bytes: 0, copyMs: 0, hashMs: 0, inFlight: 0, inFlightBytes: 0, maxInFlightBytes: 0, dropped: 0, poolBytes: 0, restarts: 0 };
  const MAX_IN_FLIGHT_BYTES = 48 << 20;
  const SILENCE_MS = 1000;
  const MAX_RESTARTS = 2;
  let worker = null;
  let warming = true;
  let lost = false;
  let lastActivity = performance.now();
  let watchdog = null;
  const fail = (why) => {
    if (lost) return;
    lost = true;
    clearInterval(watchdog);
    if (worker) worker.terminate();
    onLost(why);
  };
  const spawn = () => {
    const current = new Worker(hasherUrl);
    current.onmessage = (event) => {
      if (current !== worker) return;
      const m = event.data;
      if (m.error) return fail(m.error);
      if (m.ready) {
        warming = false;
        return;
      }
      lastActivity = performance.now();
      stats.inFlight -= 1;
      stats.inFlightBytes -= m.len;
      stats.hashMs += m.ms;
      pool.push(m.buf);
      if (!lost) onRoots(m.epoch, m.first, m.groups, new Uint8Array(m.roots));
    };
    current.onerror = (event) => {
      if (event.preventDefault) event.preventDefault();
      if (current === worker) fail("hasher worker error: " + (event.message || "unknown"));
    };
    current.onmessageerror = () => {
      if (current === worker) fail("hasher message error");
    };
    current.postMessage({ module: moduleUrl });
    return current;
  };
  const restart = () => {
    if (lost || stats.restarts >= MAX_RESTARTS) return false;
    worker.terminate();
    warming = true;
    stats.restarts += 1;
    stats.inFlight = 0;
    stats.inFlightBytes = 0;
    lastActivity = performance.now();
    try {
      worker = spawn();
    } catch (e) {
      fail("hasher restart: " + String(e));
      return false;
    }
    onRestart();
    return true;
  };
  try {
    worker = spawn();
  } catch (e) {
    return null;
  }
  watchdog = setInterval(() => {
    if (stats.inFlight === 0 || performance.now() - lastActivity <= SILENCE_MS) return;
    if (!restart()) fail("hasher timeout");
  }, 100);
  const take = (len) => {
    for (let k = 0; k < pool.length; k++) {
      if (pool[k].byteLength >= len) return pool.splice(k, 1)[0];
    }
    const size = Math.ceil(len / 65536) * 65536;
    stats.poolBytes += size;
    return new ArrayBuffer(size);
  };
  return {
    stats,
    restart,
    get warming() {
      return warming;
    },
    get lost() {
      return lost;
    },
    importFn(memory) {
      return (epoch, first, groups, ptr, len, leafCount, base) => {
        if (lost || stats.inFlightBytes + len > MAX_IN_FLIGHT_BYTES) {
          stats.dropped += 1;
          return 0;
        }
        const t0 = performance.now();
        const buf = take(len);
        new Uint8Array(buf, 0, len).set(new Uint8Array(memory().buffer, ptr, len));
        stats.copyMs += performance.now() - t0;
        stats.chunks += 1;
        stats.bytes += len;
        if (stats.inFlight === 0) lastActivity = performance.now();
        stats.inFlight += 1;
        stats.inFlightBytes += len;
        stats.maxInFlightBytes = Math.max(stats.maxInFlightBytes, stats.inFlightBytes);
        try {
          worker.postMessage({ epoch, first, groups, len, leafCount, base, buf }, [buf]);
        } catch (e) {
          stats.inFlight -= 1;
          stats.inFlightBytes -= len;
          fail("hasher post: " + String(e));
          return 0;
        }
        return 1;
      };
    },
    terminate() {
      fail("terminated");
    },
  };
}
