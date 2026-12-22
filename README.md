# PoMT: Proof of Memory-Time

PoMT is an interactive proof of work for protecting logins against brute force.
Instead of "compute a lot", the client must **hold a large array in RAM for a server-chosen time**.
The cost of one attempt is *memory × time*, so an attacker who wants many attempts per second
needs proportionally more RAM, while an honest user pays once and barely notices.

Status: **research prototype**, protocol version 9. Not audited. Do not use in production yet.

## How it works

1. **Fill.** The client fills an array (256 MB by default) node by node in two passes of 16 rounds each.
   Every step reads earlier nodes at addresses that depend on the previous node and the round keys,
   so steps form a strict chain. The first pass reads 8 nodes among those already written;
   the second pass rewrites every node, mixes in its old value and reads 4 nodes from the whole array.
   Each round starts from a fresh random 64-byte number that the server sends only after
   it has received the commitment of the previous round, so nothing can be computed in advance.
2. **Hold.** The server sends a fresh challenge every 26.46 ms. For each one the client runs
   4096 steps with 8 dependent random reads over the whole array, rewrites a sliding window
   and answers with a tag bound to the root of what it wrote. Answering in time is only possible
   with the whole array in RAM. The answer window adapts to the measured network delay (100-300 ms);
   late answers are not credited, and a wider window costs extra hold time.
3. **Verify.** After every fill round and every 32 hold challenges the client commits to the
   Merkle root of the array. Only then does the server pick steps to check (first, last and random ones),
   recompute them from the nodes the client opens against the roots, and check that nothing outside
   the write window changed. The server keeps no array: a few kilobytes of state per session.

Inside a step PoMT uses two small primitives built for speed, so that the step is bound by memory latency
rather than by computation: **PoMT-Mix** (8-word ARX permutation from the ChaCha / BLAKE2b quarter round)
and **PoMT-Fold** (rotate and add several blocks into one). BLAKE3 is used where full strength is needed:
round start, Merkle tree.

## Numbers

Measured on the test stand (2 vCPU cloud server, CPU limit 50%), 256 MB array, 20 s hold:

| | |
|---|---|
| login time, Mac M4 / iPhone | ~22-25 s |
| client memory | ~276 MB |
| upload per login | ~2.4 MB |
| server verification per login | ~14 ms CPU |

The step is latency-bound (dependent DRAM reads), so phones, tablets and desktops run at similar speed,
and a GPU or a faster CPU does not help an attacker much.

## Layout

- `proto/src/lib.rs` - fill and hold steps, PoMT-Mix, PoMT-Fold, round keys and start state
- `proto/src/protocol.rs` - fill client and server session, proofs, verification
- `proto/src/hold.rs`, `proto/src/hold_server.rs` - hold client and server: challenges, tags, macro-rounds
- `proto/src/pipeline.rs` - server-side session flow (fill, then hold), deadlines
- `proto/src/driver.rs`, `proto/src/wasm_api.rs` - client driver and the WASM interface
- `proto/src/merkle.rs` - Merkle trees, multiproofs, write-window proof
- `proto/src/wire.rs` - binary message format
- `proto/src/bin/pow_server.rs` - WebSocket server (axum, optional self-signed TLS)
- `proto/src/bin/pow_client.rs` - native client
- `proto/web/` - browser client (WASM in a Web Worker) and the test page
- `proto/tests/` - attack and protocol tests (forged proofs, stale reads, foreign state, wire format, ...)

## Run

```sh
cd proto
cargo test --release
RUSTFLAGS="-C target-feature=+simd128" cargo build --release --lib --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/proto.wasm web/proto.wasm
cargo build --release --lib --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/proto.wasm web/proto_nosimd.wasm
TEST_MODE=1 TEST_CLIENT_SIZES_MB=64,128,256,512 WEB_DIR=web cargo run --release --bin pow_server
# open http://localhost:8080/
# or run the native client: cargo run --release --bin pow_client -- ws://127.0.0.1:8080/ws
```

`TEST_MODE=1` allows changing the security parameters from the page; without it the server refuses
to start with parameters weaker than the default profile.

For phones on the local network use `TLS=1 TLS_NAMES=<your LAN IP> PORT=8443`
(Safari disables JIT for plain-HTTP pages outside localhost).

## Credit

PoMT was designed by [likeThatDude](https://github.com/likeThatDude). If you use it or build on the design, please keep the [NOTICE](NOTICE) and cite it via [CITATION.cff](CITATION.cff) (GitHub: "Cite this repository").

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
