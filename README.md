# PoMT: Proof of Memory-Time

PoMT is an interactive proof of work for protecting logins against brute force.
Instead of "compute a lot", the client must **hold a large array in RAM for a server-chosen time**.
The cost of one attempt is *memory × time*, so an attacker who wants many attempts per second
needs proportionally more RAM, while an honest user pays once and barely notices.

Status: **research prototype**. Not audited. Do not use in production yet.

## How it works

1. **Fill.** The server sends a random seed. The client fills an array (64–512 MB) in two passes;
   every pass is a protocol round checked by the server, so the array cannot be precomputed.
2. **Hold.** The server keeps sending fresh challenges. Each round the client performs
   400k steps; every step makes 8 dependent random reads across the whole array and rewrites
   one block in a sliding write window. Answering in time is only possible with the whole array in RAM.
3. **Verify.** After each round the client commits to the new array root. The server then picks
   random steps to check and verifies a deterministic proof that nothing outside the write window changed.
   Server state per session is a few hundred bytes; verification takes ~0.1 ms per round.

The step is latency-bound (dependent DRAM reads), so phones, tablets and desktops differ by ~2x,
not by orders of magnitude. Measured round time at 256 MB: Mac M4 0.35 s, iPhone 16 0.65 s, Xiaomi Pad 5 0.9 s.

## Layout

- `proto/src/lib.rs` - step functions (fill sweep, hold step), arena
- `proto/src/protocol.rs` - client and server session, proofs, verification
- `proto/src/merkle.rs` - Merkle trees, multiproofs, write-window proof
- `proto/src/wire.rs` - binary message format
- `proto/src/bin/pow_server.rs` - WebSocket test server (axum, optional self-signed TLS)
- `proto/web/` - browser client (WASM in a Web Worker) and test pages
- `proto/tests/attacks.rs` - attack tests (frozen arena, stale reads, forged proofs, ...)
- `docs/research/` - design notes, measurements and security reviews (in Russian)

## Run

```sh
cd proto
cargo test --release
RUSTFLAGS="-C target-feature=+simd128" cargo build --release --lib --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/proto.wasm web/proto.wasm
TEST_CLIENT_SIZES_MB=64,128,256,512 WEB_DIR=web cargo run --release --bin pow_server
# open http://localhost:8080/
```

For phones on the local network use `TLS=1 TLS_NAMES=<your LAN IP> PORT=8443`
(Safari disables JIT for plain-HTTP pages outside localhost).

## Credit

PoMT was designed by [likeThatDude](https://github.com/likeThatDude). If you use it or build on the design, please keep the [NOTICE](NOTICE) and cite it via [CITATION.cff](CITATION.cff) (GitHub: "Cite this repository").

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
