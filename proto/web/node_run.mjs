import { readFile } from "node:fs/promises";
import { runWasmBench } from "./bench.mjs";

const bytes = await readFile(new URL(process.argv[3] ?? "./proto.wasm", import.meta.url));
await runWasmBench(bytes, Number(process.argv[2] ?? 24), console.log);
