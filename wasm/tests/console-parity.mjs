import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { v1Digest } from "./cases.mjs";
import { compareConsoleFixtures } from "./console-cases.mjs";

const [, , curvePath, modulePath, wasmPath, v1Path, dartPath] = process.argv;
const v1Bytes = readFileSync(v1Path);
assert.equal(createHash("sha256").update(v1Bytes).digest("hex"), v1Digest);
const v1 = JSON.parse(v1Bytes);
const dart = JSON.parse(readFileSync(dartPath, "utf8"));
const consoleModule = await import(pathToFileURL(curvePath).href);
const wasm = await import(pathToFileURL(modulePath).href);
await wasm.default({ module_or_path: readFileSync(wasmPath) });

console.log(JSON.stringify(compareConsoleFixtures(consoleModule, wasm, v1.positive, dart)));
