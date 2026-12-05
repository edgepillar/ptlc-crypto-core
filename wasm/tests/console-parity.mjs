import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { v1Digest } from "./cases.mjs";

const [, , curvePath, modulePath, wasmPath, v1Path, dartPath] = process.argv;
const v1Bytes = readFileSync(v1Path);
assert.equal(createHash("sha256").update(v1Bytes).digest("hex"), v1Digest);
const v1 = JSON.parse(v1Bytes);
const dart = JSON.parse(readFileSync(dartPath, "utf8"));
const { adaptorVerify, bip340Verify } = await import(pathToFileURL(curvePath).href);
const wasm = await import(pathToFileURL(modulePath).href);
await wasm.default({ module_or_path: readFileSync(wasmPath) });

function fixedHex(value, bytes) {
  assert.equal(typeof value, "string");
  assert.equal(value.length, bytes * 2);
  assert.match(value, /^[0-9a-f]+$/);
  return Buffer.from(value, "hex");
}

function compare(rows) {
  let completions = 0;
  for (const row of rows) {
    const { wire, public_key, adaptor_point, message } = row;
    const [pre, key, point, digest] = [fixedHex(wire, 65), fixedHex(public_key, 32),
      fixedHex(adaptor_point, 33), fixedHex(message, 32)];
    assert.equal(adaptorVerify(key, digest, point, pre), true);
    const inputs = [pre, key, point, digest];
    const numbers = inputs.map(input => Array.from(input));
    assert.equal(wasm.verifyV1(...inputs), true);
    assert.equal(wasm.verifyV1(...numbers), true);
    if (row.completed_signature !== undefined) {
      const signature = fixedHex(row.completed_signature, 64);
      assert.equal(bip340Verify(key, digest, signature), true);
      assert.equal(wasm.verifyCompletionV1(...inputs, signature), true);
      assert.equal(wasm.verifyCompletionV1(...numbers, Array.from(signature)), true);
      completions += 1;
    }
  }
  return completions;
}

assert.equal(v1.positive.length, 6);
assert.equal(dart.length, 16);
const sharedCompletions = compare(v1.positive);
assert.equal(sharedCompletions, v1.positive.length);
const dartCompletions = compare(dart);
assert.ok(dartCompletions === 0 || dartCompletions === dart.length);
console.log(JSON.stringify({ status: "PASS", shared_v1_rows: v1.positive.length, legacy_dart_rows: dart.length,
  shared_v1_completions: sharedCompletions, legacy_dart_completions: dartCompletions }));
