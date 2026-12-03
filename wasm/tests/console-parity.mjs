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
const { adaptorVerify } = await import(pathToFileURL(curvePath).href);
const wasm = await import(pathToFileURL(modulePath).href);
await wasm.default({ module_or_path: readFileSync(wasmPath) });

function compare(rows) {
  for (const row of rows) {
    const { wire, public_key, adaptor_point, message } = row;
    const [pre, key, point, digest] = [wire, public_key, adaptor_point, message]
      .map(value => Buffer.from(value, "hex"));
    assert.equal(adaptorVerify(key, digest, point, pre), true);
    assert.equal(wasm.verifyV1(pre, key, point, digest), true);
  }
}

assert.equal(v1.positive.length, 6);
assert.equal(dart.length, 16);
compare(v1.positive);
compare(dart);
console.log(JSON.stringify({ status: "PASS", shared_v1_rows: 6, legacy_dart_rows: 16 }));
