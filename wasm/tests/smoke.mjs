import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [, , modulePath, wasmPath, v1Path, musigPath] = process.argv;

function readFixture(path, expectedHash) {
  const bytes = readFileSync(path);
  assert.equal(createHash("sha256").update(bytes).digest("hex"), expectedHash);
  return JSON.parse(bytes.toString("utf8"));
}

function context(row) {
  return [row.public_key, row.adaptor_point, row.message].map(value => Buffer.from(value, "hex"));
}

const v1 = readFixture(v1Path, "0ddc0af8c63b21973db6f75f37944d5ba1f87d6b2662e8ce8d979a898bc93571");
const legacy = readFixture(musigPath, "21fab5388fe1bcf125ecac18282f1a6d7fcc7d9710cc678f1cfbac4ce45db1e3");
const { default: init, verifyV1, importMuSig2 } = await import(pathToFileURL(modulePath).href);
await init({ module_or_path: readFileSync(wasmPath) });

for (const row of v1.positive) {
  const wire = Buffer.from(row.wire, "hex");
  const [key, point, message] = context(row);
  assert.equal(verifyV1(wire, key, point, message), true);
  assert.equal(verifyV1(wire, key, point, message.subarray(1)), false);
  const anotherMessage = Buffer.from(message);
  anotherMessage[0] ^= 1;
  assert.equal(verifyV1(wire, key, point, anotherMessage), false);
  wire[0] = 4;
  assert.equal(verifyV1(wire, key, point, message), false);
}

for (const row of legacy.vectors) {
  const input = Buffer.from(row.legacy_wire, "hex");
  const [key, point, message] = context(row);
  const wire = importMuSig2(input, key, point, message);
  assert.equal(wire.length, 65);
  assert.deepEqual(Buffer.from(wire.subarray(33)), input.subarray(33));
  assert.equal(verifyV1(wire, key, point, message), true);
  const anotherMessage = Buffer.from(message);
  anotherMessage[0] ^= 1;
  assert.throws(() => importMuSig2(input, key, point, anotherMessage), /pre-signature verification failed/);
}

assert.equal(v1.positive.length, 6);
assert.equal(legacy.vectors.length, 2);
console.log("Verified the web module against six v1 vectors and two MuSig2 aggregate records");
