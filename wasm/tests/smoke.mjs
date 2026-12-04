import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { exercise, exerciseNomOriginal, musig2Digest, nomOriginalDigest, nomSendDigest, v1Digest } from "./cases.mjs";

const [, , modulePath, wasmPath, v1Path, musigPath, signedPath, originalPath] = process.argv;
assert.equal(signedPath === undefined, originalPath === undefined);

function readFixture(path, expectedHash) {
  const bytes = readFileSync(path);
  assert.equal(createHash("sha256").update(bytes).digest("hex"), expectedHash);
  return JSON.parse(bytes.toString("utf8"));
}

const v1 = readFixture(v1Path, v1Digest);
const legacy = readFixture(musigPath, musig2Digest);
const api = await import(pathToFileURL(modulePath).href);
await api.default({ module_or_path: readFileSync(wasmPath) });
const outcome = { status: "PASS", ...exercise(api, v1, legacy) };
if (signedPath !== undefined) {
  const signed = readFixture(signedPath, nomSendDigest);
  const originals = readFixture(originalPath, nomOriginalDigest);
  Object.assign(outcome, exerciseNomOriginal(api, signed, originals));
}
console.log(JSON.stringify(outcome));
