import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { exercise, musig2Digest, v1Digest } from "./cases.mjs";

const [, , modulePath, wasmPath, v1Path, musigPath] = process.argv;

function readFixture(path, expectedHash) {
  const bytes = readFileSync(path);
  assert.equal(createHash("sha256").update(bytes).digest("hex"), expectedHash);
  return JSON.parse(bytes.toString("utf8"));
}

const v1 = readFixture(v1Path, v1Digest);
const legacy = readFixture(musigPath, musig2Digest);
const api = await import(pathToFileURL(modulePath).href);
await api.default({ module_or_path: readFileSync(wasmPath) });
console.log(JSON.stringify({ status: "PASS", ...exercise(api, v1, legacy) }));
