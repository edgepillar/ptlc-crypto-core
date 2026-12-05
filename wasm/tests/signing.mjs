import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { exerciseSigning, exerciseWitness, v1Digest } from "./cases.mjs";

const [, , modulePath, wasmPath, v1Path] = process.argv;
const fixture = readFileSync(v1Path);
assert.equal(createHash("sha256").update(fixture).digest("hex"), v1Digest);
const v1 = JSON.parse(fixture.toString("utf8"));
const api = await import(pathToFileURL(modulePath).href);
await api.default({ module_or_path: readFileSync(wasmPath) });
const outcome = { ...exerciseSigning(api, v1), ...exerciseWitness(api, v1) };
assert.equal(outcome.shared_buffer_refusals, 1);
assert.equal(outcome.shared_witness_refusals, 1);
console.log(JSON.stringify({ status: "PASS", ...outcome }));
