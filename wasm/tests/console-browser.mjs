import { adaptorVerify, bip340Verify } from "console-curve";
import { compareConsoleFixtures } from "./console-cases.mjs";
import * as wasm from "./ptlc_crypto_core.js";
import wasmUrl from "./ptlc_crypto_core_bg.wasm?url";
import fixtures from "./console-public-fixtures.json";

const report = value => window.webkit.messageHandlers.result.postMessage(value);
let stage = "instantiate";
try {
  await wasm.default({ module_or_path: wasmUrl });
  stage = "verify-vectors";
  report(compareConsoleFixtures({ adaptorVerify, bip340Verify }, wasm, fixtures.v1, fixtures.dart));
} catch {
  report({ status: "FAIL", stage });
}
