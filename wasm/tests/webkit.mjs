let stage = "load-module";
const post = body => window.webkit.messageHandlers.result.postMessage(body);

async function fixture(name) {
  const response = await fetch(name);
  if (!response.ok) throw new Error("fixture response");
  return response;
}

try {
  const [{ exercise, exerciseNomOriginal, exerciseSigning, exerciseWitness }, api] = await Promise.all([
    import("./cases.mjs"),
    import("./ptlc_crypto_core.js"),
  ]);
  stage = "load-fixtures";
  const [v1, legacy, signed, originals, wasm] = await Promise.all([
    fixture("./v1.json").then(response => response.json()),
    fixture("./musig2_public_v1.json").then(response => response.json()),
    fixture("./nom_send_v1.json").then(response => response.json()),
    fixture("./nom_original_v1.json").then(response => response.json()),
    fixture("./ptlc_crypto_core_bg.wasm").then(response => response.arrayBuffer()),
  ]);
  stage = "instantiate";
  await api.default({ module_or_path: wasm });
  stage = "verify-vectors";
  const verified = { ...exercise(api, v1, legacy), ...exerciseNomOriginal(api, signed, originals) };
  stage = "sign-vectors";
  const signing = exerciseSigning(api, v1);
  stage = "witness-vectors";
  post({ status: "PASS", ...verified, ...signing, ...exerciseWitness(api, v1) });
} catch (error) {
  const types = ["CompileError", "LinkError", "RuntimeError", "SyntaxError", "TypeError"];
  post({ status: "FAIL", stage, error: types.includes(error.name) ? error.name : "check" });
}
