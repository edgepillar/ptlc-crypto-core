function require(condition, reason) {
  if (!condition) throw new Error(reason);
}

function fixedHex(value, bytes) {
  require(typeof value === "string" && value.length === bytes * 2 && /^[0-9a-f]+$/.test(value), "fixture hex");
  return Uint8Array.from(value.match(/../g), pair => Number.parseInt(pair, 16));
}

function compare({ adaptorVerify, bip340Verify }, wasm, rows) {
  let completions = 0;
  for (const row of rows) {
    const { wire, public_key, adaptor_point, message } = row;
    const [pre, key, point, digest] = [fixedHex(wire, 65), fixedHex(public_key, 32),
      fixedHex(adaptor_point, 33), fixedHex(message, 32)];
    require(adaptorVerify(key, digest, point, pre) === true, "Console pre-signature");
    const inputs = [pre, key, point, digest];
    const numbers = inputs.map(input => Array.from(input));
    require(wasm.verifyV1(...inputs) === true, "Wasm typed pre-signature");
    require(wasm.verifyV1(...numbers) === true, "Wasm number-array pre-signature");
    if (row.completed_signature === undefined) continue;

    const signature = fixedHex(row.completed_signature, 64);
    require(bip340Verify(key, digest, signature) === true, "Console BIP340 signature");
    require(wasm.verifyCompletionV1(...inputs, signature) === true, "Wasm typed completion");
    require(wasm.verifyCompletionV1(...numbers, Array.from(signature)) === true, "Wasm number-array completion");
    completions += 1;
  }
  return completions;
}

export function compareConsoleFixtures(console, wasm, shared, dart) {
  require(shared.length === 6 && dart.length === 16, "fixture coverage");
  const sharedCompletions = compare(console, wasm, shared);
  const dartCompletions = compare(console, wasm, dart);
  require(sharedCompletions === shared.length, "v1 completion coverage");
  require(dartCompletions === 0 || dartCompletions === dart.length, "Dart completion coverage");
  return { status: "PASS", shared_v1_rows: shared.length, legacy_dart_rows: dart.length,
    shared_v1_completions: sharedCompletions, legacy_dart_completions: dartCompletions };
}
