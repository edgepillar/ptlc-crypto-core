export const v1Digest = "0ddc0af8c63b21973db6f75f37944d5ba1f87d6b2662e8ce8d979a898bc93571";
export const musig2Digest = "21fab5388fe1bcf125ecac18282f1a6d7fcc7d9710cc678f1cfbac4ce45db1e3";

function require(condition, reason) {
  if (!condition) throw new Error(reason);
}

function decode(text) {
  require(/^(?:[0-9a-f]{2})+$/.test(text), "fixture hex");
  return Uint8Array.from(text.match(/../g), pair => Number.parseInt(pair, 16));
}

function context(row) {
  return [row.public_key, row.adaptor_point, row.message].map(decode);
}

export function exercise({ verifyV1, importMuSig2, verifyCompletionV1 }, v1, legacy) {
  require(v1.positive.length === 6 && legacy.vectors.length === 2, "fixture coverage");
  for (const row of v1.positive) {
    const wire = decode(row.wire);
    const [key, point, message] = context(row);
    const signature = decode(row.completed_signature);
    require(verifyV1(wire, key, point, message) === true, "v1 verification");
    require(verifyCompletionV1(wire, key, point, message, signature) === true, "v1 completion");
    require(verifyCompletionV1(wire, key, point, message, signature.subarray(1)) === false, "completion length refusal");
    const invalidSignature = signature.slice();
    invalidSignature[63] ^= 1;
    require(verifyCompletionV1(wire, key, point, message, invalidSignature) === false, "invalid signature refusal");
    require(verifyV1(wire, key, point, message.subarray(1)) === false, "message length refusal");
    const anotherMessage = message.slice();
    anotherMessage[0] ^= 1;
    require(verifyV1(wire, key, point, anotherMessage) === false, "wrong message refusal");
    require(verifyCompletionV1(wire, key, point, anotherMessage, signature) === false, "completion context refusal");
    wire[0] = 4;
    require(verifyV1(wire, key, point, message) === false, "SEC1 prefix refusal");
  }

  for (const row of legacy.vectors) {
    const input = decode(row.legacy_wire);
    const [key, point, message] = context(row);
    const wire = importMuSig2(input, key, point, message);
    require(wire.length === 65, "converted wire length");
    require(wire.subarray(33).every((value, index) => value === input[33 + index]), "converted scalar");
    require(verifyV1(wire, key, point, message) === true, "converted wire verification");
    require(verifyCompletionV1(wire, key, point, message, decode(row.completed_signature)) === true, "converted wire completion");
    const anotherMessage = message.slice();
    anotherMessage[0] ^= 1;
    let refused = false;
    try {
      importMuSig2(input, key, point, anotherMessage);
    } catch (error) {
      refused = error.message === "pre-signature verification failed";
    }
    require(refused, "MuSig2 wrong message refusal");
  }

  const even = v1.positive.find(row => row.id === "adaptor-parity-even");
  const odd = v1.positive.find(row => row.id === "adaptor-parity-odd");
  require(even.public_key === odd.public_key && even.message === odd.message, "mixed-nonce fixture context");
  require(even.completed_signature.slice(0, 64) !== odd.completed_signature.slice(0, 64), "mixed-nonce fixture separation");
  for (const [row, other] of [[even, odd], [odd, even]]) {
    const [key, point, message] = context(row);
    require(verifyCompletionV1(decode(row.wire), key, point, message, decode(other.completed_signature)) === false,
      "valid signature with a different nonce");
  }

  return { core_v1_rows: 6, musig2_aggregate_pairs: 2, refusal_checks: 20, completion_rows: 8, completion_refusals: 20 };
}
