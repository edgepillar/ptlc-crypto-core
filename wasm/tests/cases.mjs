export const v1Digest = "076896083259783b3e3a8181455d5e0b7c47962979ecbce64c5e549213a1f563";
export const musig2Digest = "21fab5388fe1bcf125ecac18282f1a6d7fcc7d9710cc678f1cfbac4ce45db1e3";
export const nomSendDigest = "0474c6b5d2e98da3c6ce574d45315b2c87c8527c8a5a46be324d0cc566401496";
export const nomOriginalDigest = "edcc3975e31a9bf51950de5ba969e41e5c1bb8dab34e2b7a6e4079640024c813";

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

const cleared = view => view.every(byte => byte === 0);
const equal = (left, right) => left.length === right.length &&
  left.every((byte, index) => byte === right[index]);

function refuse(operation, expected) {
  let message;
  try {
    operation();
  } catch (error) {
    message = error.message;
  }
  require(message === expected, expected);
}

export function exerciseSigning({ preSignV1, preSignV1WithKey, verifyCompletionV1 }, v1) {
  require(v1.positive.length === 6, "signing fixture coverage");
  const signingContext = row => [row.adaptor_point, row.message, row.auxiliary].map(decode);

  for (const row of v1.positive) {
    const padded = new Uint8Array(34).fill(0x5a);
    const secret = padded.subarray(1, 33);
    secret.set(decode(row.signing_scalar));
    const [point, message, auxiliary] = signingContext(row);
    const wire = preSignV1(secret, point, message, auxiliary);
    require(equal(wire, decode(row.wire)), row.id + " pre-signature");
    require(verifyCompletionV1(wire, decode(row.public_key), point, message,
      decode(row.completed_signature)) === true, row.id + " completion");
    require(cleared(secret) && padded[0] === 0x5a && padded[33] === 0x5a, row.id + " key view wipe");
    secret.set(decode(row.signing_scalar));
    const bound = preSignV1WithKey(secret, point, message, auxiliary);
    try {
      require(equal(bound.publicKey, decode(row.public_key)), row.id + " bound public key");
      require(equal(bound.preSignature, wire), row.id + " bound wire");
      require(cleared(secret) && padded[0] === 0x5a && padded[33] === 0x5a, row.id + " bound key view wipe");
    } finally {
      bound.free();
    }
  }

  const row = v1.positive[0];
  const inputs = signingContext(row);
  const invalidBoundContext = decode(row.signing_scalar);
  refuse(() => preSignV1WithKey(invalidBoundContext, inputs[0], new Uint8Array(31), inputs[2]),
    "unexpected byte length");
  require(cleared(invalidBoundContext), "refused bound context wipe");
  const invalid = new Uint8Array(32).fill(0xff);
  refuse(() => preSignV1(invalid, ...inputs), "invalid signing scalar");
  require(cleared(invalid), "invalid scalar wipe");

  let contextRefusals = 0;
  for (const [index, invalidBytes, expected] of [
    [0, new Uint8Array(33), "invalid point encoding"],
    [1, new Uint8Array(31), "unexpected byte length"],
    [2, new Uint8Array(33), "unexpected byte length"],
  ]) {
    const secret = decode(row.signing_scalar);
    const args = [...inputs];
    args[index] = invalidBytes;
    refuse(() => preSignV1(secret, ...args), expected);
    require(cleared(secret), "refused context wipe");
    contextRefusals += 1;
  }

  const wrongLength = new Uint8Array(31).fill(0x5a);
  refuse(() => preSignV1(wrongLength, ...inputs), "unexpected byte length");
  require(wrongLength.every(byte => byte === 0x5a), "wrong-length view");
  refuse(() => preSignV1(Array.from(decode(row.signing_scalar)), ...inputs), "expected a Uint8Array signing key");

  let sharedBufferRefusals = 0;
  if (typeof SharedArrayBuffer === "function") {
    const secret = new Uint8Array(new SharedArrayBuffer(32));
    secret.set(decode(row.signing_scalar));
    refuse(() => preSignV1(secret, ...inputs), "expected an unshared signing key buffer");
    require(equal(secret, decode(row.signing_scalar)), "shared key view");
    sharedBufferRefusals = 1;
  }
  return { pre_signatures: v1.positive.length, pre_signatures_with_key: v1.positive.length,
    pre_sign_with_key_refusals: 1, signing_context_refusals: contextRefusals,
    signing_scalar_and_view_refusals: 3, shared_buffer_refusals: sharedBufferRefusals };
}

export function exerciseWitness({ completeV1, extractV1 }, v1) {
  require(v1.positive.length === 6, "witness fixture coverage");
  for (const row of v1.positive) {
    const args = [decode(row.wire), ...context(row)];
    const expectedWitness = decode(row.adaptor_scalar);
    const padded = new Uint8Array(34).fill(0x5a);
    const witness = padded.subarray(1, 33);
    witness.set(expectedWitness);
    const signature = completeV1(...args, witness);
    require(signature instanceof Uint8Array && equal(signature, decode(row.completed_signature)),
      row.id + " produced completion");
    require(cleared(witness) && padded[0] === 0x5a && padded[33] === 0x5a,
      row.id + " witness view wipe");
    const extracted = extractV1(...args, signature);
    require(extracted instanceof Uint8Array && equal(extracted, expectedWitness),
      row.id + " extracted witness");
    extracted.fill(0);
  }

  const even = v1.positive.find(row => row.id === "adaptor-parity-even");
  const odd = v1.positive.find(row => row.id === "adaptor-parity-odd");
  require(even.public_key === odd.public_key && even.message === odd.message,
    "witness refusal fixture context");
  require(even.adaptor_scalar !== odd.adaptor_scalar, "different witness fixture");
  const [key, point, message] = context(even);
  const wire = decode(even.wire);
  const args = [wire, key, point, message];
  const invalidDigest = message.slice();
  invalidDigest[0] ^= 1;
  const invalidWire = wire.slice();
  invalidWire[0] = 4;
  const witness = () => decode(even.adaptor_scalar);
  const invalidWitness = decode(v1.negative.find(row => row.id === "zero-witness").value);
  const invalidCompletions = [
    [[invalidWire, key, point, message], witness(), "invalid point encoding"],
    [[wire, key, point, invalidDigest], witness(), "pre-signature verification failed"],
    [args, decode(odd.adaptor_scalar), "witness does not match the adaptor point"],
    [args, invalidWitness, "invalid scalar encoding"],
  ];
  for (const [input, secret, error] of invalidCompletions) {
    refuse(() => completeV1(...input, secret), error);
    require(cleared(secret), "refused completion witness wipe");
  }
  const shortWitness = new Uint8Array(31).fill(0x5a);
  refuse(() => completeV1(...args, shortWitness), "unexpected byte length");
  require(shortWitness.every(byte => byte === 0x5a), "wrong-length witness view");
  refuse(() => completeV1(...args, Array.from(witness())), "expected a Uint8Array witness");

  const signature = decode(even.completed_signature);
  const tampered = signature.slice();
  tampered[63] ^= 1;
  const invalidExtractions = [
    [args, decode(odd.completed_signature), "completion nonce does not match the pre-signature"],
    [args, tampered, "completed signature verification failed"],
    [[wire, key, point, invalidDigest], signature, "pre-signature verification failed"],
    [[invalidWire, key, point, message], signature, "invalid point encoding"],
    [args, signature.subarray(1), "unexpected byte length"],
  ];
  for (const [input, completed, error] of invalidExtractions) {
    refuse(() => extractV1(...input, completed), error);
  }

  let sharedWitnessRefusals = 0;
  if (typeof SharedArrayBuffer === "function") {
    const secret = new Uint8Array(new SharedArrayBuffer(32));
    secret.set(witness());
    refuse(() => completeV1(...args, secret), "expected an unshared witness buffer");
    require(equal(secret, witness()), "shared witness view");
    sharedWitnessRefusals = 1;
  }
  return { completed_signatures: v1.positive.length, extracted_witnesses: v1.positive.length,
    witness_completion_refusals: invalidCompletions.length + 2,
    witness_extraction_refusals: invalidExtractions.length, shared_witness_refusals: sharedWitnessRefusals };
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

  let specRefusals = 0;
  for (const row of v1.negative) {
    if (!["wire", "adaptor", "message", "completion"].includes(row.check)) continue;
    const base = row.base === undefined ? v1.positive[0] : v1.positive.find(vector => vector.id === row.base);
    require(base !== undefined, "spec fixture context");
    const input = [decode(base.wire), ...context(base)];
    const bytes = decode(row.value);
    if (row.check === "completion") {
      require(verifyCompletionV1(...input, bytes) === false, row.id);
    } else {
      input[{ wire: 0, adaptor: 2, message: 3 }[row.check]] = bytes;
      require(verifyV1(...input) === false, row.id);
    }
    specRefusals += 1;
  }
  require(specRefusals === 14, "spec refusal fixture coverage");

  const legacyRow = legacy.vectors[0];
  const cases = [
    [verifyV1, [decode(even.wire), ...context(even)], true],
    [verifyCompletionV1, [decode(even.wire), ...context(even), decode(even.completed_signature)], true],
    [importMuSig2, [decode(legacyRow.legacy_wire), ...context(legacyRow)], false],
  ];
  let lengthRefusals = 0;
  let byteRefusals = 0;
  for (const [operation, args, returnsBoolean] of cases) {
    const refuse = (input, reason) => {
      if (returnsBoolean) {
        require(operation(...input) === false, reason);
      } else {
        let message;
        try {
          operation(...input);
        } catch (error) {
          message = error.message;
        }
        require(message === reason, "legacy byte input refusal");
      }
    };
    const views = args.map(bytes => {
      const padded = new Uint8Array(bytes.length + 2);
      padded.set(bytes, 1);
      return padded.subarray(1, 1 + bytes.length);
    });
    for (const [inputs, description] of [[views, "offset view"], [args.map(bytes => Array.from(bytes)), "number array"]]) {
      const accepted = operation(...inputs);
      require(returnsBoolean ? accepted === true : verifyV1(accepted, ...args.slice(1)), `${description} acceptance`);
    }
    for (const [index, bytes] of args.entries()) {
      const longer = new Uint8Array(bytes.length + 1);
      longer.set(bytes);
      for (const wrongLength of [bytes.subarray(0, -1), longer]) {
        const variant = args.slice();
        variant[index] = wrongLength;
        refuse(variant, "unexpected byte length");
        lengthRefusals += 1;
      }
    }
    const message = args[3];
    const malformed = [-1, 256, 0.5, NaN, Infinity, "1", null, true, undefined].map(value => {
      const numbers = Array.from(message);
      numbers[0] = value;
      return numbers;
    });
    const sparse = Array.from(message);
    delete sparse[0];
    const wide = new Uint16Array(message);
    wide[0] = 256;
    for (const bytes of [...malformed, sparse, wide]) {
      const input = args.slice();
      input[3] = bytes;
      refuse(input, "invalid byte value");
      byteRefusals += 1;
    }
    const untyped = args.slice();
    untyped[3] = { ...message, length: message.length };
    refuse(untyped, "expected a byte array");
  }

  return { core_v1_rows: 6, musig2_aggregate_pairs: 2, refusal_checks: 20, completion_rows: 8,
    completion_refusals: 20, offset_view_acceptances: cases.length, number_array_acceptances: cases.length,
    fixed_length_refusals: lengthRefusals, spec_v1_refusals: specRefusals, byte_value_refusals: byteRefusals };
}

export function exerciseNomOriginal({ importMuSig2, verifyNoMUnlockOriginalV1 }, signed, originals) {
  const messages = {
    long: "2f500d624c7ab0471b3961465604126f4ace92b80bb9f9dec7fae8efaf849855",
    short: "f2bfef7dd4e5bc86524ad880db9224f194bdf3be5fbc065eb6262da5b6f430cb",
  };
  require(signed.vectors.length === 2 && originals.cases.length === 24, "NoM fixture coverage");
  let accepted = 0;
  let refused = 0;
  for (const leg of signed.vectors) {
    const chain = new Uint8Array(8);
    new DataView(chain.buffer).setBigUint64(0, BigInt(leg.block.chain_id));
    const key = decode(leg.entry_key);
    const adaptor = decode(leg.adaptor_point);
    const wire = importMuSig2(decode(leg.legacy_pre_signature), key, adaptor, decode(messages[leg.leg]));
    const entry = decode(leg.entry_id);
    const recipient = decode(leg.block.address_hex);
    const cases = originals.cases.filter(row => row.leg === leg.leg);
    const base = cases.find(row => row.kind === "original");
    require(base.wire_sha256 === leg.fixture_original_sha256 && base.block_hash === leg.hash, "NoM original pin");
    const args = row => [decode(row.wire_hex), decode(row.wire_sha256), decode(row.block_hash),
      chain, entry, recipient, wire, key, adaptor];
    const reject = (parameters, reason) => {
      require(verifyNoMUnlockOriginalV1(...parameters) === false, reason);
      refused += 1;
    };
    for (const row of cases) {
      const parameters = args(row);
      if (row.expected !== "valid") {
        reject(parameters, "NoM invalid original");
        continue;
      }
      require(verifyNoMUnlockOriginalV1(...parameters) === true, "NoM selected original");
      accepted += 1;
      if (row.kind !== "original") {
        require(row.block_hash === base.block_hash, "NoM alternative encoding block hash");
        parameters[1] = decode(base.wire_sha256);
        reject(parameters, "NoM different original with the same block hash");
      }
    }
    const flip = input => {
      const other = input.slice();
      other[other.length - 1] ^= 1;
      return other;
    };
    const parameters = args(base);
    const otherParity = adaptor.slice();
    otherParity[0] ^= 1;
    const invalidWire = wire.slice();
    invalidWire[0] = 4;
    for (const [position, value] of [
      [1, flip(parameters[1])], [2, flip(parameters[2])], [3, flip(chain)], [4, flip(entry)],
      [5, flip(recipient)], [6, invalidWire], [7, key.subarray(1)], [8, otherParity],
      [3, chain.subarray(1)], [2, parameters[2].subarray(1)], [0, new Uint8Array(0)],
      [0, new Uint8Array(8193)],
      // The original must be a Uint8Array: other values refuse instead of throwing.
      [0, Array.from(parameters[0])], [0, Uint16Array.from(parameters[0])],
      [0, new DataView(parameters[0].slice().buffer)], [0, "original"], [0, null],
    ]) {
      const variant = parameters.slice();
      variant[position] = value;
      reject(variant, "NoM context, size or encoding refusal");
    }
  }
  require(accepted === 12 && refused === 56, "NoM positive and refusal counts");
  return { nom_original_rows: accepted, nom_original_refusals: refused };
}
