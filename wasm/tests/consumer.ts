import init, {
  completeV1,
  extractV1,
  preSignV1WithKey,
  verifyCompletionV1,
  verifyV1,
  type PreSignedV1,
} from './ptlc_crypto_core.js'

// This fixture is type-checked against the generated package without emitting JavaScript.
export async function useBrowserPackage(
  wasm: ArrayBuffer,
  signingKey: Uint8Array,
  point: number[],
  message: Uint8Array,
  auxiliary: Uint8Array,
  witness: Uint8Array,
): Promise<Uint8Array | null> {
  await init({ module_or_path: wasm })
  const pair = preSignV1WithKey(signingKey, point, message, auxiliary)
  try {
    const wire: Uint8Array = pair.preSignature
    const key: Uint8Array = pair.publicKey
    if (!verifyV1(wire, key, point, message)) return null
    const signature: Uint8Array = completeV1(wire, key, point, message, witness)
    if (!verifyCompletionV1(wire, key, point, message, signature)) return null
    return extractV1(wire, key, point, message, signature)
  } finally {
    pair.free()
  }
}

function checkDeclarationRefusals(pair: PreSignedV1, point: Uint8Array, message: Uint8Array) {
  // @ts-expect-error A caller must consume a typed-array key view.
  preSignV1WithKey([], point, message, message)
  // @ts-expect-error A caller must consume a typed-array witness view.
  completeV1(pair.preSignature, pair.publicKey, point, message, [])
  // @ts-expect-error The result properties are read-only getters.
  pair.publicKey = new Uint8Array(32)
}
