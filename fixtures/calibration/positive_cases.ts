// Positive calibration fixture (TypeScript): Generator #8 key_field_aliasing
// Projects raw coordinate fields (-2 / x, -3 / y) without checking kty/crv/alg discriminators.

export function convertCOSEKeyToRaw(coseKey: Map<number, Uint8Array>): Uint8Array {
  const x = coseKey.get(COSEKEYS.x);
  const y = coseKey.get(COSEKEYS.y);
  if (!x || !y) {
    throw new Error("missing coordinates");
  }
  const out = new Uint8Array(1 + x.length + y.length);
  out[0] = 0x04;
  out.set(x, 1);
  out.set(y, 1 + x.length);
  return out;
}
