// Strict base64url (no padding, URL alphabet only), like oort_shared.jwks.b64url_decode.

const B64URL_RE = /^[A-Za-z0-9_-]*$/

export function b64urlDecode (value: string): Uint8Array {
  if (!B64URL_RE.test(value) || value.length % 4 === 1) throw new Error('not base64url')
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4)
  const binary = atob(base64)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

export function bytesToBigInt (bytes: Uint8Array): bigint {
  let hex = ''
  for (const byte of bytes) hex += byte.toString(16).padStart(2, '0')
  return hex === '' ? 0n : BigInt(`0x${hex}`)
}

export function decodeJsonSegment (segment: string): unknown {
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(b64urlDecode(segment)))
}
