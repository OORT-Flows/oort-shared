// The access cookie is `<exp>.<handle>`: the Edge middleware reads `exp`
// without the store and without verifying a signature (D37, D38); the handle
// binds the cookie to the sealed access in the store (D30). Edge-safe.

import { ACCESS_LEEWAY_SECONDS } from './constants'

export function parseAccessCookie (value: string | null | undefined): { exp: number, handle: string } | null {
  if (!value || value.length > 128) return null
  const dot = value.indexOf('.')
  if (dot <= 0) return null
  const expRaw = value.slice(0, dot)
  const handle = value.slice(dot + 1)
  if (!/^\d+$/.test(expRaw) || handle.length === 0) return null
  return { exp: Number(expRaw), handle }
}

/** The middleware's only check: present and not within 60 s of `exp` (D82, D102). */
export function accessCookieUsable (value: string | null | undefined, now: number): boolean {
  const parsed = parseAccessCookie(value)
  return parsed !== null && now < parsed.exp - ACCESS_LEEWAY_SECONDS
}

export function accessCookieValue (exp: number, handle: string): string {
  return `${exp}.${handle}`
}
