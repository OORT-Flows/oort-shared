// Session records on top of the store (D30, D72, D85). Node runtime only.
// Same layout as the FastAPI reference (vault.py):
//   oort:bff:s:<sha256(sid)>  sealed {refresh, generation}; TTL = refresh lifetime; no claims (D30)
//   oort:bff:a:<sha256(sid)>  sealed {access, handle, exp}; TTL = exp (D30)
//   oort:bff:st:<sha256(state)> sealed {verifier, next}; 10 min, single use (D93)
//   oort:bff:ws:<sha256(ticket)> → session hash; 30 s, single use (D36)
//   oort:bff:lock:<sha256(sid)> → owner; 8 s (D84)
// Sealing: AES-256-GCM, fresh 96-bit nonce, AAD = the record's key.

import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto'

import { parseAccessCookie } from './accessCookie'
import { ACCESS_LEEWAY_SECONDS, SESSION_TTL_SECONDS, STATE_TTL_SECONDS, WS_TICKET_TTL_SECONDS } from './constants'
import type { Store } from './store'

const PREFIX = 'oort:bff'

export const digest = (value: string): string => createHash('sha256').update(value, 'utf8').digest('hex')
export const sessionKey = (h: string): string => `${PREFIX}:s:${h}`
export const accessKey = (h: string): string => `${PREFIX}:a:${h}`
export const lockKey = (h: string): string => `${PREFIX}:lock:${h}`
export const stateKey = (h: string): string => `${PREFIX}:st:${h}`
export const wsKey = (h: string): string => `${PREFIX}:ws:${h}`

/** 256-bit random, base64url (sids, handles, states, tickets). */
export const newSecret = (): string => randomBytes(32).toString('base64url')

export class Sealer {
  constructor (private readonly key: Buffer) {
    if (key.length !== 32) throw new Error('sealing key must be 32 bytes')
  }

  seal (data: unknown, aad: string): string {
    const nonce = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', this.key, nonce)
    cipher.setAAD(Buffer.from(aad, 'utf8'))
    const ct = Buffer.concat([cipher.update(JSON.stringify(data), 'utf8'), cipher.final()])
    return Buffer.concat([nonce, ct, cipher.getAuthTag()]).toString('base64url')
  }

  unseal (blob: string, aad: string): Record<string, unknown> | null {
    try {
      const raw = Buffer.from(blob, 'base64url')
      const decipher = createDecipheriv('aes-256-gcm', this.key, raw.subarray(0, 12))
      decipher.setAAD(Buffer.from(aad, 'utf8'))
      decipher.setAuthTag(raw.subarray(raw.length - 16))
      const plain = Buffer.concat([decipher.update(raw.subarray(12, raw.length - 16)), decipher.final()])
      const data: unknown = JSON.parse(plain.toString('utf8'))
      return typeof data === 'object' && data !== null && !Array.isArray(data) ? data as Record<string, unknown> : null
    } catch {
      return null
    }
  }
}

export interface SessionRecord { refreshToken: string, generation: number }
export interface AccessRecord { accessToken: string, handle: string, exp: number }
export interface StateRecord { codeVerifier: string | null, next: string }

function sameSecret (a: string, b: string): boolean {
  const left = Buffer.from(a)
  const right = Buffer.from(b)
  return left.length === right.length && timingSafeEqual(left, right)
}

export class Vault {
  constructor (readonly store: Store, private readonly sealer: Sealer, private readonly clock: () => number) {}

  async getSession (h: string): Promise<SessionRecord | null> {
    const key = sessionKey(h)
    const blob = await this.store.get(key)
    const data = blob !== null ? this.sealer.unseal(blob, key) : null
    if (data === null) return null
    return { refreshToken: String(data.r), generation: Number(data.g) }
  }

  async saveSession (h: string, record: SessionRecord): Promise<void> {
    const key = sessionKey(h)
    await this.store.set(key, this.sealer.seal({ r: record.refreshToken, g: record.generation }, key), SESSION_TTL_SECONDS * 1000)
  }

  async deleteSession (h: string): Promise<void> {
    await this.store.del(sessionKey(h), accessKey(h))
  }

  async putAccess (h: string, accessToken: string, exp: number): Promise<AccessRecord | null> {
    const ttlMs = Math.floor((exp - this.clock()) * 1000)
    if (ttlMs <= 0) return null
    const record = { accessToken, handle: newSecret(), exp }
    const key = accessKey(h)
    await this.store.set(key, this.sealer.seal({ t: accessToken, k: record.handle, e: exp }, key), ttlMs)
    return record
  }

  /** `usableOnly` applies the middleware's 60 s leeway, so the BFF never hands back a token the middleware calls expired. */
  async getAccess (h: string, usableOnly = true): Promise<AccessRecord | null> {
    const key = accessKey(h)
    const blob = await this.store.get(key)
    const data = blob !== null ? this.sealer.unseal(blob, key) : null
    if (data === null) return null
    const record = { accessToken: String(data.t), handle: String(data.k), exp: Number(data.e) }
    if (usableOnly && this.clock() >= record.exp - ACCESS_LEEWAY_SECONDS) return null
    return record
  }

  async accessForCookie (h: string, cookie: string | null | undefined): Promise<AccessRecord | null> {
    const parsed = parseAccessCookie(cookie)
    if (parsed === null) return null
    const record = await this.getAccess(h)
    if (record === null || !sameSecret(record.handle, parsed.handle)) return null
    return record
  }

  async putState (state: string, record: StateRecord): Promise<void> {
    const key = stateKey(digest(state))
    await this.store.set(key, this.sealer.seal({ v: record.codeVerifier, n: record.next }, key), STATE_TTL_SECONDS * 1000)
  }

  async takeState (state: string): Promise<StateRecord | null> {
    const key = stateKey(digest(state))
    const blob = await this.store.take(key)
    const data = blob !== null ? this.sealer.unseal(blob, key) : null
    if (data === null) return null
    return { codeVerifier: typeof data.v === 'string' ? data.v : null, next: String(data.n) }
  }

  async issueWsTicket (h: string): Promise<string> {
    const ticket = newSecret()
    await this.store.set(wsKey(digest(ticket)), h, WS_TICKET_TTL_SECONDS * 1000)
    return ticket
  }

  /** The session hash the ticket was issued for; null when unknown, used or expired. */
  async consumeWsTicket (ticket: string | null | undefined): Promise<string | null> {
    if (!ticket || ticket.length > 128) return null
    return await this.store.take(wsKey(digest(ticket)))
  }
}
