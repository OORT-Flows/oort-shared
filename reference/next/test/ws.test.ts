// WS ticket: single use, 30 s, issued by the BFF, never the access (D36).
import { describe, expect, it } from 'vitest'

import { consumeWsTicket } from '@/lib/bff/handlers'

import { ACCESS_COOKIE, NextReferenceBff, OWN_ORIGIN } from './adapter'

async function issue (ref: NextReferenceBff, jar: Record<string, string>): Promise<string> {
  const response = await ref.send('POST', '/api/ws/ticket', { Origin: OWN_ORIGIN }, jar)
  expect(response.status).toBe(200)
  const body = await response.json() as { ticket: string, expires_in: number }
  expect(body.expires_in).toBe(30)
  return body.ticket
}

describe('WS ticket', () => {
  it('single use, not a JWT, not the access', async () => {
    const ref = await NextReferenceBff.create()
    const jar = await ref.jarFrom(await ref.loginRaw(null))
    const ticket = await issue(ref, jar)
    expect(ticket).not.toContain('.')
    expect(jar[ACCESS_COOKIE]).not.toContain(ticket)
    expect(await consumeWsTicket(ref.rt, ticket, OWN_ORIGIN)).not.toBeNull()
    expect(await consumeWsTicket(ref.rt, ticket, OWN_ORIGIN)).toBeNull()
  })

  it('expires after 30 s', async () => {
    const ref = await NextReferenceBff.create()
    const ticket = await issue(ref, await ref.jarFrom(await ref.loginRaw(null)))
    ref.clock.advance(30)
    expect(await consumeWsTicket(ref.rt, ticket, OWN_ORIGIN)).toBeNull()
  })

  it('handshake from another origin is refused', async () => {
    const ref = await NextReferenceBff.create()
    const ticket = await issue(ref, await ref.jarFrom(await ref.loginRaw(null)))
    expect(await consumeWsTicket(ref.rt, ticket, 'https://evil.example')).toBeNull()
  })

  it('[SEC B-48] a ticket refused for its origin is burned (no replay with the right origin)', async () => {
    const ref = await NextReferenceBff.create()
    const ticket = await issue(ref, await ref.jarFrom(await ref.loginRaw(null)))
    expect(await consumeWsTicket(ref.rt, ticket, 'https://evil.example')).toBeNull()
    expect(await consumeWsTicket(ref.rt, ticket, OWN_ORIGIN)).toBeNull()
  })

  it('needs same origin and a live access', async () => {
    const ref = await NextReferenceBff.create()
    const jar = await ref.jarFrom(await ref.loginRaw(null))
    expect((await ref.send('POST', '/api/ws/ticket', {}, jar)).status).toBe(403)
    expect((await ref.send('POST', '/api/ws/ticket', { Origin: OWN_ORIGIN })).status).toBe(401)
    ref.clock.advance(900)
    expect((await ref.send('POST', '/api/ws/ticket', { Origin: OWN_ORIGIN }, jar)).status).toBe(401)
  })
})
