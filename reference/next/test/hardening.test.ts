// Hardening of the reference: baseline security headers (C4) and redaction of
// single-use secrets in logged request targets (C3, ASVS V7.1.1).
import { NextRequest } from 'next/server'
import { describe, expect, it } from 'vitest'

import { redactTarget } from '@/lib/bff/redact'
import { middleware } from '@/middleware'

import { ACCESS_COOKIE, NextReferenceBff, SESSION_COOKIE } from './adapter'

const BASELINE: Record<string, string> = {
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
}

function expectBaseline (response: Response): void {
  for (const [name, value] of Object.entries(BASELINE)) expect(response.headers.get(name), name).toBe(value)
  expect(response.headers.get('content-security-policy')).toContain("frame-ancestors 'none'")
}

describe('security headers', () => {
  it.each([
    ['/auth/callback', 400], // callback HTML error page
    ['/auth/callback?code=c', 303], // no state → back to login
    ['/api/me', 401], // the gate's own answer
    ['/api/auth/session', 401],
  ])('%s carries the baseline headers', async (path, status) => {
    const ref = await NextReferenceBff.create()
    const response = await ref.send('GET', path)
    expect(response.status).toBe(status)
    expectBaseline(response)
  })

  it('the protected page gets them from the middleware; the refresh page keeps its stricter CSP', async () => {
    const ref = await NextReferenceBff.create()
    const login = await ref.loginRaw(null)
    const jar = await ref.jarFrom(login)
    const page = middleware(new NextRequest('https://leaf.example.invalid/app', {
      headers: { cookie: `${SESSION_COOKIE}=${jar[SESSION_COOKIE] ?? ''}; ${ACCESS_COOKIE}=${jar[ACCESS_COOKIE] ?? ''}` },
    }))
    expectBaseline(page)
    const refreshing = await ref.send('GET', '/auth/refreshing?next=/app')
    const csp = refreshing.headers.get('content-security-policy') ?? ''
    expect(csp).toContain("script-src 'nonce-")
    expect(csp).toContain("default-src 'none'")
  })
})

describe('log redaction', () => {
  it.each([
    ['/auth/callback?code=SECRET&next=/app', '/auth/callback?code=[redacted]&next=/app'],
    ['/ws?ticket=SECRET', '/ws?ticket=[redacted]'],
    ['/auth/callback?state=SECRET', '/auth/callback?state=[redacted]'],
    ['/app/x?tab=1', '/app/x?tab=1'],
    ['/app/x', '/app/x'],
  ])('%s → %s', (target, expected) => {
    expect(redactTarget(target)).toBe(expected)
    if (target.includes('SECRET')) expect(redactTarget(target)).not.toContain('SECRET')
  })
})
