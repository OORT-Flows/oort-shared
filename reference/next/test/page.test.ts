// The intermediate refresh page (D98, D102).
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

import { describe, expect, it } from 'vitest'

import { RESUME_SCRIPT, renderRefreshPage, scriptSafeJson } from '@/lib/bff/resumePage'

import { NextReferenceBff, pageConfig } from './adapter'

describe('refresh page', () => {
  it.each([
    ['%2F%2Fevil.com', '/'],
    ['javascript%3Aalert(1)', '/'],
    ['%2F%5Cevil.com', '/'],
    ['%2Fauth%2Frefreshing', '/'],
    ['%2Fapp%2Fruns%3Ftab%3D1', '/app/runs?tab=1'],
  ])('[SEC D95/D102] next=%s → %s, sanitized on the server', async (raw, expected) => {
    const ref = await NextReferenceBff.create()
    const response = await ref.send('GET', `/auth/refreshing?next=${raw}`)
    expect(response.status).toBe(200)
    expect(pageConfig(await response.text()).next).toBe(expected)
  })

  it('[SEC D102] headers: no-store, no-referrer, CSP with a fresh nonce, no unsafe-inline, frame-ancestors none', async () => {
    const ref = await NextReferenceBff.create()
    const response = await ref.send('GET', '/auth/refreshing?next=%2Fapp')
    const h = response.headers
    expect(h.get('cache-control')).toContain('no-store')
    expect(h.get('referrer-policy')).toBe('no-referrer')
    expect(h.get('x-frame-options')).toBe('DENY')
    const csp = h.get('content-security-policy') ?? ''
    expect(csp).toContain("frame-ancestors 'none'")
    expect(csp).not.toContain("'unsafe-inline'")
    const nonce = /'nonce-([^']+)'/.exec(csp)?.[1]
    expect(await response.text()).toContain(`<script nonce="${nonce ?? '?'}">`)
    const again = (await ref.send('GET', '/auth/refreshing?next=%2Fapp')).headers.get('content-security-policy')
    expect(again).not.toBe(csp)
    expect(ref.hub.refreshCalls).toBe(0)
  })

  it('the script never reads location.search and tries once', () => {
    expect(RESUME_SCRIPT).not.toContain('location.search')
    expect(RESUME_SCRIPT.split('fetch(cfg.refresh').length - 1).toBe(1)
    expect(RESUME_SCRIPT).toContain("method: 'POST'")
  })

  it('next is embedded as escaped JSON', () => {
    const html = renderRefreshPage('/a</script><script>alert(1)</script>', 'n0nce')
    const config = html.split('id="oort-resume">')[1]?.split('</script>')[0] ?? ''
    expect(config).not.toMatch(/[<>]/)
    expect(scriptSafeJson(' &')).toBe('"\\u2028\\u0026"')
  })

  it('without JS the page goes to login', async () => {
    const ref = await NextReferenceBff.create()
    const html = await (await ref.send('GET', '/auth/refreshing?next=%2Fapp')).text()
    expect(html).toContain('<noscript><meta http-equiv="refresh" content="0;url=/auth/login?next=%2Fapp"></noscript>')
  })

  it('a second arrival for the same next within 30 s goes straight to login (anti-loop marker)', async () => {
    const ref = await NextReferenceBff.create()
    const html = await (await ref.send('GET', '/auth/refreshing?next=%2Fapp')).text()
    const storage = new Map([['oort_bff_resume', JSON.stringify({ next: '/app', at: ref.clock.now * 1000 - 1000 })]])
    expect(await ref.runPageScript(html, new Map(), storage, true)).toBe('/auth/login?next=%2Fapp')
    expect(ref.hub.refreshCalls).toBe(0)
  })

  it('a failed refresh POST goes to login', async () => {
    const ref = await NextReferenceBff.create()
    const html = await (await ref.send('GET', '/auth/refreshing?next=%2Fapp')).text()
    expect(await ref.runPageScript(html, new Map(), new Map(), true)).toBe('/auth/login?next=%2Fapp') // no session cookie → 401
  })

  it('the script is byte-identical to the FastAPI reference', () => {
    const py = readFileSync(fileURLToPath(new URL('../../fastapi/oort_bff_reference/page.py', import.meta.url)), 'utf-8')
    const pyScript = /RESUME_SCRIPT = """([\s\S]*?)"""/.exec(py)?.[1]
    expect(pyScript).toBe(RESUME_SCRIPT)
  })
})
