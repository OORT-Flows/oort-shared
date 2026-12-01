// D37/D38/D82: the middleware runs on the Edge, never refreshes and never
// verifies: it may import only the Edge-safe modules (no store, Hub client,
// verifier or node:*). A middleware that calls /auth/refresh fails the
// `middleware_never_refreshes` vector (bffVectors.test.ts); this pins it statically.
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

import { describe, expect, it } from 'vitest'

const EDGE_FILES = ['middleware.ts', 'lib/bff/gate.ts', 'lib/bff/decisions.ts', 'lib/bff/accessCookie.ts', 'lib/bff/clock.ts', 'lib/bff/constants.ts']
const ALLOWED = new Set(['next/server', './lib/bff/constants', './lib/bff/gate', './accessCookie', './clock', './constants', './decisions'])

const read = (file: string): string => readFileSync(fileURLToPath(new URL(`../${file}`, import.meta.url)), 'utf-8')

describe('edge middleware', () => {
  it.each(EDGE_FILES)('%s imports only Edge-safe modules and never fetches', (file) => {
    const source = read(file)
    const imports = [...source.matchAll(/from '([^']+)'/g)].map((m) => m[1])
    for (const spec of imports) expect(ALLOWED.has(spec ?? ''), `${file} imports ${spec ?? ''}`).toBe(true)
    expect(source).not.toMatch(/\bfetch\(/)
    expect(source).not.toMatch(/\.refresh\(|hubApiUrl|HUB_API_URL/)
  })

  it('the matcher covers exactly the protected prefixes', () => {
    expect(read('middleware.ts')).toContain("matcher: ['/app', '/app/:path*', '/api/me', '/api/me/:path*']")
  })
})
