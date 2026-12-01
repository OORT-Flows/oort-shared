import { NextResponse, type NextRequest } from 'next/server'

import { SECURITY_HEADERS } from './lib/bff/constants'
import { gate } from './lib/bff/gate'

// OH-88 S11 (D82, D92): detects an absent/expired access cookie only. A
// document navigation goes to the same-origin refresh page; RSC, fetch and
// prefetch get 401 `access_expired`. It never calls the Hub and never
// verifies signatures (Edge, D37/D38): the Node route handlers do.
export function middleware (request: NextRequest): Response {
  const decision = gate({
    url: request.url,
    headers: request.headers,
    cookie: (name) => request.cookies.get(name)?.value,
  })
  if (decision !== null) return decision
  // The protected pages get the baseline headers here (C4); Next already
  // marks these dynamic pages no-store.
  const response = NextResponse.next()
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) response.headers.set(name, value)
  return response
}

export const config = {
  matcher: ['/app', '/app/:path*', '/api/me', '/api/me/:path*'],
}
