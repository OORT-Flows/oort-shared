import type { NextRequest } from 'next/server'

import { refreshPage } from '@/lib/bff/handlers'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

// D98/D102: no user data; `next` sanitized here and embedded as escaped JSON.
export function GET (request: NextRequest): Response {
  return refreshPage(request)
}
