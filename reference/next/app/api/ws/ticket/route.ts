import type { NextRequest } from 'next/server'

import { wsTicket } from '@/lib/bff/handlers'
import { getRuntime } from '@/lib/bff/runtime'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

// D36: a single-use 30 s ticket for the WS handshake (consumeWsTicket), never the access.
export async function POST (request: NextRequest): Promise<Response> {
  return await wsTicket(request, await getRuntime())
}
