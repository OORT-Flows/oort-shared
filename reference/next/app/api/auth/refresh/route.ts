import type { NextRequest } from 'next/server'

import { refreshApi } from '@/lib/bff/handlers'
import { getRuntime } from '@/lib/bff/runtime'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

// D98: only a same-origin POST rotates. Every other method answers 405 here
// (exported explicitly so the contract does not depend on Next's default).
async function handle (request: NextRequest): Promise<Response> {
  return await refreshApi(request, await getRuntime())
}

export const POST = handle
export const GET = handle
export const PUT = handle
export const PATCH = handle
export const DELETE = handle
