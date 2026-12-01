import type { NextRequest } from 'next/server'

import { callback } from '@/lib/bff/handlers'
import { getRuntime } from '@/lib/bff/runtime'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

// D93: consume state+verifier → exchange the code → new sid → delete the old one.
export async function GET (request: NextRequest): Promise<Response> {
  return await callback(request, await getRuntime())
}
