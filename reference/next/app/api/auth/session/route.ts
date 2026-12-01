import type { NextRequest } from 'next/server'

import { sessionApi } from '@/lib/bff/handlers'
import { getRuntime } from '@/lib/bff/runtime'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export async function GET (request: NextRequest): Promise<Response> {
  return await sessionApi(request, await getRuntime())
}
