import type { NextRequest } from 'next/server'

import { logoutApi } from '@/lib/bff/handlers'
import { getRuntime } from '@/lib/bff/runtime'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export async function POST (request: NextRequest): Promise<Response> {
  return await logoutApi(request, await getRuntime())
}
