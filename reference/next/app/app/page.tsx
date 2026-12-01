import { cookies } from 'next/headers'
import { redirect } from 'next/navigation'

import { ACCESS_COOKIE, LOGIN_PATH, SESSION_COOKIE } from '@/lib/bff/constants'
import { getRuntime } from '@/lib/bff/runtime'
import { digest } from '@/lib/bff/vault'

export const dynamic = 'force-dynamic'

// A protected page. The middleware already sent expired sessions to the
// refresh page; here the BFF backend checks the store (no refresh during RSC
// rendering, D72) and renders no PII.
export default async function ProtectedPage (): Promise<React.ReactNode> {
  const jar = await cookies()
  const sid = jar.get(SESSION_COOKIE)?.value
  const rt = await getRuntime()
  const access = sid ? await rt.vault.accessForCookie(digest(sid), jar.get(ACCESS_COOKIE)?.value) : null
  if (access === null) redirect(LOGIN_PATH)
  return <main><p>Sessão ativa.</p></main>
}
