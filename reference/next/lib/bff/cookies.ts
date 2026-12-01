// Set-Cookie strings for the BFF's __Host- cookies (D85). Edge-safe.

export function setCookie (name: string, value: string, maxAge: number): string {
  return `${name}=${value}; Max-Age=${Math.max(0, Math.floor(maxAge))}; Path=/; Secure; HttpOnly; SameSite=Lax`
}

export function clearCookie (name: string): string {
  return setCookie(name, '', 0)
}
