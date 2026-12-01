// Identity claims of a verified payload (mirror of oort_shared.jwt.claims_from_payload).

export interface TokenClaims {
  sub: string
  email: string
  role: string
  tenantId: string | null
  departmentId: string | null
  groupIds: string[]
  productAccess: string[]
  features: string[]
  roles: string[]
  sessionId: string | null
  iat: number
  exp: number
}

export class ClaimError extends Error {
  constructor (readonly kind: 'missing_claim' | 'malformed_claim') {
    super(kind)
  }
}

const REQUIRED = ['sub', 'email', 'role', 'iat', 'exp']

/** Python's uuid.UUID(str): accepts urn:/uuid: prefixes, braces and hyphens anywhere. */
function uuid (value: unknown): string {
  if (typeof value !== 'string') throw new ClaimError('malformed_claim')
  const hex = value.replace('urn:', '').replace('uuid:', '').replace(/^\{+|\}+$/g, '').replace(/-/g, '')
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) throw new ClaimError('malformed_claim')
  const h = hex.toLowerCase()
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`
}

function list (value: unknown): unknown[] {
  if (Array.isArray(value)) return value
  if (typeof value === 'string') return Array.from(value)
  throw new ClaimError('malformed_claim')
}

function strings (value: unknown): string[] {
  return list(value).map((item) => {
    if (typeof item !== 'string') throw new ClaimError('malformed_claim')
    return item
  })
}

export function claimsFromPayload (payload: Record<string, unknown>): TokenClaims {
  for (const claim of REQUIRED) {
    if (!(claim in payload)) throw new ClaimError('missing_claim')
  }
  const role = payload.role
  const email = payload.email
  if (typeof role !== 'string' || typeof email !== 'string') throw new ClaimError('malformed_claim')
  let roles: string[]
  if ('roles' in payload) roles = strings(payload.roles)
  else roles = role === 'super_admin' ? [] : [role]
  const sessionId = payload.session_id
  return {
    sub: uuid(payload.sub),
    email,
    role,
    tenantId: payload.tenant_id ? uuid(payload.tenant_id) : null,
    departmentId: payload.department_id ? uuid(payload.department_id) : null,
    groupIds: list(payload.group_ids ?? []).map(uuid),
    productAccess: strings(payload.product_access ?? []),
    features: strings(payload.features ?? []),
    roles,
    sessionId: typeof sessionId === 'string' ? sessionId : null,
    iat: Math.trunc(Number(payload.iat)),
    exp: Math.trunc(Number(payload.exp)),
  }
}
