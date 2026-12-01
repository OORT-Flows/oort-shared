// Configuration of the reference BFF (docs/BFF_GUIDE.md §2). The refresh store
// (Redis) and the Hub credential (ost_ token_client) are separate secrets (D34).

export type ClientType = 'confidential' | 'public'

export interface BffSettings {
  ownOrigin: string
  hubApiUrl: string
  hubIssuer: string
  hubLaunchUrl: string
  productSlug: string
  clientType: ClientType
  sealingKey: Buffer
  serviceToken: string | null
  redisUrl: string | null
  singleInstanceDeclared: boolean
  hsSecret: string | null
  hsAcceptUntil: number | null
}

export class ConfigError extends Error {}

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]'])

function checkUrl (value: string, what: string, bareOrigin: boolean): string {
  let url: URL
  try {
    url = new URL(value)
  } catch {
    throw new ConfigError(`${what} must be a URL`)
  }
  const local = LOCAL_HOSTS.has(url.hostname)
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) throw new ConfigError(`${what} must be https`)
  if (url.username || url.password || url.search || url.hash) throw new ConfigError(`${what} must have no credentials or query`)
  if (bareOrigin) {
    if (url.pathname !== '/' || /^[a-z]+:\/\/[^/]+\/./i.test(value)) throw new ConfigError(`${what} must be a bare origin`)
    return url.origin
  }
  return value.replace(/\/+$/, '')
}

export function validateSettings (s: BffSettings): BffSettings {
  const settings = {
    ...s,
    ownOrigin: checkUrl(s.ownOrigin, 'ownOrigin', true),
    hubApiUrl: checkUrl(s.hubApiUrl, 'hubApiUrl', false),
    hubLaunchUrl: checkUrl(s.hubLaunchUrl, 'hubLaunchUrl', false),
    hubIssuer: checkUrl(s.hubIssuer, 'hubIssuer', true),
  }
  if (!settings.productSlug) throw new ConfigError('productSlug is required')
  if (settings.sealingKey.length !== 32) throw new ConfigError('sealing key must be 32 bytes (AES-256-GCM)')
  if (settings.clientType === 'confidential') {
    if (settings.serviceToken === null || !settings.serviceToken.startsWith('ost_')) {
      throw new ConfigError('a confidential BFF needs its ost_ token_client')
    }
  } else if (settings.serviceToken !== null) {
    throw new ConfigError('a public client holds no service token')
  }
  if (settings.redisUrl === null && !settings.singleInstanceDeclared) {
    throw new ConfigError('set BFF_REDIS_URL, or declare BFF_SINGLE_INSTANCE=1 (1 process, 1 replica)')
  }
  if (settings.redisUrl !== null && settings.serviceToken !== null && settings.redisUrl.includes(settings.serviceToken)) {
    throw new ConfigError('the store credential must not be the ost_ credential (D34)')
  }
  return settings
}

export function settingsFromEnv (env: Record<string, string | undefined>): BffSettings {
  const keyRaw = env.BFF_SEALING_KEY
  if (!keyRaw) throw new ConfigError('BFF_SEALING_KEY (32 bytes, base64url) is required')
  const clientType = env.BFF_CLIENT_TYPE ?? 'confidential'
  if (clientType !== 'confidential' && clientType !== 'public') throw new ConfigError('BFF_CLIENT_TYPE must be confidential or public')
  const untilRaw = env.OORT_HS_ACCEPT_UNTIL
  let hsAcceptUntil: number | null = null
  if (untilRaw) {
    const parsed = Date.parse(/[zZ]|[+-]\d\d:\d\d$/.test(untilRaw) ? untilRaw : `${untilRaw}Z`)
    if (Number.isNaN(parsed)) throw new ConfigError('OORT_HS_ACCEPT_UNTIL must be an ISO date-time')
    hsAcceptUntil = parsed / 1000
  }
  return validateSettings({
    ownOrigin: env.BFF_OWN_ORIGIN ?? '',
    hubApiUrl: env.HUB_API_URL ?? '',
    hubIssuer: env.HUB_TOKEN_ISSUER ?? '',
    hubLaunchUrl: env.HUB_LAUNCH_URL ?? '',
    productSlug: env.OORT_PRODUCT_SLUG ?? '',
    clientType,
    sealingKey: Buffer.from(keyRaw, 'base64url'),
    serviceToken: env.OORT_TOKEN_CLIENT ?? null,
    redisUrl: env.BFF_REDIS_URL ?? null,
    singleInstanceDeclared: env.BFF_SINGLE_INSTANCE === '1',
    hsSecret: env.JWT_SECRET ?? null,
    hsAcceptUntil,
  })
}
