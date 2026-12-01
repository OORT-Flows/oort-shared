// The Next reference passes 100% of the S8 BFF vectors (OH-393 AC), through a
// TS port of the harness, and the port has teeth: each defect is caught.
import { describe, expect, it } from 'vitest'

import { expiredAccessAction, refreshRequestVerdict, sanitizeNext } from '@/lib/bff/decisions'

import { NextReferenceBff, type Defect } from './adapter'
import {
  VectorFailure,
  bffScenarioIds,
  checkExpiredAccessAction,
  checkRefreshRequest,
  checkSanitizeNext,
  portedScenarioIds,
  runBffScenario,
} from './harness'

describe('S8 BFF vectors — data-driven sections', () => {
  it('sanitize_next', () => { checkSanitizeNext(sanitizeNext) })
  it('refresh_request', () => { checkRefreshRequest(refreshRequestVerdict) })
  it('expired_access_action', () => { checkExpiredAccessAction(expiredAccessAction) })
  it('catches a naive sanitizer', () => {
    expect(() => { checkSanitizeNext((raw) => (raw?.startsWith('/') ? raw : '/')) }).toThrow(VectorFailure)
  })
})

describe('S8 BFF vectors — scenarios', () => {
  it('the TS port runs every scenario of bff_vectors.json', () => {
    expect([...portedScenarioIds()].sort()).toEqual([...bffScenarioIds()].sort())
    expect(bffScenarioIds().length).toBeGreaterThanOrEqual(16)
  })

  it.each(bffScenarioIds())('%s', async (scenario) => {
    await runBffScenario(scenario, await NextReferenceBff.create())
  })
})

describe('the harness catches a broken BFF', () => {
  const cases: Array<[Defect, string]> = [
    ['middleware_refreshes', 'middleware_never_refreshes'],
    ['rsc_redirects', 'rsc_expired_is_401'],
    ['ignore_origin', 'refresh_post_without_origin_is_403'],
    ['raw_next', 'refresh_page_sanitizes_next'],
  ]
  it.each(cases)('%s → %s fails', async (defect, scenario) => {
    await expect(runBffScenario(scenario, await NextReferenceBff.create({ defects: [defect] }))).rejects.toThrow(VectorFailure)
  })

  it('unknown scenario is an error', async () => {
    await expect(runBffScenario('nope', await NextReferenceBff.create())).rejects.toThrow('unknown BFF scenario')
  })
})
