// The BFF's clock in epoch seconds. Edge-safe. Tests swap it; production never does.

let override: (() => number) | null = null

export function nowSeconds (): number {
  return override !== null ? override() : Date.now() / 1000
}

export function setClockForTests (clock: (() => number) | null): void {
  override = clock
}
