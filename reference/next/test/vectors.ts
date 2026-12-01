// The S8 vector files, read from the oort-shared package in this repo (single source of truth).
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const VECTORS_DIR = fileURLToPath(new URL('../../../src/oort_shared/vectors/', import.meta.url))

export function loadVectorFile<T = unknown> (name: 'bff_vectors.json' | 'token_vectors.json'): T {
  return JSON.parse(readFileSync(`${VECTORS_DIR}${name}`, 'utf-8')) as T
}
