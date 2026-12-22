import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const arch = process.argv[2]
const index = JSON.parse(readFileSync(0, 'utf8'))
const matches = index.manifests.filter(({ platform }) =>
  platform?.os === 'linux' && platform.architecture === arch)
assert.equal(matches.length, 1, `Expected exactly one linux/${arch} manifest, found ${matches.length}`)
assert.match(matches[0].digest, /^sha256:[a-f0-9]{64}$/)
console.log(matches[0].digest)
