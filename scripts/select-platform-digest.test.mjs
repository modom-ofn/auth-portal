import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'

const amd = { platform: { os: 'linux', architecture: 'amd64' }, digest: 'sha256:' + 'a'.repeat(64) }
const arm = { platform: { os: 'linux', architecture: 'arm64' }, digest: 'sha256:' + 'b'.repeat(64) }

function select(arch, manifests) {
  return spawnSync(process.execPath, ['scripts/select-platform-digest.mjs', arch], {
    input: JSON.stringify({ manifests }), encoding: 'utf8'
  })
}

test('selects distinct Linux manifests from the same index, ignoring attestations', () => {
  const index = [amd, { platform: { os: 'unknown', architecture: 'unknown' } }, arm]
  for (const item of [amd, arm]) {
    const result = select(item.platform.architecture, index)
    assert.equal(result.status, 0, result.stderr)
    assert.equal(result.stdout.trim(), item.digest)
  }
})

test('rejects missing, ambiguous and invalid platform digests', () => {
  for (const index of [[amd], [arm, arm], [{ ...arm, digest: 'latest' }]]) {
    const result = select('arm64', index)
    assert.equal(result.status, 1)
    assert.equal(result.stdout, '')
  }
})
