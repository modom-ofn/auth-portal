import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'

const known = {
  DetectorName: 'Postgres',
  Verified: false,
  Raw: 'synthetic-sensitive-value',
  SourceMetadata: { Data: { Git: {
    commit: '16e101cebd13aec6a60ee86c5648fc8981d213bf',
    file: 'ldap-sync/main.go',
    line: 21,
  } } },
}

function check(input, expected) {
  const result = spawnSync(process.execPath, ['scripts/audit-secret-history.mjs'], {
    input, encoding: 'utf8',
  })
  assert.equal(result.status, expected)
  assert.ok(!(result.stdout + result.stderr).includes(known.Raw))
}

test('only reviewed historical findings pass without logging raw values', () => {
  const first = JSON.stringify(known)
  check(first, 0)
  for (const change of [{ Verified: true }, { DetectorName: 'Other' }]) {
    check(first + '\n' + JSON.stringify({ ...known, ...change }), 1)
  }
  for (const change of [{ line: 22 }, { file: 'other.go' }, { commit: '1'.repeat(40) }]) {
    const record = structuredClone(known)
    Object.assign(record.SourceMetadata.Data.Git, change)
    check(JSON.stringify(record), 1)
  }
  check('malformed ' + known.Raw, 1)
})
