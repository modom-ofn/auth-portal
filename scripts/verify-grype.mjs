import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'

// Only Docker's two reviewed builds qualify. See docs/grype-musl.md.
const builds = {
  amd64: ['x86_64', 'Q1bcmdVsMBYsDbKYcmXbTOOqwoO/s=', '5eca214bc2e39feb75019ff21adf33385c6dd2ac174d06f87aeb12fbbc926f6c'],
  arm64: ['aarch64', 'Q1MmSir7nKQ/cNYauRwYxtVWWaKHY=', 'd7e99b62524c9cda041d79f09c8f7171e96b5dd6892e1478a0ed9a9f8bab9888'],
}
const fixes = new Set(['CVE-2026-40200', 'CVE-2026-6042'])

export function verifyReview(platform, components, libraryHash, report) {
  assert.ok(Object.hasOwn(builds, platform), 'Unsupported platform')
  assert.ok(Array.isArray(report.matches), 'Missing Grype matches')
  assert.ok(Array.isArray(report.ignoredMatches), 'Missing Grype ignored matches')
  assert.ok(!report.matches.some(m => ['High', 'Critical'].includes(m.vulnerability.severity)), 'Unresolved high or critical finding')
  const [arch, checksum, digest] = builds[platform]
  const purl = 'pkg:apk/dhi/musl@1.2.6-r3?arch=' + arch + '&distro=dhi-3.24'
  const packages = components.filter(c => c.name === 'musl')
  assert.equal(packages.length, 1, 'Expected one musl package')
  assert.equal(packages[0].purl, purl)
  assert.equal(packages[0].properties.find(p => p.name === 'syft:metadata:pullChecksum')?.value, checksum)
  assert.equal(libraryHash, digest, 'Unreviewed musl binary')
  for (const m of report.ignoredMatches) {
    assert.equal(m.artifact.purl, purl)
    assert.equal(m.vulnerability.namespace, 'nvd:cpe')
    assert.ok(fixes.has(m.vulnerability.id), 'Unexpected ignored vulnerability')
    assert.ok(m.matchDetails.length && m.matchDetails.every(d => d.type === 'cpe-match' && d.matcher === 'apk-matcher'))
    assert.ok(m.appliedIgnoreRules.length && m.appliedIgnoreRules.every(r => r.namespace === 'vex' && r['vex-status'] === 'fixed'))
  }
}

assert.equal(typeof import.meta.main, 'boolean', 'Node 22.18+ required')
if (import.meta.main) {
  const [platform, sbom, library, result] = process.argv.slice(2)
  const read = path => JSON.parse(readFileSync(path, 'utf8'))
  const hash = createHash('sha256').update(readFileSync(library)).digest('hex')
  verifyReview(platform, read(sbom).components, hash, read(result))
  console.log('Verified Grype review for', platform, hash)
}
