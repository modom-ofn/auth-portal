import test from 'node:test'
import assert from 'node:assert/strict'
import { verifyReview } from './verify-grype.mjs'

function fixture() {
  const purl = 'pkg:apk/dhi/musl@1.2.6-r3?arch=x86_64&distro=dhi-3.24'
  const component = {
    name: 'musl', purl,
    properties: [{ name: 'syft:metadata:pullChecksum', value: 'Q1bcmdVsMBYsDbKYcmXbTOOqwoO/s=' }]
  }
  const ignored = {
    artifact: { purl },
    vulnerability: { id: 'CVE-2026-40200', namespace: 'nvd:cpe' },
    matchDetails: [{ type: 'cpe-match', matcher: 'apk-matcher' }],
    appliedIgnoreRules: [{ namespace: 'vex', 'vex-status': 'fixed' }]
  }
  return {
    platform: 'amd64', component, ignored, matches: [],
    digest: '5eca214bc2e39feb75019ff21adf33385c6dd2ac174d06f87aeb12fbbc926f6c'
  }
}

function check(f) {
  verifyReview(f.platform, [f.component], f.digest, { matches: f.matches, ignoredMatches: [f.ignored] })
}

test('accepts the reviewed package and upstream match', () => check(fixture()))
for (const [reason, mutate] of Object.entries({
  'changed binary': f => { f.digest = '0'.repeat(64) },
  'different platform': f => { f.platform = 'arm64' },
  'changed revision': f => { f.component.purl = f.component.purl.replace('-r3', '-r2') },
  'different package build': f => { f.component.properties[0].value = 'other' },
  'unrelated advisory': f => { f.ignored.vulnerability.id = 'CVE-2026-107891' },
  'vendor finding': f => { f.ignored.vulnerability.namespace = 'dhi' },
  'other suppression': f => { f.ignored.appliedIgnoreRules[0].namespace = 'other' },
  'unresolved high finding': f => { f.matches.push({ vulnerability: { severity: 'High' } }) }
})) {
  test('rejects ' + reason, () => {
    const f = fixture()
    mutate(f)
    assert.throws(() => check(f))
  })
}
