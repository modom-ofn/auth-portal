import { createInterface } from 'node:readline'

// See docs/historical-secret-scan-review.md. Git commit IDs bind these
// exceptions to immutable file content. Never log raw scanner records.
const reviewed = new Map([
  ['16e101cebd13aec6a60ee86c5648fc8981d213bf', 21],
  ['3a0baf191076d9c91f08084f11a5569aecb396c7', 19],
  ['fca57fe3c7526aeedb4072c0f2195217618de909', 19],
])

let known = 0
let unexpected = 0
for await (const line of createInterface({ input: process.stdin })) {
  let record
  try {
    record = JSON.parse(line)
  } catch {
    console.error('Malformed scanner output. Details withheld.')
    process.exit(1)
  }
  const git = record?.SourceMetadata?.Data?.Git
  if (record?.DetectorName === 'Postgres' && record.Verified === false &&
      git?.file === 'ldap-sync/main.go' && reviewed.has(git.commit) &&
      reviewed.get(git.commit) === git.line) {
    known++
    continue
  }
  unexpected++
  const commit = /^[a-f0-9]{40}$/.test(git?.commit) ? git.commit : 'unknown'
  console.error('Review required for commit %s, line %d', commit,
    Number.isInteger(git?.line) ? git.line : 0)
}
console.log('Reviewed historical matches: %d. Unexpected findings: %d.', known, unexpected)
if (unexpected > 0) process.exitCode = 1
