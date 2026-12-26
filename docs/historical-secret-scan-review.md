# Historical PostgreSQL findings

On December 24, 2026, the maintainer confirmed that the two values behind
these three findings were development examples and are no longer used.
The [manual CI run](https://github.com/modom-ofn/auth-portal/actions/runs/51599983112)
scanned repository history. An offline TruffleHog 3.101.0 scan reproduced
all three PostgreSQL detections without testing credentials.

| Commit | File and line | Disposition |
| --- | --- | --- |
| `16e101c` | `ldap-sync/main.go:21` | Original development connection string |
| `3a0baf1` | `ldap-sync/main.go:19` | Same value moved to an environment fallback |
| `fca57fe` | `ldap-sync/main.go:19` | Replacement example fallback |

Commit `3f61374` removed the standalone service on September 23, 2025.
No rotation or history rewrite was performed. If reuse is discovered,
rotate the affected credentials and reopen the review.

## Scan coverage

- PR and push CI use the event's comparison range. Manual CI compares
  the selected commit with its common ancestor with main. When that
  ancestor is the selected commit, CI uses the previous stable tag.
- Release scans start at the highest earlier stable version reachable
  through any parent of the tagged commit. Missing baselines fail the workflow.
- The weekly and manually runnable **Secret history audit** checks the
  full checkout offline. Only this audit recognizes the three reviewed
  unverified matches by detector, full commit ID, path and line. Other
  findings fail the job. Raw scanner records must stay out of logs.
  Investigate new findings privately before changing any disposition.
- Keep the action commit, scanner versions and audit image digest aligned
  across workflows when upgrading. Rerun the audit after scanner updates.
