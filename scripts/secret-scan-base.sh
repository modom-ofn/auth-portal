#!/usr/bin/env bash
# Called after a full checkout. Never silently fall back to an empty range.
set -euo pipefail
head=$(git rev-parse HEAD)
case "${1:-}" in
  manual) base=$(git merge-base origin/main "$head") ;;
  release) base=$head ;;
  *) echo "Expected manual or release" >&2; exit 2 ;;
esac

# Releases and manual checks of main cover changes since the preceding
# reachable stable version. Exclude tags on HEAD and all prereleases.
if [[ "$base" == "$head" ]]; then
  tags=$(git tag --merged "$head" --sort=-version:refname)
  while IFS= read -r tag; do
    [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
    base=$(git rev-parse "refs/tags/$tag^{commit}")
    if [[ "$base" != "$head" ]]; then break; fi
  done <<< "$tags"
  if [[ "$base" == "$head" ]]; then
    echo "::error::No earlier stable release found" >&2
    exit 1
  fi
fi
git merge-base --is-ancestor "$base" "$head"
echo "Scanning $base..$head"
printf 'base=%s\nhead=%s\n' "$base" "$head" >> "$GITHUB_OUTPUT"
