#!/usr/bin/env bash
# Print the release notes, grouped by the type of each commit since the previous tag.
# Usage: release-notes.sh PREVIOUS_TAG NEW_TAG
set -euo pipefail

previous="$1"
tag="$2"
version="${tag#v}"
repo="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-SSujitX/StealthPlex}"

commits="$(git log "${previous:+$previous..}HEAD" --no-merges \
  --pretty=format:"- %s ([%h]($repo/commit/%H))" | grep -v "^- chore(release): " \
  | sed -E 's/^- fix: newest engines \(([^)]*)\)/- fix: updated the engines to their newest versions: \1/' || true)"

section() {
  local title="$1" types="$2" lines
  lines="$(grep -E "^- ($types)(\([^)]*\))?!?: " <<<"$commits" || true)"
  [[ -z "$lines" ]] || printf '### %s\n\n%s\n\n' "$title" "$lines"
}

known="feat|fix|perf|docs|test|refactor|ci|build|chore|style"
section "Features" "feat"
section "Fixes" "fix"
section "Performance" "perf"
section "Documentation" "docs"
section "Tests" "test"
section "Refactoring" "refactor"
section "CI" "ci"
section "Build" "build"
section "Maintenance" "chore|style"
other="$(grep -vE "^- ($known)(\([^)]*\))?!?: " <<<"$commits" | grep . || true)"
[[ -z "$other" ]] || printf '### Other\n\n%s\n\n' "$other"
[[ -n "$commits" ]] || printf 'No changes since the previous release.\n\n'

cat <<END
### Install

\`\`\`bash
uv add "StealthPlex==$version"    # or: pip install "StealthPlex==$version"
\`\`\`

**PyPI:** https://pypi.org/project/StealthPlex/$version/
END
[[ -z "$previous" ]] || printf '\n**Full Changelog:** %s\n' "$repo/compare/$previous...$tag"
