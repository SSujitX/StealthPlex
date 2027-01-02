#!/usr/bin/env bash
# Open or comment the failure issue, or close it after a passing run.
# Usage: notice.sh fail TITLE | notice.sh pass TITLE [MESSAGE]
# fail reads RUN_URL, VERSIONS and optionally DETAILS from the environment.
set -euo pipefail

action="${1:-}"
title="${2:-}"
message="${3:-Fixed by a passing run.}"
[[ -n "$action" && -n "$title" ]] || {
  echo "usage: notice.sh fail|pass TITLE [MESSAGE]" >&2
  exit 2
}

number="$(gh issue list --state open --limit 100 --json number,title \
  | TITLE="$title" jq -r '[.[] | select(.title == env.TITLE) | .number][0] // empty')"

if [[ "$action" == fail ]]; then
  run_url="${RUN_URL:?RUN_URL is required}"
  versions="${VERSIONS:-unknown}"
  failed="$(gh api "repos/${GITHUB_REPOSITORY:?}/actions/runs/${GITHUB_RUN_ID:?}/jobs?per_page=100" \
    --jq '.jobs[] | select(.conclusion == "failure" or .conclusion == "timed_out") | "- " + .name' \
    2>/dev/null || true)"
  [[ -n "$failed" ]] || failed="${DETAILS:-- the workflow failed}"
  body="$(printf 'Automatic check failed: [run log](%s)\n\nVersions: %s\n\nFailed tests:\n%s\n' \
    "$run_url" "$versions" "$failed")"
  if [[ -n "$number" ]]; then
    gh issue comment "$number" --body "$body"
  else
    gh issue create --title "$title" --body "$body"
  fi
elif [[ "$action" == pass ]]; then
  if [[ -n "$number" ]]; then
    gh issue close "$number" --comment "$message"
  fi
else
  echo "usage: notice.sh fail|pass TITLE [MESSAGE]" >&2
  exit 2
fi
