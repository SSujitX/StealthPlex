#!/usr/bin/env bash
# Raise the version in pyproject.toml by $BUMP and print version, tag and previous tag.
# Without $BUMP the run was started by a tag, which must match pyproject.toml.
set -euo pipefail

fail() {
  echo "::error::$1" >&2
  exit 1
}

if [[ -n "${BUMP:-}" && "$GITHUB_REF_NAME" != "$DEFAULT_BRANCH" && "$DRY_RUN" != true ]]; then
  fail "Release from $DEFAULT_BRANCH, not from $GITHUB_REF_NAME"
fi
if [[ -n "${BUMP:-}" && "$BUMP" != current ]]; then
  uv version --bump "$BUMP" --no-sync >&2
fi

version="$(uv version --short)"
tag="v$version"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "The version must be X.Y.Z, not $version"

if [[ -z "${BUMP:-}" ]]; then
  [[ "$GITHUB_REF_NAME" == "$tag" ]] || fail "$GITHUB_REF_NAME, but pyproject.toml has $version"
elif tagged="$(git rev-parse -q --verify "refs/tags/$tag^{commit}")"; then
  # Only "current" on the release commit itself may go on with a tag that exists.
  if [[ "$BUMP" != current ]]; then
    fail "$tag exists already. To finish a release that stopped half way, choose current"
  elif [[ "$tagged" != "$(git rev-parse HEAD)" ]]; then
    fail "$tag exists already on another commit. Choose patch, minor or major"
  fi
fi

echo "version=$version"
echo "tag=$tag"
echo "previous=$(git describe --tags --abbrev=0 --match "v[0-9]*" --exclude "$tag" 2>/dev/null || true)"
