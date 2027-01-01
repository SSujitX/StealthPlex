#!/usr/bin/env bash
# Raise the version in pyproject.toml by $BUMP and print version, tag and previous tag.
# A run on a tag, pushed or chosen by hand, publishes exactly the version of that tag.
set -euo pipefail

fail() {
  echo "::error::$1" >&2
  exit 1
}

bump="${BUMP:-current}"
if [[ "$GITHUB_REF_TYPE" == tag ]]; then
  [[ "$bump" == current ]] || fail "$GITHUB_REF_NAME is a tag: choose current"
elif [[ "$GITHUB_REF_NAME" != "$DEFAULT_BRANCH" && "$DRY_RUN" != true ]]; then
  fail "Release from $DEFAULT_BRANCH, not from $GITHUB_REF_NAME"
fi
if [[ "$bump" != current ]]; then
  uv version --bump "$bump" --no-sync >&2
fi

version="$(uv version --short)"
tag="v$version"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "The version must be X.Y.Z, not $version"

if [[ "$GITHUB_REF_TYPE" == tag ]]; then
  [[ "$GITHUB_REF_NAME" == "$tag" ]] || fail "$GITHUB_REF_NAME, but pyproject.toml has $version"
elif git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
  fail "$tag exists already. To finish that release, run the workflow from the tag with current"
fi

echo "version=$version"
echo "tag=$tag"
echo "previous=$(git describe --tags --abbrev=0 --match "v[0-9]*" --exclude "$tag" 2>/dev/null || true)"
