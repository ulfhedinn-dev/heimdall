#!/usr/bin/env bash
# Prints the next release version (without "v") for HEAD, from the Conventional
# Commits since the latest vX.Y.Z tag reachable from HEAD:
#   BREAKING CHANGE / type!:  -> major
#   feat:                     -> minor
#   anything else             -> patch
# With no previous tag, prints INITIAL_VERSION (default 0.1.0). Prints nothing
# if HEAD is already tagged with a version, or if nothing that ships in the
# image or chart changed since the latest tag (see non_shipping below).
set -euo pipefail

# Files that don't end up in the image or the chart. If every file changed since
# the latest tag matches one of these, there is nothing new to release (each
# release becomes a k3s-cluster PR the owner has to approve). Decided by path,
# not commit type: a chore(deps) Dockerfile bump changes the image.
non_shipping='^([^/]*\.md|docs/.*|LICENSE|\.gitignore|\.golangci\.yml|renovate\.json|\.github/.*|.*_test\.go|hack/(e2e\.sh|smoke/.*|next-version\.sh|mirror-to-zot\.sh))$'

initial=${INITIAL_VERSION:-0.1.0}

last=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' --exclude '*-*' HEAD 2>/dev/null || true)
if [[ -z "$last" ]]; then
  echo "$initial"
  exit 0
fi
if [[ "$(git rev-parse "$last^{commit}")" == "$(git rev-parse HEAD)" ]]; then
  exit 0
fi
# Captured first, not piped: under pipefail, grep -q exiting early would SIGPIPE
# git diff and read as "nothing ships". --no-renames lists both paths of a move.
changed=$(git diff --name-only --no-renames "$last" HEAD)
if [[ -z "$changed" ]] || ! grep -qvE "$non_shipping" <<<"$changed"; then
  exit 0
fi

IFS=. read -r major minor patch <<<"${last#v}"
patch=${patch%%-*}

log=$(git log --format='%s%n%b%n--end--' "$last..HEAD")
if grep -qE '^BREAKING[ -]CHANGE:|^[a-z]+(\([^)]*\))?!:' <<<"$log"; then
  echo "$((major + 1)).0.0"
elif grep -qE '^feat(\([^)]*\))?:' <<<"$log"; then
  echo "$major.$((minor + 1)).0"
else
  echo "$major.$minor.$((patch + 1))"
fi
