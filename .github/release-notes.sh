#!/usr/bin/env bash
# Prints the changelog section for a version. Fails if the version isn't valid
# or has no section.
set -euo pipefail

version=${1:?usage: release-notes.sh VERSION}
if ! [[ $version =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(alpha|beta|rc)\.[1-9][0-9]*)?$ ]]; then
  echo "not a valid version: $version" >&2
  exit 1
fi

notes=$(awk -v version="$version" '
  /^## / { found = ($2 == version); next }
  found' "$(dirname "$0")/../CHANGELOG.md")
if [[ -z ${notes//[[:space:]]/} ]]; then
  echo "CHANGELOG.md has no section for $version" >&2
  exit 1
fi
printf '%s\n' "$notes"
