#!/usr/bin/env bash
# Prints the section of protocol-rs/CHANGELOG.md for one version: the lines after the heading `## <version>` (exactly
# that, alone on its line: no `v`, no date, no trailing text) up to the next `## ` heading.
# Fails when no heading or more than one heading has that form, or when the section is empty.
# Used by ci.yml (the protocol-rs job, on every pull request) and by release-protocol-rs.yml (the release notes).
#
#   .github/scripts/protocol-rs-notes.sh <changelog> <version>
set -euo pipefail

if [ "$#" -ne 2 ] || [ -z "$2" ]; then
  echo "usage: $0 <changelog> <version>" >&2
  exit 2
fi
changelog="$1"
version="$2"
heading="## ${version}"

count="$(awk -v heading="$heading" '$0 == heading { n++ } END { print n + 0 }' "$changelog")"
if [ "$count" -ne 1 ]; then
  echo "::error file=${changelog}::expected exactly one heading '${heading}', found ${count}" >&2
  exit 1
fi

notes="$(awk -v heading="$heading" '$0 == heading { found = 1; next } found && /^## / { exit } found { print }' "$changelog")"
if ! printf '%s' "$notes" | grep -q '[^[:space:]]'; then
  echo "::error file=${changelog}::the section '${heading}' is empty" >&2
  exit 1
fi
printf '%s\n' "$notes"
