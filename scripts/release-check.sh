#!/usr/bin/env bash
# The first step of the release workflow (.github/workflows/release.yml), before anything is
# built. Run it from anywhere in the repository:
#
#   RELEASE_TAG=v0.8.1 bash scripts/release-check.sh <notes file>
#
# With RELEASE_TAG set (a pushed tag), it checks that the tag is "v" plus the version in
# Cargo.toml, that its commit is on master (origin/master, so the checkout needs the whole
# history), and that CHANGELOG.md has a dated section for that version. Without it (a trial run),
# the section may still say "(not released yet)". Either way it writes that section's text to
# <notes file>, for the release notes. It exits 1 with the reason when a check fails.

set -euo pipefail

fail() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

[ "$#" -eq 1 ] || fail "usage: RELEASE_TAG=<tag> bash release-check.sh <notes file>"
NOTES="$1"
cd -- "$(git rev-parse --show-toplevel)"

VERSION="$(sed -n 's/^version = "\([0-9A-Za-z.+-]*\)"\r\{0,1\}$/\1/p' Cargo.toml | head -n 1)"
[ -n "${VERSION}" ] || fail "found no version in Cargo.toml."
TAG="${RELEASE_TAG:-}"

# The heading of the version's section, as a regular expression ("." and "()" taken literally).
version_re="${VERSION//./[.]}"
if [ -n "${TAG}" ]; then
    [ "${TAG}" = "v${VERSION}" ] || fail "the tag ${TAG} is not v${VERSION}, the version in Cargo.toml."
    git rev-parse --verify --quiet origin/master >/dev/null ||
        fail "origin/master is missing: check out the whole history."
    git merge-base --is-ancestor HEAD origin/master || fail "the commit of ${TAG} is not on master."
    heading_re="^## ${version_re} [(][0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][)]\$"
    what="dated section \"## ${VERSION} (<date>)\""
else
    heading_re="^## ${version_re} [(].+[)]\$"
    what="section \"## ${VERSION} (...)\""
fi

# The lines after the heading, up to the next "## " heading, without blank lines at either end.
section="$(tr -d '\r' <CHANGELOG.md | HEADING="${heading_re}" awk '
    found && /^## / { exit }
    found { print }
    $0 ~ ENVIRON["HEADING"] { found = 1 }
' | sed -e '/./,$!d')"
[ -n "${section}" ] || fail "CHANGELOG.md has no ${what} with text in it."
printf '%s\n' "${section}" >"${NOTES}"

if [ -n "${TAG}" ]; then
    echo "Tag ${TAG} matches Cargo.toml and is on master."
else
    echo "Trial run of version ${VERSION}: no tag, nothing is released."
fi
echo "Release notes: $(wc -l <"${NOTES}") lines in ${NOTES}."
# For the workflow's later jobs.
if [ -n "${GITHUB_OUTPUT:-}" ]; then
    echo "version=${VERSION}" >>"${GITHUB_OUTPUT}"
fi
