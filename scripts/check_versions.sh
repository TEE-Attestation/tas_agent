#!/usr/bin/env bash
#
# Copyright 2026 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# Checks that every place the agent states its version agrees: Cargo.toml,
# Cargo.lock, the Debian changelog, the RPM spec and the newest CHANGELOG.md
# entry. On a tag build (or with a tag argument) the tag must match as well.
# Run it before opening a release PR; CI runs it on every push.
#
# Usage: scripts/check_versions.sh [vX.Y.Z]
set -euo pipefail
cd "$(dirname "$0")/.."

status=0
fail() { echo "error: $*" >&2; status=1; }

where=()
value=()
add() { where+=("$1"); value+=("${2:-<missing>}"); }

add "Cargo.toml"                  "$(sed -n 's/^version = "\([^"]*\)".*/\1/p' Cargo.toml | head -1)"
add "Cargo.lock"                  "$(awk '/^name = "tas_agent"$/ { getline; sub(/^version = "/, ""); sub(/"$/, ""); print; exit }' Cargo.lock)"
add "packaging/debian/changelog"  "$(sed -n '1s/^tas-agent (\([^-)]*\)-[0-9][0-9]*) .*/\1/p' packaging/debian/changelog)"
add "packaging/rpm/tas-agent.spec" "$(sed -n 's/^Version:[[:space:]]*\([^[:space:]]*\).*/\1/p' packaging/rpm/tas-agent.spec)"
add "CHANGELOG.md (newest entry)"  "$(sed -n 's/^## \[\([0-9][^]]*\)\].*/\1/p' CHANGELOG.md | head -1)"

tag=${1:-}
if [[ -z "$tag" && "${GITHUB_REF_TYPE:-}" == "tag" ]]; then
    tag=$GITHUB_REF_NAME
fi
if [[ -n "$tag" ]]; then
    add "tag ${tag}" "${tag#v}"
fi

version=${value[0]}
echo "tas_agent version:"
for i in "${!where[@]}"; do
    printf '  %-30s %s\n' "${where[$i]}" "${value[$i]}"
    [[ "${value[$i]}" == "$version" ]] || fail "${where[$i]} has '${value[$i]}', expected '${version}'"
done
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.+-]*)?$ ]]; then
    fail "Cargo.toml version '${version}' is not X.Y.Z"
fi

# The spec's %changelog must have an entry for this version (the Debian
# changelog is checked above through its first line).
if ! grep -q -- "- ${version}-[0-9]" packaging/rpm/tas-agent.spec; then
    fail "packaging/rpm/tas-agent.spec has no %changelog entry for ${version}"
fi

if [[ $status -eq 0 ]]; then
    echo "ok: tas_agent ${version}"
fi
exit $status
