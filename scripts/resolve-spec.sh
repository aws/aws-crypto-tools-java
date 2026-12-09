#!/usr/bin/env bash
# Usage: resolve-spec.sh <folder> <dest>
# Checks out <folder> of the specification repository declared in spec-source.json into <dest>.
# Each library's scripts/duvet.sh resolves its own folder (dbesdk: specs/dbesdk, sel: specs/sel),
# so every report uses the spec at that ref. The spec is not a git submodule.
#
# Only <folder> is fetched and checked out, not the rest of the repository.
# <dest> is regenerated on every run; change the spec in its own repository.
set -euo pipefail

folder="$1"
dest="$2"
config="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/spec-source.json"
url="$(jq -er '.spec.url' "$config")"
ref="$(jq -er '.spec.ref' "$config")"

if [ ! -e "$dest/.git" ]; then
  mkdir -p "$dest"
  git init -q "$dest"
  git -C "$dest" remote add origin "$url"
fi
git -C "$dest" remote set-url origin "$url"

git -C "$dest" fetch -q --depth 1 --filter=blob:none origin "$ref"
find "$dest" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
git -C "$dest" archive FETCH_HEAD "$folder" | tar -x -C "$dest" --strip-components="$(tr -cd / <<< "$folder/" | wc -c)"
