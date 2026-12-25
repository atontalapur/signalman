#!/usr/bin/env bash
# Put the SigmaHQ corpus at corpora/sigmahq, at the commit pinned here. This
# is the only place the pin lives: CI keys its cache on this file, and
# docs/corpus-acceptance.md records numbers measured at this commit.
# Fetches one commit without history. A checkout already at the pin is
# left alone, so running it again costs nothing.
set -euo pipefail

repo=https://github.com/SigmaHQ/sigma
commit=2e8fd89f82d9104c1b30321a307254ddeea17de2

dir=$(cd "$(dirname "$0")/.." && pwd)/corpora/sigmahq

# Without its own .git, git -C would find signalman's repository instead.
if [ ! -e "$dir/.git" ]; then
  git init -q "$dir"
fi
if [ "$(git -C "$dir" rev-parse -q --verify HEAD || true)" != "$commit" ]; then
  git -C "$dir" fetch -q --depth 1 "$repo" "$commit"
  git -C "$dir" -c advice.detachedHead=false checkout -q --detach "$commit"
fi

# Numbers from an edited corpus do not compare with the recorded ones.
if [ -n "$(git -C "$dir" status --porcelain)" ]; then
  echo "error: $dir has local changes, so it is not the corpus at $commit" >&2
  git -C "$dir" status --short >&2
  exit 1
fi
echo "SigmaHQ corpus at $commit in $dir"
