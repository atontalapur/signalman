#!/usr/bin/env bash
# Put the SigmaHQ corpus at corpora/sigmahq, at the commit pinned here. This
# is the only place the pin lives: CI keys its cache on this file, and
# docs/corpus-acceptance.md records numbers measured at this commit.
# Fetches one commit without history. A checkout already at the pin is
# left alone, so running it again costs nothing. One with local changes is
# refused, never overwritten.
set -euo pipefail

repo=https://github.com/SigmaHQ/sigma
commit=2e8fd89f82d9104c1b30321a307254ddeea17de2

corpora=$(cd "$(dirname "$0")/.." && pwd)/corpora
dir=$corpora/sigmahq

# Git runs hooks with GIT_DIR and the like set, and those win over git -C.
git_vars=$(git rev-parse --local-env-vars)
# shellcheck disable=SC2086 # one name per word
unset $git_vars

refuse() {
  echo "error: $dir $1" >&2
  echo "Move it away and run this again." >&2
  exit 1
}

# Without a working .git of its own, git -C would find signalman's repository
# instead. git init repairs one that is empty or lacks HEAD, and changes
# nothing in a good one.
open_repo() {
  git init -q "$1"
  local top
  top=$(git -C "$1" rev-parse --show-toplevel)
  if ! [ "$top" -ef "$1" ]; then
    echo "error: git in $1 acts on $top, stopping" >&2
    exit 1
  fi
}

checkout_pin() {
  git -C "$1" fetch -q --depth 1 "$repo" "$commit"
  git -C "$1" -c advice.detachedHead=false checkout -q --detach "$commit"
}

# Numbers from an edited corpus do not compare with the recorded ones.
require_clean() {
  local changes
  changes=$(git -C "$dir" status --porcelain)
  if [ -n "$changes" ]; then
    echo "$changes" >&2
    refuse "has local changes"
  fi
}

# Build the corpus in a sibling directory and rename it into place, so an
# interrupted run leaves no partial tree at $dir.
build() {
  local edits
  mkdir -p "$corpora"
  tmp=$(mktemp -d "$corpora/.sigmahq.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM
  open_repo "$tmp/new"
  checkout_pin "$tmp/new"
  if [ -e "$dir" ]; then
    # Files with no commit under them: replace them only if each one is the
    # same in the new checkout. Files that are just missing (" D") are fine.
    edits=$(git --git-dir="$tmp/new/.git" --work-tree="$dir" -c core.fsmonitor=false \
      status --porcelain --ignored --untracked-files=all | sed '/^ D /d')
    if [ -n "$edits" ]; then
      echo "$edits" >&2
      refuse "has no commit checked out, and holds files that differ from $commit"
    fi
    mv "$dir" "$tmp/old"
  fi
  mv "$tmp/new" "$dir"
}

head=
if [ -e "$dir" ]; then
  open_repo "$dir"
  head=$(git -C "$dir" rev-parse -q --verify HEAD || true)
fi
if [ -z "$head" ]; then
  if [ -e "$dir" ]; then
    refs=$(git -C "$dir" for-each-ref)
    [ -z "$refs" ] || refuse "has branches or tags but no commit checked out"
  fi
  build
elif [ "$head" != "$commit" ]; then
  require_clean
  checkout_pin "$dir"
fi
require_clean
echo "SigmaHQ corpus at $commit in $dir"
