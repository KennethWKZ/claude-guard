#!/bin/zsh
# Not Rust: rust-first-cli exception 3, it only sequences git, cargo and gh, which do the work; run by hand per release.
# Cut a release in two steps, on a clean main:
#   scripts/release.sh bump X.Y.Z         commit `chore(release): claude-guard X.Y.Z` (Cargo.toml + Cargo.lock), built
#                                         and --version checked; then push main and let CI run on that commit
#   scripts/release.sh tag X.Y.Z NOTES    after CI passed on main's pushed HEAD (the bump, or later fixes that ship in
#                                         the same unpublished version): scan NOTES, tag vX.Y.Z (annotated), scan the
#                                         tag, print the push command (pushing the tag starts release.yml)
# NOTES: first line `claude-guard X.Y.Z`, last line `claude-guard is an independent project, not affiliated with
# Anthropic.` Both scans run the repo's pre-push hook with --check-text (core.hooksPath), so the patterns stay private.
set -euo pipefail
cd "${0:A:h:h}"

die() { print -u2 "release: $*"; exit 1; }
[ $# -ge 2 ] || die "usage: scripts/release.sh bump X.Y.Z | tag X.Y.Z NOTES"
step=$1 ver=$2
[[ $ver =~ '^[0-9]+\.[0-9]+\.[0-9]+$' ]] || die "$ver is not X.Y.Z"
[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || die "not on main"
[ -z "$(git status --porcelain)" ] || die "the tree has changes; commit or stash them first"
cargo_ver() { sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1; }

case $step in
bump)
  [ $# -eq 2 ] || die "usage: scripts/release.sh bump X.Y.Z"
  old=$(cargo_ver)
  [ "$old" != "$ver" ] || die "Cargo.toml already says $ver"
  git rev-parse -q --verify "refs/tags/v$ver" >/dev/null && die "tag v$ver exists"
  sed -i '' "s/^version = \"$old\"\$/version = \"$ver\"/" Cargo.toml
  [ "$(cargo_ver)" = "$ver" ] || die "Cargo.toml bump didn't land"
  cargo update -p claude-guard --offline -q
  nice -n "$(test-workers --nice 2>/dev/null || echo 10)" cargo build --release --locked -q
  got=$(./target/release/claude-guard --version)
  [[ $got == "claude-guard $ver "* ]] || die "built binary says '$got'"
  git add Cargo.toml Cargo.lock
  git commit -q -m "chore(release): claude-guard $ver" -m "Version $old -> $ver."
  print "release: $(git log --oneline -1)"
  print "next: git push origin main, wait for ci.yml on $(git rev-parse --short HEAD), then scripts/release.sh tag $ver <notes>"
  ;;
tag)
  [ $# -eq 3 ] || die "usage: scripts/release.sh tag X.Y.Z NOTES"
  notes=$3
  [ -f "$notes" ] || die "no notes file $notes"
  [ "$(cargo_ver)" = "$ver" ] || die "Cargo.toml says $(cargo_ver), not $ver: run bump first"
  # Fixes merged after the bump ship in the same version until it is published, so the bump may be below HEAD.
  bump=$(git log --format='%H %s' | awk -v want="chore(release): claude-guard $ver" '{h = $1; sub(/^[^ ]+ /, "")} $0 == want && !b {b = h} END {print b}')
  [ -n "$bump" ] || die "no $ver release commit in main's history: run bump first"
  if [ "$bump" != "$(git rev-parse HEAD)" ]; then
    print "release: these commits after the $ver bump ship in it too; the notes must cover them:"
    git --no-pager log --format='  %h %s' "$bump..HEAD"
  fi
  git rev-parse -q --verify "refs/tags/v$ver" >/dev/null && die "tag v$ver exists"
  rel=$(git rev-parse HEAD)
  git fetch -q origin main
  [ "$(git rev-parse origin/main)" = "$rel" ] || die "HEAD isn't pushed as origin/main yet"
  [ "$(head -1 "$notes")" = "claude-guard $ver" ] || die "the notes' first line must be 'claude-guard $ver'"
  [ "$(tail -1 "$notes")" = "claude-guard is an independent project, not affiliated with Anthropic." ] ||
    die "the notes' last line must be the independence line"
  hook="$(git rev-parse --git-path hooks)/pre-push"
  [ -x "$hook" ] || die "no pre-push hook at $hook to scan with"
  "$hook" --check-text "$notes" >/dev/null || die "the notes failed the pre-push scan (lines above)"
  # The newest ci.yml run for exactly this commit must have finished with success.
  run=$(gh run list -R KennethWKZ/claude-guard -w ci.yml --commit "$rel" -L 1 \
    --json databaseId,status,conclusion,headSha -q '.[0] | "\(.databaseId)|\(.status)|\(.conclusion)|\(.headSha)"')
  [ -n "$run" ] || die "no ci.yml run for $rel yet"
  IFS='|' read -r id state conclusion sha <<<"$run"
  [ "$sha" = "$rel" ] || die "ci.yml run $id is for $sha, not $rel"
  [ "$state" = completed ] || die "ci.yml run $id is $state; wait for it"
  [ "$conclusion" = success ] || die "ci.yml run $id ended $conclusion (cancelled with 0 steps = no runner: gh run rerun $id -R KennethWKZ/claude-guard --failed)"
  git tag -a "v$ver" -F "$notes" "$rel"
  if ! git cat-file tag "v$ver" | "$hook" --check-text - >/dev/null; then
    git tag -d "v$ver" >/dev/null
    die "the tag failed the pre-push scan; deleted it"
  fi
  print "release: tagged v$ver at ${rel:0:7} (ci.yml run $id: success)"
  print "next: git push origin v$ver   (starts release.yml)"
  ;;
*) die "unknown step $step; use bump or tag" ;;
esac
