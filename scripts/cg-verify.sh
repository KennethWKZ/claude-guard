#!/bin/zsh
# Not Rust: rust-first-cli exception 3, it only sequences gh, shasum and tar, which do the work.
# Check a published release: immutable, checksum, build attestations (tarball and binary) from this tag's commit, and
# the version the binary prints. Installs nothing; the last line names the checked binary.
#   scripts/cg-verify.sh X.Y.Z    exit 0 only when every check passes
set -uo pipefail
R=KennethWKZ/claude-guard v=${1:-}
[[ $v == <->.<->.<-> ]] || { print -u2 "usage: scripts/cg-verify.sh X.Y.Z"; exit 64; }
bad=0
fail() { print "FAILED: $*"; bad=1; }
sha=$(git -C "${0:A:h:h}" rev-parse -q --verify "v$v^{commit}") || { print -u2 "cg-verify: no tag v$v in this clone; run git fetch --tags"; exit 1; }
d=$(mktemp -d) && mkdir "$d/dl" "$d/x" && cd "$d/dl" || exit 1
f=claude-guard-aarch64-apple-darwin.tar.gz

state=$(gh release view "v$v" -R $R --json isImmutable,isDraft,isPrerelease -q '"immutable=\(.isImmutable) draft=\(.isDraft) pre=\(.isPrerelease)"')
print "release v$v: ${state:-not found}"
[[ $state == "immutable=true draft=false pre=false" ]] || fail "not a published, immutable release"
{ gh release download "v$v" -R $R && shasum -a 256 -c "$f.sha256" && tar -xzf "$f" -C "$d/x" claude-guard } || { print "FAILED: download or checksum"; exit 1; }

for p in "$d/dl/$f" "$d/x/claude-guard"; do
  if gh attestation verify "$p" -R $R --source-ref "refs/tags/v$v" --signer-workflow "$R/.github/workflows/release.yml" \
    --deny-self-hosted-runners --format json >"$d/a.json" 2>"$d/a.err"; then
    got=$(jq -r '.[0].verificationResult.signature.certificate.sourceRepositoryDigest' "$d/a.json")
    print "attested ${p:t} from ${got[1,7]}"
    [[ $got == "$sha" ]] || fail "v$v is ${sha[1,7]} in this clone"
  else
    fail "${p:t} isn't attested: $(head -2 "$d/a.err")"
  fi
done

# The attestation check must be able to fail: the same binary against another release's tag. Any other error than the
# tag mismatch (offline, say) proves nothing, so it fails too.
other=$(gh release list -R $R -L 10 --exclude-drafts --json tagName -q "[.[].tagName | select(. != \"v$v\")][0]")
if [[ -z $other ]]; then
  fail "no other release to test the attestation check against"
elif gh attestation verify "$d/x/claude-guard" -R $R --source-ref "refs/tags/$other" >/dev/null 2>"$d/a.err"; then
  fail "the binary also passes as $other"
elif grep -q "refs/tags/$other" "$d/a.err"; then
  print "refused as $other: ok"
else
  fail "the check against $other didn't run: $(head -2 "$d/a.err")"
fi

got=$("$d/x/claude-guard" --version)
print "$got"
[[ $got == "claude-guard $v (${sha[1,7]})" ]] || fail "expected claude-guard $v (${sha[1,7]})"
((bad)) || print "all checks passed: $d/x/claude-guard"
exit $bad
