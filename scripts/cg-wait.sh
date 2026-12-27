#!/bin/zsh
# Not Rust: rust-first-cli exception 3, it only polls gh.
# Wait for one ci.yml or release.yml run, through the restarts retry-no-runner.yml makes when no macOS runner is free.
#   scripts/cg-wait.sh RUN_ID    exit 0 on success, 1 when it ended otherwise, 2 after 5 hours
R=KennethWKZ/claude-guard id=${1:-} end=$((SECONDS + 18000))
[[ $id == <-> ]] || { print -u2 "usage: scripts/cg-wait.sh RUN_ID"; exit 64; }
while ((SECONDS < end)); do
  s=$(gh run view "$id" -R $R --json status,conclusion,attempt,headSha -q '"\(.status) \(.conclusion) \(.attempt) \(.headSha)"' 2>/dev/null) || { sleep 30; continue; }
  if [[ ${s%% *} == completed ]]; then
    [[ ${${(z)s}[2]} == success ]] && { print "$s"; exit 0; }
    # The retry workflow starts after the run ends: give it time to restart it.
    sleep 90
    active=$(gh run list -R $R -w retry-no-runner.yml -L 5 --json status -q '[.[] | select(.status != "completed")] | length' 2>/dev/null)
    now=$(gh run view "$id" -R $R --json status -q .status 2>/dev/null)
    [[ $now == completed && ${active:-1} == 0 ]] && { print "$s"; exit 1; }
  fi
  sleep 30
done
print "gave up: $s"
exit 2
