#!/bin/sh
# After round4d.sh: follow-up baselines and guards (round4e.sh), then the coverage pass for the reset
# survivors, narrowed: `reset gnext` is skipped (gnext is read only when GoneRing = TRUE, i.e. never in
# the checked design), and the one site the interrupted pass already judged is not repeated.
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
sh mcr/round4e.sh
echo "===== round 4 coverage (resumed, gnext skipped): reset survivors on host, wide (why/sreason), auth (stok), gone (gid/gage) $(date -Is)" >> mcr/rx-rewrites.r4f.log
COV_MODE=1 RW_JOBS=1 MUT_TIMEOUT=1500 ONLY=mcr/rx-reset-survivors.r4f.cov.log python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.r4f.txt MoqtChatRooms_wide.cfg MoqtChatRooms_auth.cfg MoqtChatRooms_host.cfg MoqtChatRooms_gone.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> mcr/rx-rewrites.r4f.log
echo rw-cov-done >> mcr/rx-rewrites.r4f.log
echo "===== round 4 final R1-R10: T-*/S-* rerun (roomVars now also holds gid, gage, gnext; the first run left them out of the expanded frame) $(date -Is)" >> mcr/recheck2.log
MUT_TIMEOUT=1800 python3 mcr/recheck2.py T-ExpiredRefused T-CacheFullRefused T-TokenStale T-Evict T-CreateRefused T-ForgedRefused T-JoinOpenRefused T-JoinTokRefused T-ReplayRefused T-Second T-TransportGone T-VerdictIgnored S-ExpiredRefused S-TokenStale S-Evict S-CacheFullRefused S-CreateRefused >> mcr/recheck2.log 2>&1
echo round4-recheck-TS-done >> mcr/recheck2.log
echo "===== round 4 final R1-R10: G68 on _wide (mix has no third session to join the second room) $(date -Is)" >> mcr/guard-mutants.log
MUT_TIMEOUT=4000 python3 mcr/guard_mutants.py G68 >> mcr/guard-mutants.log 2>&1
echo round4f-done >> mcr/guard-mutants.log
