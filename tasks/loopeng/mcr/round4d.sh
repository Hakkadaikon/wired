#!/bin/sh
# Round 4: everything on the final spec, one TLC at a time with -workers 1.
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
{ echo "===== baseline round 4 final R1-R10 (recently-ended table; Gone = 1 except _gone/_ring, -workers 1) $(date -Is)"
  for c in "" _auth _replay _host _full _slots _limit _gone _oracle _cachefull _crefuse _mix _wide _live _ring; do s=$(date +%s); timeout 7200 tlc -workers 1 -metadir mcr/meta_b -config MoqtChatRooms$c.cfg MoqtChatRooms.tla > mcr/tlc$c.log 2>&1; echo "cfg$c rc=$? $(( $(date +%s)-s ))s $(grep -E 'distinct states found, 0 states left' mcr/tlc$c.log | tail -1) $(grep -E 'violated|^Error' mcr/tlc$c.log | head -2)"; rm -rf mcr/meta_b; done; } >> mcr/baseline-runs.log
echo "===== round 4 final R1-R10 $(date -Is)" >> mcr/guard-mutants.log
MUT_TIMEOUT=3000 python3 mcr/guard_mutants.py >> mcr/guard-mutants.log 2>&1
echo "===== round 4 final R1-R10 $(date -Is)" >> mcr/tick-rewrites.log
MUT_TIMEOUT=1800 python3 mcr/tick_rewrites.py >> mcr/tick-rewrites.log 2>&1
echo "===== round 4 final R1-R10 reach $(date -Is)" >> MoqtChatRooms.reach.log
sh mcr/reach.sh > mcr/reach-summary.round4.txt 2>&1
echo round4-reach-done >> mcr/reach-summary.round4.txt
MUT_TIMEOUT=1500 python3 mcr/rx_full.py mcr/rx-full.r4f.log
echo rx-done >> mcr/rx-full.r4f.log
grep -E '^UNVERIFIED' mcr/rx-full.r4f.log | awk '{print $2}' > mcr/rx-unverified-labels.r4f.txt
echo "===== round 4 rewrites: forget on main, replay, auth, host; reset on replay then main $(date -Is)" > mcr/rx-rewrites.r4f.log
RW_JOBS=1 RESET_NCFG=2 MUT_TIMEOUT=1500 python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.r4f.txt MoqtChatRooms.cfg MoqtChatRooms_replay.cfg MoqtChatRooms_auth.cfg MoqtChatRooms_host.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> mcr/rx-rewrites.r4f.log
grep -E '^SURVIVOR' mcr/rx-rewrites.r4f.log | grep "rewrite='reset" > mcr/rx-reset-survivors.r4f.log
echo "===== round 4 coverage: reset survivors on host (born/seen/epoch/HostOpenSeen/Second), wide (why/sreason), auth (stok) $(date -Is)" >> mcr/rx-rewrites.r4f.log
COV_MODE=1 RW_JOBS=1 MUT_TIMEOUT=1500 ONLY=mcr/rx-reset-survivors.r4f.log python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.r4f.txt MoqtChatRooms_wide.cfg MoqtChatRooms_auth.cfg MoqtChatRooms_host.cfg MoqtChatRooms_gone.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> mcr/rx-rewrites.r4f.log
echo rw-done >> mcr/rx-rewrites.r4f.log
echo "===== round 4 final R1-R10 $(date -Is)" >> mcr/recheck2.log
MUT_TIMEOUT=1800 python3 mcr/recheck2.py >> mcr/recheck2.log 2>&1
echo round4-recheck-done >> mcr/recheck2.log
echo round4-all-done >> mcr/guard-mutants.log
