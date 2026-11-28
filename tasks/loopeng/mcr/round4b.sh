#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
MUT_TIMEOUT=1500 python3 mcr/rx_full.py mcr/rx-full.r4.log
echo rx-done >> mcr/rx-full.r4.log
grep -E '^UNVERIFIED' mcr/rx-full.r4.log | awk '{print $2}' > mcr/rx-unverified-labels.r4.txt
echo "===== round 4 rewrites: forget on main, replay, auth, host; reset on replay then main $(date -Is)" > mcr/rx-rewrites.r4.log
RW_JOBS=1 RESET_NCFG=2 MUT_TIMEOUT=1500 python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.r4.txt MoqtChatRooms.cfg MoqtChatRooms_replay.cfg MoqtChatRooms_auth.cfg MoqtChatRooms_host.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> mcr/rx-rewrites.r4.log
grep -E '^SURVIVOR' mcr/rx-rewrites.r4.log | grep "rewrite='reset" > mcr/rx-reset-survivors.r4.log
echo "===== round 4 coverage: reset survivors on host (born/seen/epoch/HostOpenSeen/Second), wide (why/sreason), auth (stok) $(date -Is)" >> mcr/rx-rewrites.r4.log
COV_MODE=1 RW_JOBS=1 MUT_TIMEOUT=1500 ONLY=mcr/rx-reset-survivors.r4.log python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.r4.txt MoqtChatRooms_wide.cfg MoqtChatRooms_auth.cfg MoqtChatRooms_host.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> mcr/rx-rewrites.r4.log
echo rw-done >> mcr/rx-rewrites.r4.log
echo "===== round 4 (final spec) $(date -Is)" >> mcr/recheck2.log
MUT_TIMEOUT=1800 python3 mcr/recheck2.py >> mcr/recheck2.log 2>&1
echo round4-recheck-done >> mcr/recheck2.log
MUT_TIMEOUT=3000 python3 mcr/guard_mutants.py G53 G57 >> mcr/guard-mutants.log 2>&1
echo round4-all-done >> mcr/guard-mutants.log
