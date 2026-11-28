#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
echo "===== resumed: forget rewrites on main, replay, auth, host; reset rewrites on replay then main $(date -Is)" >> mcr/rx-rewrites.log
RW_JOBS=1 RESET_NCFG=2 MUT_TIMEOUT=600 RESUME=mcr/rx-rewrites.part1.log,mcr/rx-rewrites.part2.log,mcr/rx-rewrites.part3.log python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.txt MoqtChatRooms.cfg MoqtChatRooms_replay.cfg MoqtChatRooms_auth.cfg MoqtChatRooms_host.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> mcr/rx-rewrites.log
echo rw-done >> mcr/rx-rewrites.log
echo "===== round 3 (final spec) $(date -Is)" >> mcr/recheck2.log
MUT_TIMEOUT=900 python3 mcr/recheck2.py >> mcr/recheck2.log 2>&1
echo round3-recheck-done >> mcr/recheck2.log
