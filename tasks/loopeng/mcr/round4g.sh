#!/bin/sh
# Coverage pass, part 2: the reset survivors not judged in part 1; why/sreason now on _gone3 (three
# sessions, rooms end by host / alone / NIP-05 failure) instead of _wide (36 min per run, over the timeout).
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
echo "===== round 4 coverage part 2 (why/sreason/gid/gage on _gone3, rest on host/auth) $(date -Is)" >> mcr/rx-rewrites.r4f.log
RESUME=mcr/rx-rewrites.r4f.cov-part1.log COV_MODE=1 RW_JOBS=1 MUT_TIMEOUT=1500 ONLY=mcr/rx-reset-survivors.r4f.cov.log python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.r4f.txt MoqtChatRooms_wide.cfg MoqtChatRooms_auth.cfg MoqtChatRooms_host.cfg MoqtChatRooms_gone.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> mcr/rx-rewrites.r4f.log
echo rw-cov2-done >> mcr/rx-rewrites.r4f.log
