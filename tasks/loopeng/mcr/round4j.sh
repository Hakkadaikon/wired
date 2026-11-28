#!/bin/sh
# TransportGone forgetting sst (closing never becomes gone) only shows under LiveSpec (ClosingGone, R4).
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
echo "===== round 4 targeted rewrite rerun 3 (TransportGone forget sst under _live) $(date -Is)" >> mcr/rx-rewrites.r4f.log
RW_JOBS=1 MUT_TIMEOUT=6000 ONLY=mcr/rx-target3_live.only python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.r4f.txt MoqtChatRooms_live.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> mcr/rx-rewrites.r4f.log
echo rw-target3-done >> mcr/rx-rewrites.r4f.log
