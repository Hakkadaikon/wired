#!/bin/sh
# Ring-only rewrites: forget gage in NoteGone shows only after the ring wraps, forget evicted only after an eviction.
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
echo "===== ring-only rewrites on _ring $(date -Is)" >> mcr/rx-rewrites.r4g.log
RW_JOBS=1 MUT_TIMEOUT=4000 ONLY=mcr/rx-target4_ring.only python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.r4g.txt MoqtChatRooms_ring.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> mcr/rx-rewrites.r4g.log
echo rw-r4g-ring-done >> mcr/rx-rewrites.r4g.log
