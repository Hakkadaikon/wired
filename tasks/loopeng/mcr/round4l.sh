#!/bin/sh
# Meaningful rewrites for the UNVERIFIED sites of the changed-line oracle (rx-full.r4g.log).
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
echo "===== round 4 S-056 ruling: rewrites of rx-full.r4g UNVERIFIED (forget on _gone then main; reset on _gone) $(date -Is)" > mcr/rx-rewrites.r4g.log
RW_JOBS=1 RESET_NCFG=1 MUT_TIMEOUT=1500 python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.r4g.txt MoqtChatRooms_gone.cfg MoqtChatRooms.cfg >> mcr/rx-rewrites.r4g.log 2>&1
echo rw-r4g-done >> mcr/rx-rewrites.r4g.log
