#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
until grep -q round3-recheck-done mcr/recheck2.log; do sleep 30; done
echo "===== reset rewrites that survived main/replay, re-run on host (TsMax 2), auth, wide $(date -Is)" > mcr/rx-rewrites-cov.log
RW_JOBS=1 RESET_NCFG=3 MUT_TIMEOUT=900 ONLY=mcr/rx-reset-survivors.log python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.txt MoqtChatRooms_wide.cfg MoqtChatRooms_auth.cfg MoqtChatRooms_host.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> mcr/rx-rewrites-cov.log
echo cov-done >> mcr/rx-rewrites-cov.log
