#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
echo "===== resumed: one cfg per rewrite (born/seen/epoch and HostOpenSeen/Second -> host, why/sreason -> wide, stok -> auth) $(date -Is)" >> mcr/rx-rewrites-cov.log
COV_MODE=1 RW_JOBS=1 MUT_TIMEOUT=900 ONLY=mcr/rx-reset-survivors.log RESUME=mcr/rx-rewrites-cov.part1.log python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.txt MoqtChatRooms_wide.cfg MoqtChatRooms_auth.cfg MoqtChatRooms_host.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> mcr/rx-rewrites-cov.log
echo cov-done >> mcr/rx-rewrites-cov.log
