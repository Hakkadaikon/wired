#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
echo "===== round 3 continued (token rows on main, auth, replay only) $(date -Is)" >> mcr/recheck2.log
MUT_TIMEOUT=900 python3 mcr/recheck2.py K-tA2 K-tB K-tJ K-tXA K-tXB K-tP K-tH K-tR T-JoinTok T-JoinOpen T-ExpiredRefused T-CacheFullRefused T-TokenStale T-Evict T-ClaimTaken T-HostOpenSeen T-HostEnded F-405 S-ExpiredRefused S-TokenStale S-Evict S-CacheFullRefused S-CreateRefused >> mcr/recheck2.log 2>&1
echo round3-recheck-done >> mcr/recheck2.log
echo "===== reset rewrites that survived main/replay, re-run on host (TsMax 2), auth, wide $(date -Is)" > mcr/rx-rewrites-cov.log
RW_JOBS=1 RESET_NCFG=3 MUT_TIMEOUT=900 ONLY=mcr/rx-reset-survivors.log python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.txt MoqtChatRooms_wide.cfg MoqtChatRooms_auth.cfg MoqtChatRooms_host.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> mcr/rx-rewrites-cov.log
echo cov-done >> mcr/rx-rewrites-cov.log
