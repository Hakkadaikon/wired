#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
L=mcr/rx-rewrites-cov2.log
echo "===== remaining reset survivors on the cfg where their action fires (crefuse / cachefull / mix) $(date -Is)" > $L
for c in crefuse cachefull mix; do
  RW_JOBS=1 RESET_NCFG=1 MUT_TIMEOUT=900 ONLY=mcr/cov2-$c.log python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.txt MoqtChatRooms_$c.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> $L
done
echo cov2-done >> $L
