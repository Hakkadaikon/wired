#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
echo "===== round 5: oracle UNVERIFIED as meaningful rewrites (G71 fairness removed, G72 evicted not updated) $(date -Is)" >> mcr/guard-mutants.log
MUT_TIMEOUT=7200 python3 mcr/guard_mutants.py G71 G72 >> mcr/guard-mutants.log 2>&1
echo round5b-done >> mcr/guard-mutants.log
