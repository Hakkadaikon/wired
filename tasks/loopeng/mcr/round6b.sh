#!/bin/sh
# Round 6b: leads-to antecedents under _live (N7), then the regex oracle on the lines B5a changed.
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
sh mcr/reach7.sh > mcr/reach-summary.round6-live.txt 2>&1
echo round6-live-reach-done >> mcr/reach-summary.round6-live.txt
ONLY_LINES=mcr/changed-lines.r6.txt MUT_TIMEOUT=900 python3 mcr/rx_full.py mcr/rx-full.r6.log
echo rx-done >> mcr/rx-full.r6.log
