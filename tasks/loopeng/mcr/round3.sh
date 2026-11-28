#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
{ echo "===== baseline round 3 (bornG ghost, independent urgency property, TimeAdvances all k) $(date -Is)"
  for c in "" _auth _replay _host _full _slots _limit _oracle _cachefull _crefuse _mix _wide _live; do s=$(date +%s); timeout 2400 tlc -workers 2 -metadir mcr/meta_b -deadlock -config MoqtChatRooms$c.cfg MoqtChatRooms.tla > mcr/tlc$c.log 2>&1; echo "cfg$c rc=$? $(( $(date +%s)-s ))s $(grep -E 'distinct states found, 0 states left' mcr/tlc$c.log | tail -1) $(grep -E 'violated|^Error' mcr/tlc$c.log | head -2)"; rm -rf mcr/meta_b; done; } >> mcr/baseline-runs.log
echo "===== round 3 (final spec) $(date -Is)" >> mcr/guard-mutants.log
MUT_TIMEOUT=1500 python3 mcr/guard_mutants.py >> mcr/guard-mutants.log 2>&1
echo "===== round 3 (final spec) $(date -Is)" >> mcr/tick-rewrites.log
MUT_TIMEOUT=900 python3 mcr/tick_rewrites.py >> mcr/tick-rewrites.log 2>&1
echo "===== round 3 reach (final spec) $(date -Is)" >> MoqtChatRooms.reach.log
sh mcr/reach.sh > mcr/reach-summary.round3.txt 2>&1
echo round3-reach-done >> mcr/reach-summary.round3.txt
MUT_TIMEOUT=900 python3 mcr/rx_full.py mcr/rx-full.log
echo rx-done >> mcr/rx-full.log
