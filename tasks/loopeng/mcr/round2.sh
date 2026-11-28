#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
{ echo "===== baseline round 2b (urgent timer ends) $(date -Is)"
  for c in "" _auth _replay _host _full _slots _limit _oracle _cachefull _crefuse _mix _wide _live; do s=$(date +%s); JAVA_TOOL_OPTIONS=-Xmx768m timeout 2400 tlc -workers 2 -metadir mcr/meta_b -deadlock -config MoqtChatRooms$c.cfg MoqtChatRooms.tla > mcr/tlc$c.log 2>&1; echo "cfg$c rc=$? $(( $(date +%s)-s ))s $(grep -E 'distinct states found, 0 states left' mcr/tlc$c.log | tail -1) $(grep -E 'violated|^Error' mcr/tlc$c.log | head -2)"; rm -rf mcr/meta_b; done; } >> mcr/baseline-runs.log
echo "===== round 2b (final spec) $(date -Is)" >> mcr/guard-mutants.log
MUT_TIMEOUT=1500 python3 mcr/guard_mutants.py >> mcr/guard-mutants.log 2>&1
echo "===== round 2b (final spec) $(date -Is)" >> mcr/tick-rewrites.log
MUT_TIMEOUT=900 python3 mcr/tick_rewrites.py >> mcr/tick-rewrites.log 2>&1
echo "===== round 2b reach $(date -Is)" >> MoqtChatRooms.reach.log
sh mcr/reach.sh > mcr/reach-summary.round2.txt 2>&1
MUT_TIMEOUT=600 python3 mcr/recheck2.py > mcr/recheck2.log 2>&1
echo round2-done >> mcr/recheck2.log
