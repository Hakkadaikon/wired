#!/bin/sh
# Round 5: ghost fix (F3), cursor pinned (F7), global TimeWaitsForDueEnds (F12), _timers (F5), PendDrains and
# _live2 (F13), Replace's dead sreq write removed (F11).
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
{ echo "===== baseline round 5 $(date -Is)"
  for c in _ringstrong _auth _full _slots _timers _replay "" _limit _host _gone _oracle _cachefull _crefuse _mix _gone3 _auth1 _wide _live _live2 _ring _auth3; do s=$(date +%s); timeout 9000 tlc -workers 1 -metadir mcr/meta_b -config MoqtChatRooms$c.cfg MoqtChatRooms.tla > mcr/tlc$c.log 2>&1; echo "cfg$c rc=$? $(( $(date +%s)-s ))s $(grep -E 'distinct states found, 0 states left' mcr/tlc$c.log | tail -1) $(grep -E 'violated|^Error' mcr/tlc$c.log | head -2)"; rm -rf mcr/meta_b; [ "$c" = _ringstrong ] && cp mcr/tlc_ringstrong.log mcr/tlc_ringstrong.residual.log; done; } >> mcr/baseline-runs.log
echo "===== round 5: guards of the changed operators $(date -Is)" >> mcr/guard-mutants.log
MUT_TIMEOUT=3000 python3 mcr/guard_mutants.py G43 G45 G46 G47 G48 G56 G59 G60 G61 G62 G64 G65 G66 G67 G69 G70 >> mcr/guard-mutants.log 2>&1
echo "===== round 5 reach $(date -Is)" >> MoqtChatRooms.reach.log
sh mcr/reach.sh > mcr/reach-summary.round5.txt 2>&1
echo round5-reach-done >> mcr/reach-summary.round5.txt
ONLY_LINES=mcr/changed-lines.r5.txt MUT_TIMEOUT=1500 python3 mcr/rx_full.py mcr/rx-full.r5.log
echo rx-done >> mcr/rx-full.r5.log
echo round5-done >> mcr/guard-mutants.log
