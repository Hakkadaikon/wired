#!/bin/sh
# Round 4 ruling on S-056 (HEAD 50ca33aae): ring of 2 x MaxRooms with oldest-first eviction, live rooms only,
# weak NoEarlyRecreate + evicted ghost, RingEvictsOnlyWhenFull, gone-before-everything gate.
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
{ echo "===== baseline round 4 S-056 ruling (ring 2 x MaxRooms, accepted residual) $(date -Is)"
  for c in _ringstrong _ring _auth _full _slots _replay "" _limit _host _gone _oracle _cachefull _crefuse _mix _wide _live _gone3 _auth1 _auth3; do s=$(date +%s); timeout 9000 tlc -workers 1 -metadir mcr/meta_b -config MoqtChatRooms$c.cfg MoqtChatRooms.tla > mcr/tlc$c.log 2>&1; echo "cfg$c rc=$? $(( $(date +%s)-s ))s $(grep -E 'distinct states found, 0 states left' mcr/tlc$c.log | tail -1) $(grep -E 'violated|^Error' mcr/tlc$c.log | head -2)"; rm -rf mcr/meta_b; [ "$c" = _ringstrong ] && cp mcr/tlc_ringstrong.log mcr/tlc_ringstrong.residual.log; done; } >> mcr/baseline-runs.log
echo "===== round 4 S-056 ruling: tombstone guards $(date -Is)" >> mcr/guard-mutants.log
MUT_TIMEOUT=3000 python3 mcr/guard_mutants.py G36 G60 G61 G62 G64 G65 G66 G67 G69 >> mcr/guard-mutants.log 2>&1
echo "===== round 4 S-056 ruling reach $(date -Is)" >> MoqtChatRooms.reach.log
sh mcr/reach.sh > mcr/reach-summary.round4.txt 2>&1
echo round4-reach-done >> mcr/reach-summary.round4.txt
ONLY_LINES=mcr/changed-lines.r4g.txt MUT_TIMEOUT=1500 python3 mcr/rx_full.py mcr/rx-full.r4g.log
echo rx-done >> mcr/rx-full.r4g.log
echo round4k-done >> mcr/guard-mutants.log
echo "===== round 4 S-056 ruling: tombstone guards (rerun; the first call failed on a broken guard table) $(date -Is)" >> mcr/guard-mutants.log
MUT_TIMEOUT=3000 python3 mcr/guard_mutants.py G36 G60 G61 G62 G64 G65 G66 G67 G69 >> mcr/guard-mutants.log 2>&1
echo round4k-guards-done >> mcr/guard-mutants.log
