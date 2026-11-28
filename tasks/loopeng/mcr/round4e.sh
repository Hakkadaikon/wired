#!/bin/sh
# Round 4 R10 follow-up (after round4d.sh): _gone gained token tB (a third room id) after its baseline
# and guards ran; G19/G32/G36/G43 patterns were repaired after the R10 frame edits; RefusalJustified
# no longer calls SlotOf (oracle and->or#84 survivor), so every cfg is re-baselined and G68 re-judges it.
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
{ echo "===== baseline round 4 final R1-R10, RefusalJustified independent of SlotOf, _gone with tB $(date -Is)"
  for c in "" _auth _replay _host _full _slots _limit _gone _oracle _cachefull _crefuse _mix _wide _live _ring; do s=$(date +%s); timeout 7200 tlc -workers 1 -metadir mcr/meta_b -config MoqtChatRooms$c.cfg MoqtChatRooms.tla > mcr/tlc$c.log 2>&1; echo "cfg$c rc=$? $(( $(date +%s)-s ))s $(grep -E 'distinct states found, 0 states left' mcr/tlc$c.log | tail -1) $(grep -E 'violated|^Error' mcr/tlc$c.log | head -2)"; rm -rf mcr/meta_b; done; } >> mcr/baseline-runs.log
echo "===== round 4 final R1-R10 follow-up (repaired patterns; _gone with tB) $(date -Is)" >> mcr/guard-mutants.log
MUT_TIMEOUT=3000 python3 mcr/guard_mutants.py G19 G32 G36 G43 G60 G61 G63 G64 G67 G68 >> mcr/guard-mutants.log 2>&1
echo round4e-done >> mcr/guard-mutants.log
