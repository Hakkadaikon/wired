#!/bin/sh
# Round 6c: HostNewsHonoured (positive side of S-011) after the rx r6 plus->minus survivor.
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
b() { s=$(date +%s); timeout ${2:-3600} tlc -workers 1 -metadir mcr/meta_b -config MoqtChatRooms$1.cfg MoqtChatRooms.tla > mcr/tlc$1.log 2>&1; echo "cfg$1 rc=$? $(( $(date +%s)-s ))s $(grep -E 'distinct states found, 0 states left' mcr/tlc$1.log | tail -1) $(grep -E 'violated|^Error' mcr/tlc$1.log | head -2)" >> mcr/baseline-runs.log; rm -rf mcr/meta_b; }
echo "===== baseline round 6c (HostNewsHonoured) $(date -Is)" >> mcr/baseline-runs.log
b _host; b ""; b _timers
echo "===== round 6c: host-event guards incl. restricting rewrites $(date -Is)" >> mcr/guard-mutants.log
MUT_TIMEOUT=900 python3 mcr/guard_mutants.py G73 G74 G75 G76 G77 G78 G79 G80 >> mcr/guard-mutants.log 2>&1
ONLY_LINES=mcr/changed-lines.r6b.txt MUT_TIMEOUT=900 python3 mcr/rx_full.py mcr/rx-full.r6b.log
echo rx-done >> mcr/rx-full.r6b.log
for c in _auth1 _oracle _cachefull _crefuse _mix; do b $c 3600; done
echo round6c-done >> mcr/baseline-runs.log
