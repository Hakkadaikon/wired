#!/bin/sh
# Round 6: B5a (host 30313 open / ended beyond now + skew is ignored; OpenInRange, HostEndValid upper bound),
# B5b (_timers with the real order VerifyTO 1 < Grace 2 < Alone 3 < Life 4).
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
b() { s=$(date +%s); timeout ${2:-3600} tlc -workers 1 -metadir mcr/meta_b -config MoqtChatRooms$1.cfg MoqtChatRooms.tla > mcr/tlc$1.log 2>&1; echo "cfg$1 rc=$? $(( $(date +%s)-s ))s $(grep -E 'distinct states found, 0 states left' mcr/tlc$1.log | tail -1) $(grep -E 'violated|^Error' mcr/tlc$1.log | head -2)" >> mcr/baseline-runs.log; rm -rf mcr/meta_b; }
echo "===== baseline round 6 $(date -Is)" >> mcr/baseline-runs.log
b _timers 900
b ""
b _host
echo "===== round 6: B5a guards and the host-event guards on the changed lines $(date -Is)" >> mcr/guard-mutants.log
MUT_TIMEOUT=900 python3 mcr/guard_mutants.py G73 G74 G24 G35 G39 G44 >> mcr/guard-mutants.log 2>&1
echo "===== round 6: due-timer guards re-run on _timers (real order) $(date -Is)" >> mcr/guard-mutants.log
MUT_CFG=_timers MUT_TIMEOUT=900 python3 mcr/guard_mutants.py G43 G45 G46 G47 G48 >> mcr/guard-mutants.log 2>&1
sh mcr/reach6.sh > mcr/reach-summary.round6.txt 2>&1
echo round6-reach-done >> mcr/reach-summary.round6.txt
for c in _auth1 _oracle _cachefull _crefuse _mix; do b $c 3600; done
echo round6-done >> mcr/baseline-runs.log
