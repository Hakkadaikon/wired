#!/bin/sh
# Round 4 final: GoneTableFrame added (the recently-ended table changes only on an end or a tick), so
# every cfg is re-baselined; then the rewrite survivors whose action never fired in the cfg that judged
# them are re-run where it does (rx-target*.only): Replace on _auth/_auth1, born/fresh resets in token
# steps on _cachefull/_crefuse, stok/why/sreason resets in Second/HostOpenSeen on _mix, ClaimTaken why on
# _wide, every gid/gage reset on main (then _gone3 when main passes).
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
{ echo "===== baseline round 4 final R1-R10 + GoneTableFrame $(date -Is)"
  for c in _auth _auth1 _full _slots _replay "" _limit _host _gone3 _gone _oracle _cachefull _crefuse _mix _wide _live _ring; do s=$(date +%s); timeout 7200 tlc -workers 1 -metadir mcr/meta_b -config MoqtChatRooms$c.cfg MoqtChatRooms.tla > mcr/tlc$c.log 2>&1; echo "cfg$c rc=$? $(( $(date +%s)-s ))s $(grep -E 'distinct states found, 0 states left' mcr/tlc$c.log | tail -1) $(grep -E 'violated|^Error' mcr/tlc$c.log | head -2)"; rm -rf mcr/meta_b; done; } >> mcr/baseline-runs.log
echo "===== round 4 targeted rewrite reruns (action exercised; GoneTableFrame in force) $(date -Is)" >> mcr/rx-rewrites.r4f.log
for g in _auth _auth1 _cachefull _crefuse _mix _main _wide; do
  c=$g; [ "$g" = _main ] && c=""
  RESET_NCFG=1 RW_JOBS=1 MUT_TIMEOUT=2400 ONLY=mcr/rx-target$g.only python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.r4f.txt MoqtChatRooms$c.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> mcr/rx-rewrites.r4f.log
done
echo rw-target-done >> mcr/rx-rewrites.r4f.log
