#!/bin/sh
# Second targeted rerun: the gid/gage (and Replace why) reset survivors whose action never fires on main after
# a room has ended: joins/claims on _wide, token steps and Second on _cachefull, Replace on _auth3,
# HostOpenSeen on _host. _auth3 is baselined first.
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
{ echo "===== baseline coverage-only _auth3 $(date -Is)"
  c=_auth3; s=$(date +%s); timeout 7200 tlc -workers 1 -metadir mcr/meta_b -config MoqtChatRooms$c.cfg MoqtChatRooms.tla > mcr/tlc$c.log 2>&1; echo "cfg$c rc=$? $(( $(date +%s)-s ))s $(grep -E 'distinct states found, 0 states left' mcr/tlc$c.log | tail -1) $(grep -E 'violated|^Error' mcr/tlc$c.log | head -2)"; rm -rf mcr/meta_b; } >> mcr/baseline-runs.log
echo "===== round 4 targeted rewrite reruns 2 (table resets where the action follows an end) $(date -Is)" >> mcr/rx-rewrites.r4f.log
for g in _host _cachefull _auth3 _wide; do
  RESET_NCFG=1 RW_JOBS=1 MUT_TIMEOUT=3000 ONLY=mcr/rx-target2$g.only python3 mcr/rewrite_unverified.py mcr/rx-unverified-labels.r4f.txt MoqtChatRooms$g.cfg 2>&1 | grep --line-buffered -v '^MANUAL' >> mcr/rx-rewrites.r4f.log
done
echo rw-target2-done >> mcr/rx-rewrites.r4f.log
