#!/bin/sh
# Round 6 (N7): leads-to antecedents reached under the _live constants (the cfg the liveness properties run on).
cd "$(dirname "$0")/.." || exit 1
cp mcr/MCMoqtChatRooms.src.tla MCMoqtChatRooms.tla
LOG=MoqtChatRooms.reach.log
prop() {
  case $1 in
    NotP06) echo "HostEndValid / EndJustified host";; NotP22) echo "HostEndValid with an open seen";;
    NotP31) echo "HostEndValid bornG half (re-created room)";; NotP33) echo "HostEndValid openMax half / OpenInRange";;
    NotP46) echo "an open within now + Skew is recorded ahead of now (OpenInRange boundary)";;
    NotP58) echo "distinct timers: empty grace mid-count";;
    NotP59) echo "HostEndValid upper bound: an ended dated exactly now + Skew (> now) ends the room";;
    NotP60) echo "real timer order: the verify timeout ends a room before alone is due";;
    NotP61) echo "real timer order: alone ends a room before the lifetime";;
    NotP09) echo "TimerShape / AloneEnds / TimeWaitsForDueEnds alone";; NotP10) echo "TimerShape / EmptyEnds / TimeWaitsForDueEnds empty";;
    NotP11) echo "LifeEnds / TimeWaitsForDueEnds life";; NotP12) echo "EndedMembersClosed";; NotP13) echo "EndingFreed";;
    NotP07) echo "ClosingHasReason / CloseJustified / ClosingGone";; NotP51) echo "GoneExpires";;
    NotP34) echo "VerifyingHasRequest / VerifyClock / VerifyResolves";; NotP57) echo "PendDrains";;
    NotP28) echo "TimeAdvances alone k=0";; NotP29) echo "TimeAdvances empty k=0";; NotP35) echo "TimeAdvances age k=1";;
  esac
}
run() {
  sed -e '/^INVARIANTS /d' -e '/^PROPERT/d' -e '/^SYMMETRY /d' MoqtChatRooms$2.cfg > MCMoqtChatRooms.cfg
  echo "INVARIANT $1" >> MCMoqtChatRooms.cfg
  {
    echo "===== $1 (constants from MoqtChatRooms$2.cfg) $(date -Is) [round 6, _live]"
    echo "      antecedent: $(grep "^$1 ==" MCMoqtChatRooms.tla | sed "s/^$1 == ~//")"
    echo "      witnesses:  $(prop $1)"
    JAVA_TOOL_OPTIONS=-Xmx768m tlc -workers 1 -deadlock -noGenerateSpecTE -metadir mcr/meta_reach \
      -config MCMoqtChatRooms.cfg MCMoqtChatRooms.tla 2>&1 | grep -E 'violated|No error|distinct states found|^State [0-9]+:|^Error'
  } >> $LOG
  printf '%s %s: %s\n' "$1" "$2" "$(awk -v p="===== $1 " 'index($0,p)==1{f=1;next} /^=====/{f=0} f && /violated|No error/' $LOG | tail -1)"
}
echo "===== round 6 reach under _live (N7) $(date -Is)" >> $LOG
for p in NotP11 NotP09 NotP10 NotP12 NotP13 NotP07 NotP51 NotP34 NotP57 NotP28 NotP29 NotP35; do run $p _live; done
rm -rf mcr/meta_reach MCMoqtChatRooms.cfg MCMoqtChatRooms.tla
