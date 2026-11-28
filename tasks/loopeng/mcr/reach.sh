#!/bin/sh
# Antecedent reachability: run each NotPnn of MCMoqtChatRooms.tla alone as the
# INVARIANT on the cfg that can reach it; append TLC's output to the reach log.
# A violation = the antecedent Pnn (the formula after ~ in the header) is reachable.
cd "$(dirname "$0")/.." || exit 1
cp mcr/MCMoqtChatRooms.src.tla MCMoqtChatRooms.tla
LOG=MoqtChatRooms.reach.log
prop() { # which property's antecedent / guard each Pnn witnesses
  case $1 in
    NotP01) echo "VerifyingOnlyCreator";; NotP02) echo "LiveCreatorVerified";; NotP03) echo "AuthRoomTokens";;
    NotP04) echo "ClaimsConsistent";; NotP05) echo "FreedOnce";; NotP06) echo "HostEndValid / EndJustified host";;
    NotP07) echo "ClosingHasReason / CloseJustified / ClosingGone";; NotP09) echo "TimerShape / AloneEnds / TimeWaitsForDueEnds alone";;
    NotP10) echo "TimerShape / EmptyEnds / TimeWaitsForDueEnds empty";; NotP11) echo "LifeEnds / TimeWaitsForDueEnds life";;
    NotP12) echo "EndedMembersClosed";; NotP13) echo "EndingFreed";; NotP14) echo "VerdictIgnored (late verdict vs re-created room)";;
    NotP15) echo "OnePerHostAndDomain";; NotP16) echo "EndedStaysEnding";; NotP17) echo "Evict guard";; NotP18) echo "MembersCap at the cap";;
    NotP19) echo "EndJustified alone";; NotP20) echo "EndJustified nip05";; NotP21) echo "CloseJustified id-taken";;
    NotP22) echo "HostEndValid with an open seen";; NotP23) echo "EndJustified life";; NotP24) echo "EndJustified empty";;
    NotP25) echo "SessionsOneShot";; NotP26) echo "CacheHoldsVerified";; NotP27) echo "TimersMonotone (restart after membership change)";;
    NotP28) echo "TimeAdvances alone k=0";; NotP29) echo "TimeAdvances empty k=0";; NotP30) echo "CloseJustified nip05-unverified";;
    NotP31) echo "HostEndValid bornG half (re-created room)";; NotP32) echo "S-002 no free slot (CreateRefused, kind slots)";;
    NotP33) echo "HostEndValid openMax half";; NotP34) echo "VerifyingHasRequest / VerifyClock / VerifyResolves";;
    NotP35) echo "TimeAdvances age k=1";; NotP36) echo "CloseJustified replaced (Replace)";;
    NotP37) echo "RefusalJustified forged";; NotP38) echo "RefusalJustified expired";; NotP39) echo "RefusalJustified replay";;
    NotP40) echo "RefusalJustified busy";; NotP41) echo "RefusalJustified create-host";; NotP42) echo "RefusalJustified nosuch";;
    NotP43) echo "RefusalJustified host";; NotP44) echo "RefusalJustified auth";; NotP45) echo "RefusalJustified full";;
    NotP46) echo "open created_at clamped to now + Skew";;
    NotP47) echo "RefusalJustified gone (room-ended) / S-055";; NotP48) echo "S-056 eviction of a young entry (RingEvictsOnlyWhenFull, weak NoEarlyRecreate)";;
    NotP49) echo "NoEarlyRecreate (an id re-created after its block expired)";;
    NotP50) echo "S-055 NIP-05 exemption: A re-created at once after pX's A failed NIP-05";;
    NotP51) echo "GoneExpires";; NotP52) echo "Tick runs on the table alone (no room open)";;
    NotP53) echo "GoneRecorded nip05 branch";;
    NotP54) echo "GoneRecorded: a verifying room ended by its host leaves no entry";;
    NotP55) echo "RefusalJustified gone for a join without a token";;
    NotP56) echo "TimeWaitsForDueEnds: lifetime due with two members (no own timer can move)";;
    NotP57) echo "PendDrains under the clock and expiry (_live2)";; NotP58) echo "distinct timers: empty grace mid-count";;
  esac
}
run() { # run <NotP> <cfg-suffix>
  sed -e '/^INVARIANTS /d' -e '/^PROPERT/d' -e '/^SYMMETRY /d' MoqtChatRooms$2.cfg > MCMoqtChatRooms.cfg
  echo "INVARIANT $1" >> MCMoqtChatRooms.cfg
  {
    echo "===== $1 (constants from MoqtChatRooms$2.cfg) $(date -Is)"
    echo "      antecedent: $(grep "^$1 ==" MCMoqtChatRooms.tla | sed "s/^$1 == ~//")"
    echo "      witnesses:  $(prop $1)"
    JAVA_TOOL_OPTIONS=-Xmx768m tlc -workers 1 -deadlock -noGenerateSpecTE -metadir mcr/meta_reach \
      -config MCMoqtChatRooms.cfg MCMoqtChatRooms.tla 2>&1 | grep -E 'violated|No error|distinct states found|^State [0-9]+:|^Error'
  } >> $LOG
  printf '%s %s: %s\n' "$1" "$2" "$(awk -v p="===== $1 " 'index($0,p)==1{f=1;next} /^=====/{f=0} f && /violated|No error/' $LOG | tail -1)"
}
for p in 01 02 04 05 07 09 10 11 12 13 14 15 16 18 19 20 21 23 24 25 26 27 28 29 30 34 35 37 41 42 43; do run NotP$p ""; done
run NotP03 _auth
run NotP06 _host
run NotP22 _host
run NotP31 _host
run NotP33 _host
run NotP17 _replay
run NotP32 _slots
run NotP36 _auth
run NotP44 _auth
run NotP38 _replay
run NotP39 _replay
run NotP40 _replay
run NotP45 _full
run NotP46 _host
for p in NotP47 NotP49 NotP50 NotP52 NotP53 NotP54 NotP55; do run $p _gone; done
run NotP48 _ring
run NotP51 _live
run NotP56 ""
run NotP57 _live2
run NotP58 _timers
rm -rf mcr/meta_reach MCMoqtChatRooms.cfg MCMoqtChatRooms.tla
