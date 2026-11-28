#!/bin/sh
# mkcfg.sh <file> <sessions> <tokids> <tsmax> <expiry> <maxmembers> <cachecap> <maxrooms> [extra line]
cat > $1 <<CFG
\\* Sessions are one-shot, so every run ends in a terminal state (all sessions gone, all slots free):
\\* that end is intended, so deadlock checking is off.
CONSTANTS
  Sessions = $2
  MaxRooms = $8
  MaxMembers = $6
  CacheCap = $7
  Life = 2
  Alone = 1
  Grace = 1
  VerifyTO = 1
  TokIds = $3
  TsMax = $4
  Expiry = $5
  Skew = 1
  $9
SYMMETRY SessionSym
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANTS TypeOK RoomIdsUnique MembersCap MemberConsistent FreedOnce EndedStaysEnding ClaimsConsistent VerifyingOnlyCreator VerifyingHasRequest LiveCreatorVerified HostQueryIsCreator AuthRoomTokens TokenOnce CacheVerified CacheHoldsVerified OnePerHostAndDomain TimerShape HostEndValid ClosingHasReason MembersHostMatch VerifyClock ActiveHasNoReason
PROPERTIES NoJoinIntoEnding EndJustified EndReasonStable CloseJustified RefusalJustified SessionsOneShot RefusalSpendsNothing TimersMonotone ClocksTickTogether ClocksMonotone FreshMonotone TimeWaitsForDueEnds
CFG
