---- MODULE MCMoqtChatRooms ----
EXTENDS MoqtChatRooms
\* Antecedent reachability: each NotPn is used alone as INVARIANT; a violation = Pn is reachable.
NotP01 == ~\E r \in Slots : rst[r] = "verifying" /\ mem[r] # {}
NotP02 == ~\E r \in Slots : rst[r] = "live"
NotP03 == ~\E r \in Slots : Occupied(r) /\ Mode(r) = "auth" /\ Cardinality(mem[r]) = 2
NotP04 == ~\E r \in Slots, i \in PIds : claim[r][i] # NoSess
NotP05 == ~\E i \in Sessions : freeN[i] = 1
NotP06 == ~\E r \in Slots : rst[r] = "ending" /\ why[r] = "host"
NotP07 == ~\E s \in Sessions : sst[s] = "closing"
NotP09 == ~\E r \in Slots : Occupied(r) /\ Cardinality(mem[r]) = 1 /\ alone[r] = Alone
NotP10 == ~\E r \in Slots : Occupied(r) /\ mem[r] = {} /\ empty[r] = Grace
NotP11 == ~\E r \in Slots : Active(r) /\ age[r] = Life
NotP12 == ~\E s \in Sessions : sst[s] = "member" /\ rst[sroom[s]] = "ending"
NotP13 == ~\E r \in Slots : rst[r] = "ending"
NotP14 == ~\E p \in pend : rst[p.slot] = "verifying" /\ rinst[p.slot] # p.inst
NotP15 == ~\E r1, r2 \in Slots : r1 # r2 /\ Active(r1) /\ Active(r2)
NotP16 == ~\E r \in Slots : Occupied(r) /\ rinst[r] \in endedI
NotP17 == ~\E t \in TokIds : t \in cache /\ ~fresh[t]
NotP18 == ~\E r \in Slots : Cardinality(mem[r]) = MaxMembers
NotP19 == ~\E r \in Slots : rst[r] = "ending" /\ why[r] = "alone"
NotP20 == ~\E r \in Slots : rst[r] = "ending" /\ why[r] = "nip05"
NotP21 == ~\E s \in Sessions : sreason[s] = "id-taken"
NotP22 == ~\E r \in Slots : Occupied(r) /\ seen[r] >= 1 /\ rst[r] = "ending" /\ why[r] = "host"
NotP23 == ~\E r \in Slots : rst[r] = "ending" /\ why[r] = "life"
NotP24 == ~\E r \in Slots : rst[r] = "ending" /\ why[r] = "empty"
NotP25 == ~\E s \in Sessions : sst[s] = "gone"
NotP26 == ~\E t \in TokIds : t \in admitted /\ fresh[t]
NotP27 == ~\E r \in Slots : Occupied(r) /\ Cardinality(mem[r]) = 1 /\ alone[r] = 0 /\ age[r] >= 1
NotP28 == ~\E r \in Slots : Active(r) /\ alone[r] = 0
NotP29 == ~\E r \in Slots : Active(r) /\ empty[r] = 0
NotP30 == ~\E s \in Sessions : sreason[s] = "nip05-unverified"
NotP31 == ~\E r \in Slots : Occupied(r) /\ bornG[r] >= 1
NotP32 == ~((\A r \in Slots : Occupied(r)) /\ \E s \in Sessions : sreq[s].k = "slots")
NotP33 == ~\E r \in Slots : Active(r) /\ openMax[r] >= 1
NotP34 == ~\E r \in Slots : rst[r] = "verifying"
NotP35 == ~\E r \in Slots : Active(r) /\ age[r] = 1
NotP36 == ~\E s \in Sessions : sreason[s] = "replaced"
NotP37 == ~\E s \in Sessions : sreq[s].k = "forged"
NotP38 == ~\E s \in Sessions : sreq[s].k = "expired"
NotP39 == ~\E s \in Sessions : sreq[s].k = "replay"
NotP40 == ~\E s \in Sessions : sreq[s].k = "busy"
NotP41 == ~\E s \in Sessions : sreq[s].k = "create-host"
NotP42 == ~\E s \in Sessions : sreq[s].k = "nosuch"
NotP43 == ~\E s \in Sessions : sreq[s].k = "host"
NotP44 == ~\E s \in Sessions : sreq[s].k = "auth"
NotP45 == ~\E s \in Sessions : sreq[s].k = "full"
NotP46 == ~\E r \in Slots : Active(r) /\ seen[r] >= 1 /\ seen[r] < 2 /\ epoch = 0
NotP47 == ~\E s \in Sessions : sreq[s].k = "gone"
NotP48 == evicted = {}
NotP49 == ~\E r \in Slots : Active(r) /\ lastEnd[RoomId(r)] = Gone
NotP50 == ~\E r \in Slots, s \in Sessions : Active(r) /\ rtok[r] = "tA1" /\ stok[s] = "tXA" /\ lastEnd["A"] = Off
NotP51 == ~\E q \in RoomIds : Recently(q)
NotP52 == ~\E j \in GSlots : gid[j] # NoRoom /\ gage[j] = 1 /\ ~\E r \in Slots : Occupied(r)
NotP53 == ~\E r \in Slots, s \in Sessions : rst[r] = "ending" /\ why[r] = "nip05" /\ stok[s] = "tXA"
NotP54 == ~\E r \in Slots : rst[r] = "ending" /\ why[r] = "host" /\ lastEnd[RoomId(r)] = Off
NotP55 == ~\E s \in Sessions : sreq[s].k = "gone" /\ sreq[s].t = NoTok
NotP56 == ~\E r \in Slots : Active(r) /\ age[r] = Life /\ Cardinality(mem[r]) >= 2
NotP57 == pend = {}
NotP58 == ~\E r \in Slots : Active(r) /\ empty[r] = 1 /\ age[r] < Life
NotP59 == ~\E r \in Slots : rst[r] = "ending" /\ why[r] = "host" /\ hend[r] = epoch + Skew /\ hend[r] > epoch
NotP60 == ~\E r \in Slots : rst[r] = "ending" /\ why[r] = "nip05" /\ age[r] < Alone
NotP61 == ~\E r \in Slots : rst[r] = "ending" /\ why[r] = "alone" /\ age[r] < Life
====
