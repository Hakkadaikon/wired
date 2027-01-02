------------------------------ MODULE RtcPeer ------------------------------
(* Lifecycle of ONE server-side WebRTC peer slot (src/app/webrtc/peer/):
   offer -> ICE-lite check -> selected address -> DTLS -> SRTP keys -> media/SCTP
   -> consent expiry / close / reuse by the next generation.

   Network: every datagram that could ever have been sent stays deliverable, in
   any order and any number of times, from both honest addresses. Not delivering
   it is loss. `fresh` = the receiver has not seen it: a STUN transaction id not in
   the recent-id ring; a DTLS/SRTP record that passes its replay window.
   Attacker, always: garbage of every class and plaintext DTLS (ClientHello, alert)
   from any spoofed address; copies of authenticated STUN requests from any
   address, also ahead of the original (fresh, because the HMAC does not cover the
   source address); repeats of DTLS/SRTP records already received.
   Steal = TRUE adds an off-path client with valid credentials (or a diverter of
   records): fresh, authentic DTLS/SRTP records and STUN answers with any spoofed
   source. It reads what is sent to a1 and a2, never what is sent to x.
   Relay = TRUE also lets it read what is sent to x. Then x has proved that it
   receives and is no victim: RtcPeer_relay.cfg must violate NoVictim.

   Path rule: the first nomination selects at once, and its address is asked all
   the same: until it answers it counts as unproven (RFC 9147 5.1: what is sent
   there stays limited; the limit itself is not modelled). Every later one only proposes
   its address: the server probes it with a STUN request of its own and follows on
   the success answer to that transaction from that address. While up, a check
   without USE-CANDIDATE proposes too (Firefox nominates only once), but only after
   the selected address was quiet for QTO, and never over a running probe.

   Sources: RFC 7675 5.1/5.2, RFC 8445 7.3/8.2/9/12.1.1, RFC 8839 4.4.2.1,
   RFC 8842 5.5, RFC 9147 4.5.2/5.8/5.11, RFC 8827 6.5, tasks/webrtc-plan.md. *)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS MaxGen,    \* generations of the slot (offers accepted as a new peer)
          MaxCred,   \* local ICE credentials handed out (offers + ICE restarts)
          CTO,       \* consent limit in ticks (30 s)
          LTO,       \* limit in ticks without anything from the client that cannot be repeated (120 s)
          STO,       \* setup limit in ticks
          PTO,       \* limit in ticks for the answer to a probe
          QTO,       \* ticks without anything authentic from the selected address (2 s)
          NomOnce,   \* liveness: the client nominates only its first address
          MaxProbe,  \* STUN transactions the server can start
          Steal, Relay, \* see above
          Attack,    \* attacker and stale datagrams of other generations exist
          Calm,      \* liveness: nobody closes, replaces or shuts down
          Prompt,    \* liveness: time never outruns a delivery that is due
          Silent,    \* liveness: the client never sends a check (never connects)
          Log        \* FALSE: ev/out stay constant (liveness runs)

ASSUME MaxGen \in Nat \ {0} /\ MaxCred \in Nat \ {0} /\ CTO >= 2 /\ LTO >= 2 /\ STO >= 2 /\ PTO \in 1..CTO /\ QTO \in 1..CTO /\ MaxProbe \in Nat \ {0}

None   == "none"
Honest == {"a1", "a2"}
Addr   == Honest \cup {"x"}
Gens   == 1..MaxGen
Who    == Gens \cup {0}          \* certificate identity; 0 = the attacker
NoHs   == -1
Probes == 1..MaxProbe

VARIABLES
  \* the slot (what the C struct holds)
  phase, gen, cred, sel, pend, cage, page, ptx, pnom, quiet, sage, hs, key, stop,
  proven,   \* the selected address answered a question of ours
  there,    \* up: ticks since a new DTLS/SRTP record or an answer to a question of ours
  \* the other end and the wire
  acc,      \* the owner of the current handshake has accepted our flight
  sfNet, finNet, \* address our last handshake flight / final flight travels to
  prNet,    \* our probe is on its way (tracked in the liveness runs only)
  cup,      \* the client of the current generation is up
  loc,      \* where the honest client is (used by the liveness runs)
  sent,     \* address each probe transaction was sent to
  \* ghosts: truth the guards are checked against
  seen,     \* ticks since the last fresh authenticated check from an address
  chkc,     \* credential of the last fresh authenticated check from an address
  lapsed,   \* consent of the selected address ran out in this generation
  vid,      \* certificate identity that completed the handshake in use, or NoHs
  nOpen, nClose, \* callbacks reported per generation
  \* the last step, read by the properties only (excluded by VIEW)
  ev, out

slot  == <<phase, gen, cred, sel, pend, cage, page, ptx, pnom, quiet, sage, hs, key, stop, proven, there>>
env   == <<acc, sfNet, finNet, prNet, cup, loc, sent>>
ghost == <<seen, chkc, lapsed, vid, nOpen, nClose>>
core  == <<slot, env, ghost>>
vars  == <<core, ev, out>>
CoreView == core

NoEv == [k |-> "init", a |-> None, c |-> 0, g |-> 0, auth |-> TRUE, fresh |-> TRUE, nom |-> FALSE, n |-> 0]
\* n flips on every step so that no step is a stutter of <<ev>>
Step(k, a, c, g, auth, fresh, nom, o) ==
  IF Log
  THEN /\ ev' = [k |-> k, a |-> a, c |-> c, g |-> g, auth |-> auth, fresh |-> fresh, nom |-> nom, n |-> 1 - ev.n]
       /\ out' = o
  ELSE UNCHANGED <<ev, out>>
Local(k, g, o) == Step(k, None, 0, g, TRUE, TRUE, FALSE, o)

D(k, to, g) == [k |-> k, to |-> to, g |-> g]
App == "app"

\* checks can be repeated by whoever reads them, so they alone do not keep a peer
SilentOver  == phase = "up" /\ there >= LTO
ConsentOver == (sel # None /\ cage >= CTO) \/ SilentOver
SetupOver   == phase \in {"ice", "dtls"} /\ sage >= STO
\* every entry point runs the expiry first; nothing is processed in an expired slot
Live == phase # "free" /\ ~ConsentOver /\ ~SetupOver

Inc(n, cap) == IF n >= cap THEN cap ELSE n + 1

Init ==
  /\ phase = "free" /\ gen = 0 /\ cred = 0 /\ sel = None /\ pend = None
  /\ cage = 0 /\ page = 0 /\ ptx = 0 /\ pnom = FALSE /\ quiet = 0 /\ sage = 0 /\ hs = NoHs /\ key = 0 /\ stop = FALSE /\ proven = FALSE /\ there = 0
  /\ acc = FALSE /\ sfNet = None /\ finNet = None /\ cup = FALSE /\ loc = "a1"
  /\ prNet = FALSE /\ sent = [i \in Probes |-> None]
  /\ seen = [a \in Addr |-> CTO] /\ chkc = [a \in Addr |-> 0]
  /\ lapsed = FALSE /\ vid = NoHs
  /\ nOpen = [g \in Gens |-> 0] /\ nClose = [g \in Gens |-> 0]
  /\ ev = NoEv /\ out = {}

-----------------------------------------------------------------------------
(* Closing. One step: close_notify when DTLS is up and consent holds, on_close,
   keys wiped, slot free. *)

Bye == IF phase = "up" /\ ~ConsentOver THEN {D("cn", sel, gen)} ELSE {}

Wipe ==
  /\ sel' = None /\ pend' = None /\ cage' = 0 /\ page' = 0 /\ ptx' = 0 /\ pnom' = FALSE /\ quiet' = 0 /\ sage' = 0
  /\ hs' = NoHs /\ key' = 0 /\ proven' = FALSE /\ there' = 0
  /\ acc' = FALSE /\ sfNet' = None /\ finNet' = None /\ prNet' = FALSE /\ cup' = FALSE
  /\ vid' = NoHs /\ lapsed' = FALSE
  /\ seen' = [a \in Addr |-> CTO] /\ chkc' = [a \in Addr |-> 0]

Close ==
  /\ phase' = "free"
  /\ Wipe
  /\ nClose' = [nClose EXCEPT ![gen] = @ + 1]
  /\ UNCHANGED <<gen, cred, nOpen, loc, sent>>

Sweep ==
  /\ ConsentOver \/ SetupOver
  /\ Close
  /\ UNCHANGED stop
  /\ Local("sweep", gen, Bye)

AppClose(h) ==
  /\ ~Calm /\ gen > 0
  /\ IF phase # "free" /\ h = gen
     THEN Close /\ UNCHANGED stop /\ Local("aclose", h, Bye)
     ELSE UNCHANGED core /\ Local("aclose", h, {})

Shutdown ==
  /\ ~Calm /\ ~stop
  /\ stop' = TRUE
  /\ IF phase # "free" THEN Close /\ Local("stop", gen, Bye)
     ELSE UNCHANGED <<phase, gen, cred, sel, pend, cage, page, ptx, pnom, quiet, sage, hs, key, proven, there, env, ghost>> /\ Local("stop", gen, {})

-----------------------------------------------------------------------------
(* Signalling *)

Claim ==
  /\ gen < MaxGen /\ cred < MaxCred
  /\ phase' = "ice" /\ gen' = gen + 1 /\ cred' = cred + 1
  /\ Wipe /\ loc' = "a1"
  /\ UNCHANGED <<stop, nOpen, sent>>

Offer ==
  /\ phase = "free"
  /\ ~stop
  /\ Claim /\ UNCHANGED nClose
  /\ Local("offer", gen + 1, {})

\* the same participant offers again (page reload, or a changed fingerprint)
Replace ==
  /\ ~Calm /\ phase # "free" /\ ~stop
  /\ Claim
  /\ nClose' = [nClose EXCEPT ![gen] = @ + 1]
  /\ Local("replace", gen + 1, Bye)

\* same fingerprint, new ufrag/pwd: DTLS, keys, selected address and timers stay
Restart ==
  /\ Live /\ cred < MaxCred
  /\ cred' = cred + 1
  /\ pend' = None /\ page' = 0 /\ ptx' = 0 /\ pnom' = FALSE
  /\ UNCHANGED <<phase, gen, sel, cage, quiet, sage, hs, key, stop, proven, there, env, ghost>>
  /\ Local("restart", gen, {})

-----------------------------------------------------------------------------
(* STUN *)

Used == Cardinality({i \in Probes : sent[i] # None})

\* the first address; `ask` = FALSE: no random numbers, or no transaction left here
Select(a) ==
  /\ sel' = a /\ cage' = 0
  /\ phase' = IF phase = "ice" THEN "dtls" ELSE phase
  /\ quiet' = quiet
  /\ \E ask \in BOOLEAN :
       /\ ask => Used < MaxProbe
       /\ (~Attack /\ Used < MaxProbe) => ask
       /\ page' = 0
       /\ pend' = IF ask THEN a ELSE None
       /\ ptx' = IF ask THEN Used + 1 ELSE 0
       /\ pnom' = ask
       /\ sent' = IF ask THEN [sent EXCEPT ![Used + 1] = a] ELSE sent
       /\ prNet' = (ask /\ ~Attack)

ProbeOn == pend # None /\ page < PTO

\* a new transaction id per proposal; naming the pending address again keeps the
\* transaction, or answers slower than the client's check interval would never count
Propose(a, nom) ==
  IF a = pend /\ ProbeOn
  THEN /\ pnom' = (pnom \/ nom)
       /\ UNCHANGED <<phase, sel, cage, pend, page, ptx, quiet, sent, prNet>>
  ELSE /\ Used < MaxProbe
       /\ pend' = a /\ page' = 0 /\ ptx' = Used + 1 /\ pnom' = nom
       /\ sent' = [sent EXCEPT ![Used + 1] = a]
       /\ prNet' = ~Attack
       /\ UNCHANGED <<phase, sel, cage, quiet>>

\* a check without USE-CANDIDATE from another address
\* (the question to the selected address itself gives way)
MayProbe == phase = "up" /\ quiet >= QTO /\ (~ProbeOn \/ pend = sel)

\* something fresh and authentic came from a. From the selected address it ends the
\* silence, and with it a proposal that only the silence justified (or `all`)
Heard(a, all) ==
  LET off == a = sel /\ pend # sel /\ (all \/ ~pnom) IN
  /\ quiet' = IF a = sel THEN 0 ELSE quiet
  /\ pend' = IF off THEN None ELSE pend
  /\ page' = IF off THEN 0 ELSE page
  /\ ptx' = IF off THEN 0 ELSE ptx
  /\ pnom' = IF off THEN FALSE ELSE pnom

\* a check from the selected address: consent, and a nomination of it ends a proposal
Refresh(nom) ==
  /\ cage' = 0
  /\ Heard(sel, nom)
  /\ UNCHANGED <<phase, sel, sent, prNet>>

\* no or wrong MESSAGE-INTEGRITY, unknown or retired ufrag
StunBad(a) ==
  /\ Attack
  /\ UNCHANGED core
  /\ \E o \in {{}, {D("err", a, gen)}} : Step("stun", a, 0, 0, FALSE, TRUE, TRUE, o)

StunOld(a, c, nom) ==
  /\ Attack /\ c < cred
  /\ UNCHANGED core
  /\ Step("stun", a, c, 0, FALSE, TRUE, nom, {D("err", a, gen)})

\* a repeated transaction id: a lost answer is sent again, nothing else happens
StunReplay(a, nom) ==
  /\ Attack /\ Live
  /\ \E b \in Addr : seen[b] < CTO
  /\ UNCHANGED core
  /\ Step("stun", a, cred, gen, TRUE, FALSE, nom, {D("ok", a, gen)})

StunCheck(a, nom) ==
  /\ ~Silent
  /\ Live
  /\ Attack \/ (a = loc /\ nom = (~NomOnce \/ a = "a1"))
  /\ seen' = [seen EXCEPT ![a] = 0]
  /\ chkc' = [chkc EXCEPT ![a] = cred]
  /\ IF a = sel THEN Refresh(nom)
     ELSE IF nom THEN (IF sel # None THEN Propose(a, TRUE) ELSE Select(a))
     ELSE IF MayProbe THEN Propose(a, FALSE)
     ELSE UNCHANGED <<phase, sel, cage, pend, page, ptx, pnom, quiet, sent, prNet>>
  /\ UNCHANGED <<gen, cred, sage, hs, key, stop, proven, there, acc, sfNet, finNet, cup, loc, lapsed, vid, nOpen, nClose>>
  /\ Step("stun", a, cred, gen, TRUE, TRUE, nom,
          {D("ok", a, gen)} \cup (IF ptx' # ptx /\ ptx' # 0 THEN {D("probe", a, gen)} ELSE {}))

(* The probe: a Binding request of the server to the pending address *)

Reprobe ==
  /\ Live /\ ProbeOn
  /\ prNet' = ~Attack
  /\ UNCHANGED <<slot, acc, sfNet, finNet, cup, loc, sent, ghost>>
  /\ Local("reprobe", gen, {D("probe", pend, gen)})

ProbeExpire ==
  /\ Live /\ pend # None /\ page >= PTO
  /\ pend' = None /\ page' = 0 /\ ptx' = 0 /\ pnom' = FALSE
  /\ UNCHANGED <<phase, gen, cred, sel, cage, quiet, sage, hs, key, stop, proven, there, env, ghost>>
  /\ Local("probeexpire", gen, {})

Follow(a) ==
  /\ sel' = a /\ cage' = 0 /\ pend' = None /\ page' = 0 /\ ptx' = 0 /\ pnom' = FALSE /\ quiet' = 0 /\ proven' = TRUE /\ there' = 0
  /\ seen' = [seen EXCEPT ![a] = 0]

Drop ==
  /\ pend' = None /\ page' = 0 /\ ptx' = 0 /\ pnom' = FALSE
  /\ UNCHANGED <<sel, cage, quiet, seen, proven, there>>

\* an answer to transaction i with a valid MESSAGE-INTEGRITY. Only who received the
\* request can make it; its source is whatever the sender writes.
Answer(i, a, good) ==
  /\ sent[i] # None /\ (Relay \/ sent[i] \in Honest)
  /\ Attack \/ (prNet /\ a = loc /\ sent[i] = loc /\ good)
  /\ IF Live /\ ProbeOn /\ i = ptx /\ a = pend
     THEN /\ (IF good THEN Follow(a) ELSE Drop)
          /\ prNet' = FALSE
          /\ UNCHANGED <<phase, gen, cred, sage, hs, key, stop, acc, sfNet, finNet, cup, loc, sent, chkc, lapsed, vid, nOpen, nClose>>
     ELSE UNCHANGED core
  /\ Step(IF good THEN "answer" ELSE "answererr", a, i, gen, TRUE, TRUE, FALSE, {})

\* guessed transaction id, or no valid MESSAGE-INTEGRITY
AnswerBad(a) ==
  /\ Attack
  /\ UNCHANGED core
  /\ Step("answerbad", a, 0, 0, FALSE, TRUE, FALSE, {})

-----------------------------------------------------------------------------
(* DTLS handshake. hs = whose ClientHello the running handshake answers. *)

\* ClientHello of w (plaintext, so anybody can send anybody's). A different hello
\* restarts the unfinished handshake, or a forged or stale one would lock the
\* client out; the same hello makes the server send its flight again.
Hello(w, a) ==
  /\ w \in Gens => w <= gen
  /\ \/ Attack
     \/ w = gen /\ a = loc /\ ~Silent
     \/ w = 0 /\ hs # gen   \* liveness runs: a forged hello before the client's own
  /\ IF Live /\ phase = "dtls" /\ a = sel
     THEN /\ hs' = w
          /\ acc' = IF w = hs THEN acc ELSE FALSE
          /\ sfNet' = sel
          /\ UNCHANGED <<phase, gen, cred, sel, pend, cage, page, ptx, pnom, quiet, sage, key, stop, proven, there, finNet, prNet, cup, loc, sent, ghost>>
          /\ Step("hello", a, 0, w, FALSE, TRUE, FALSE, {D("sf", sel, gen)})
     ELSE /\ UNCHANGED core
          /\ Step("hello", a, 0, w, FALSE, TRUE, FALSE, {})

\* retransmission timer
Resend ==
  /\ Live /\ hs # NoHs
  /\ sfNet' = sel
  /\ UNCHANGED <<slot, acc, finNet, prNet, cup, loc, sent, ghost>>
  /\ Local("resend", gen, {D("sf", sel, gen)})

Lose ==
  /\ sfNet # None \/ finNet # None \/ prNet
  /\ sfNet' = None /\ finNet' = None /\ prNet' = FALSE
  /\ UNCHANGED <<slot, acc, cup, loc, sent, ghost>>
  /\ Local("lose", gen, {})

PeerGetsFlight ==
  /\ sfNet # None /\ hs # NoHs
  /\ IF Attack THEN Relay \/ sfNet \in Honest ELSE sfNet = loc
  /\ acc' = TRUE /\ sfNet' = None
  /\ UNCHANGED <<slot, finNet, prNet, cup, loc, sent, ghost>>
  /\ Local("peerflight", gen, {})

ClientUp ==
  /\ finNet # None
  /\ Attack \/ finNet = loc
  /\ cup' = TRUE /\ finNet' = None
  /\ UNCHANGED <<slot, acc, sfNet, prNet, loc, sent, ghost>>
  /\ Local("clientup", gen, {})

\* the handshake ends without a verified client: start over and wait for a new
\* ClientHello; only the setup timeout ends the slot
Rearm(k, a) ==
  /\ hs' = NoHs /\ acc' = FALSE /\ sfNet' = None
  /\ UNCHANGED <<phase, gen, cred, sel, pend, cage, page, ptx, pnom, quiet, sage, key, stop, proven, there, finNet, prNet, cup, loc, sent, ghost>>
  /\ Step(k, a, 0, hs, TRUE, TRUE, FALSE, {})

GoUp(a) ==
  /\ phase' = "up" /\ key' = gen /\ hs' = NoHs /\ sage' = 0
  /\ vid' = hs
  /\ acc' = FALSE /\ sfNet' = None /\ finNet' = sel
  /\ quiet' = 0 /\ there' = 0 /\ nOpen' = [nOpen EXCEPT ![gen] = @ + 1]
  /\ UNCHANGED <<gen, cred, sel, pend, cage, page, ptx, pnom, stop, proven, prNet, cup, loc, sent, seen, chkc, lapsed, nClose>>
  /\ Step("fin", a, 0, hs, TRUE, TRUE, FALSE, {D("fin", sel, gen)})

\* Certificate, CertificateVerify, Finished of the handshake in progress
Finished(a) ==
  /\ Live /\ phase = "dtls" /\ acc
  /\ Steal \/ a \in Honest
  /\ Attack \/ a = loc
  /\ a = sel
  /\ IF hs = gen THEN GoUp(a) ELSE Rearm("finbad", a)

\* the client gives up inside the handshake (protected alert), or a protocol error
HsFail(a) ==
  /\ ~Calm /\ Live /\ phase = "dtls" /\ a = sel /\ hs # NoHs
  /\ Rearm("hsfail", a)

\* plaintext alert, garbage DTLS, garbage RTP, stale flights: no effect, no answer
Junk(k, a) ==
  /\ Attack
  /\ UNCHANGED core
  /\ Step(k, a, 0, 0, FALSE, TRUE, FALSE, {})

-----------------------------------------------------------------------------
(* Protected datagrams after the handshake. Generation g could make them once its
   own handshake got our flight; old ones of g < gen stay in flight for ever. *)

HasKeys(g) == nOpen[g] > 0 \/ (g = gen /\ hs = g /\ acc)

\* a pending address may already deliver; only the answer to the probe moves the path
Route(a) == a = sel \/ (a = pend /\ page < PTO)
Takes(g, a, fresh) == Live /\ phase = "up" /\ key = g /\ fresh /\ Route(a)

Source(a, fresh) ==
  /\ (fresh /\ ~Steal => a \in Honest)
  /\ Attack \/ (fresh /\ a = loc)

Media(g, a, fresh) ==
  /\ HasKeys(g) /\ Source(a, fresh)
  /\ IF Takes(g, a, fresh)
     THEN /\ Heard(a, FALSE) /\ there' = 0
          /\ UNCHANGED <<phase, gen, cred, sel, cage, sage, hs, key, stop, proven, env, ghost>>
          /\ Step("media", a, 0, g, TRUE, fresh, FALSE, {D("dlv", App, g)})
     ELSE UNCHANGED core /\ Step("media", a, 0, g, TRUE, fresh, FALSE, {})

\* our final flight was lost: the client repeats its own in a new record
FinAgain(g, a, fresh) ==
  /\ nOpen[g] > 0 /\ Source(a, fresh)
  /\ IF Takes(g, a, fresh)
     THEN /\ finNet' = sel
          /\ Heard(a, FALSE) /\ there' = 0
          /\ UNCHANGED <<phase, gen, cred, sel, cage, sage, hs, key, stop, proven, acc, sfNet, prNet, cup, loc, sent, ghost>>
          /\ Step("finagain", a, 0, g, TRUE, fresh, FALSE, {D("fin", sel, g)})
     ELSE UNCHANGED core /\ Step("finagain", a, 0, g, TRUE, fresh, FALSE, {})

\* close_notify or a protected fatal alert
PeerClose(g, a, fresh) ==
  /\ ~Calm /\ HasKeys(g) /\ Source(a, fresh)
  /\ IF Takes(g, a, fresh)
     THEN Close /\ UNCHANGED stop /\ Step("cn", a, 0, g, TRUE, fresh, FALSE, Bye)
     ELSE UNCHANGED core /\ Step("cn", a, 0, g, TRUE, fresh, FALSE, {})

\* the application sends RTP or a data channel message on handle h
AppSend(h) ==
  /\ gen > 0
  /\ UNCHANGED core
  /\ Local("send", h, IF Live /\ phase = "up" /\ h = gen THEN {D("rtp", sel, key)} ELSE {})

-----------------------------------------------------------------------------
(* Time and place *)

Tick ==
  /\ phase # "free"
  /\ Prompt => /\ sel # None => cage + 1 < CTO
               /\ phase = "up" => there + 1 < LTO
               /\ phase # "up" => sage + 1 < STO
               /\ pend \notin {None, sel} => page + 1 < PTO
  /\ cage' = IF sel = None THEN 0 ELSE Inc(cage, CTO)
  /\ page' = IF pend = None THEN 0 ELSE Inc(page, PTO)
  /\ sage' = IF phase = "up" THEN 0 ELSE Inc(sage, STO)
  /\ quiet' = IF phase = "up" THEN Inc(quiet, QTO) ELSE 0
  /\ there' = IF phase = "up" THEN Inc(there, LTO) ELSE 0
  /\ seen' = [a \in Addr |-> Inc(seen[a], CTO)]
  /\ lapsed' = (lapsed \/ (sel # None /\ seen[sel] + 1 >= CTO))
  /\ UNCHANGED <<phase, gen, cred, sel, pend, ptx, pnom, hs, key, stop, proven, env, chkc, vid, nOpen, nClose>>
  /\ Local("tick", gen, {})

Move ==
  /\ ~Attack /\ phase # "free" /\ loc = "a1" /\ loc' = "a2"
  /\ NomOnce => phase = "up" /\ cage = 0 /\ there = 0
  /\ UNCHANGED <<slot, acc, sfNet, finNet, prNet, cup, sent, ghost>>
  /\ Local("move", gen, {})

Next ==
  \/ Offer \/ Replace \/ Restart \/ Sweep \/ Shutdown \/ Tick \/ Move
  \/ Reprobe \/ ProbeExpire
  \/ Resend \/ Lose \/ PeerGetsFlight \/ ClientUp
  \/ \E h \in 1..gen : (AppClose(h) \/ AppSend(h))
  \/ \E a \in Addr :
       \/ AnswerBad(a) \/ (\E i \in Probes, good \in BOOLEAN : Answer(i, a, good))
       \/ StunBad(a) \/ Finished(a) \/ HsFail(a)
       \/ \E k \in {"junkdtls", "junkalert", "junkrtp"} : Junk(k, a)
       \/ \E nom \in BOOLEAN :
            (StunCheck(a, nom) \/ StunReplay(a, nom)
             \/ \E c \in 1..MaxCred : StunOld(a, c, nom))
       \/ \E w \in Who : gen > 0 /\ Hello(w, a)
       \/ \E g \in 1..gen, f \in BOOLEAN :
            (Media(g, a, f) \/ FinAgain(g, a, f) \/ PeerClose(g, a, f))

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* State invariants *)

TypeOK ==
  /\ phase \in {"free", "ice", "dtls", "up"} /\ gen \in 0..MaxGen /\ cred \in 0..MaxCred
  /\ sel \in Addr \cup {None} /\ pend \in Addr \cup {None}
  /\ cage \in 0..CTO /\ page \in 0..PTO /\ ptx \in 0..MaxProbe
  /\ pnom \in BOOLEAN /\ quiet \in 0..QTO /\ there \in 0..LTO /\ sage \in 0..STO
  /\ hs \in Who \cup {NoHs} /\ key \in 0..MaxGen /\ vid \in Who \cup {NoHs}
  /\ proven \in BOOLEAN
  /\ sfNet \in Addr \cup {None} /\ finNet \in Addr \cup {None}

\* keys exist exactly while up, and they are this generation's, bound to its certificate
KeysOfGeneration == (key # 0 <=> phase = "up") /\ (key # 0 => key = gen)
Verified         == phase = "up" => vid = gen
SelectedShape    == sel # None <=> phase \in {"dtls", "up"}
PendingShape     == /\ pend # None <=> ptx # 0
                    /\ pend # None => sel # None /\ sent[ptx] = pend
                    /\ (pend # None /\ pend = sel) => (pnom /\ ~proven)
                    /\ (pend = None => ~pnom) /\ (phase # "up" => quiet = 0)
HandshakeShape   == hs # NoHs => phase = "dtls"
FreeIsClean      == phase = "free" => <<sel, pend, cage, page, ptx, pnom, quiet, sage, hs, key, proven, there>> = <<None, None, 0, 0, 0, FALSE, 0, 0, NoHs, 0, FALSE, 0>>
ConsentTrue      == sel # None => cage = seen[sel]
Callbacks ==
  \A g \in Gens :
    /\ nOpen[g] <= 1 /\ nClose[g] <= 1
    /\ nClose[g] = 1 <=> (g < gen \/ (g = gen /\ phase = "free"))
    /\ (g = gen /\ phase \in {"ice", "dtls"}) => nOpen[g] = 0
    /\ (g = gen /\ phase = "up") => nOpen[g] = 1
    /\ g > gen => nOpen[g] = 0
StopIsFinal == stop => phase = "free"

(* Step properties: they read ev' and out' *)

Stunish == {"err", "ok"}
SilentToStrangers ==
  [][\A o \in out' : o.k \in {"sf", "fin", "rtp", "cn"} =>
       /\ o.to \in Addr
       /\ IF gen' = gen /\ phase' # "free" THEN chkc'[o.to] # 0 ELSE chkc[o.to] # 0]_vars
StunBounded ==
  [][LET s == {o \in out' : o.k \in Stunish} IN
       /\ Cardinality(s) <= 1
       /\ s # {} => ev'.k = "stun" /\ (ev'.auth \/ s = out') /\ \A o \in s : o.to = ev'.a]_vars
ClosedIsSilent == [][phase = "free" => \A o \in out' : o.k = "err"]_vars
\* everything but STUN answers needs fresh consent of the address it goes to
ConsentToSend ==
  [][\A o \in out' : o.k \in {"sf", "fin", "rtp", "cn"} =>
       /\ ~lapsed /\ o.to \in Addr /\ (seen[o.to] < CTO \/ seen'[o.to] < CTO)]_vars
MediaVerified ==
  [][\A o \in out' : o.k \in {"rtp", "dlv", "cn"} => phase = "up" /\ vid = gen /\ o.g = gen]_vars
DeliveredFromPath == [][\A o \in out' : o.k = "dlv" => ev'.a \in {sel, pend} /\ ev'.fresh]_vars
HandleChecked ==
  [][ev'.k \in {"send", "aclose"} /\ ev'.g # gen => out' = {} /\ UNCHANGED core]_vars
\* unauthenticated or repeated datagrams may at most restart an unfinished handshake
InjectedIsInert ==
  [][~ev'.auth \/ ~ev'.fresh =>
       UNCHANGED <<phase, gen, cred, sel, pend, cage, page, ptx, pnom, quiet, sage, key, stop, proven, there, cup, ghost>>]_vars
InjectedKeepsPhase == [][~ev'.auth \/ ~ev'.fresh => UNCHANGED <<phase, hs>> \/ (phase = "dtls" /\ phase' = "dtls" /\ ev'.a = sel)]_vars
\* only a fresh nomination makes the first selection; after that only the answer to the
\* running probe, from the probed address, nominated with the current credentials, moves it
PathMoves ==
  [][sel' # sel /\ sel' # None =>
       /\ ev'.a = sel' /\ ev'.auth /\ ev'.fresh /\ chkc'[sel'] = cred
       /\ IF sel = None THEN ev'.k = "stun" /\ ev'.nom /\ ev'.c = cred
          ELSE ev'.k = "answer" /\ ev'.c = ptx /\ sent[ptx] = sel' /\ page < PTO]_vars
\* proven by the answer to our question from that address, and by nothing else; an
\* address that was moved to is proven, and a proven one is not asked again
ProofIsAnAnswer ==
  [][/\ (proven' /\ ~proven) => ev'.k = "answer" /\ ev'.c = ptx /\ sent[ptx] = sel' /\ ev'.a = sel'
     /\ (sel # None /\ sel' \notin {sel, None}) => proven'
     /\ (gen' = gen /\ phase' # "free" /\ proven) => proven']_vars
ProbeTarget ==
  [][\A o \in out' : o.k = "probe" =>
       o.to = pend' /\ o.to \in Addr /\ chkc'[o.to] = cred /\ sent'[ptx'] = o.to /\ ~lapsed /\ page' < PTO]_vars
\* one transaction per proposal: kept while it runs, never used for another one
ProbeIdentity ==
  [][/\ (pend' = pend /\ page < PTO) => ptx' = ptx
     /\ (ptx' # ptx /\ ptx' # 0) => sent[ptx'] = None
     /\ (ev'.k = "stun" /\ ev'.fresh /\ ev'.nom /\ ev'.c = cred /\ ev'.a # sel /\ sel # None /\ page >= PTO) => ptx' # ptx]_vars
\* the handshake runs on the selected address only and survives a move of the path
HandshakeOnPath ==
  [][/\ ev'.k \in {"fin", "finbad", "hsfail"} => ev'.a = sel
     /\ ev'.k = "answer" => UNCHANGED <<hs, acc, key>>]_vars
\* `quiet` is the time since the last fresh authentic datagram from the selected address
AuthFromSel == ev'.auth /\ ev'.fresh /\ ev'.a = sel /\ sel # None
               /\ \/ ev'.k = "stun" /\ ev'.c = cred
                  \/ ev'.k \in {"media", "finagain"} /\ ev'.g = gen
\* the selected address answered its own question
Proof == ev'.k = "answer" /\ proven' /\ ~proven
QuietTrue ==
  [][(gen' = gen /\ phase = "up" /\ phase' = "up" /\ ~lapsed /\ ~SilentOver) =>
       quiet' = IF ev'.k = "tick" THEN Inc(quiet, QTO) ELSE IF AuthFromSel \/ Proof \/ sel' # sel THEN 0 ELSE quiet]_vars
\* without USE-CANDIDATE: only while up, after the silence, never over a running probe
QuietProbe ==
  [][(ev'.k = "stun" /\ ~ev'.nom /\ ptx' # ptx /\ ptx' # 0) =>
       phase = "up" /\ quiet = QTO /\ (~ProbeOn \/ pend = sel) /\ ~pnom' /\ cage' = cage]_vars
\* such a proposal ends when the selected address is heard again; a nominated one stays
SilenceEnds == [][phase = "up" /\ AuthFromSel /\ ~lapsed /\ ~SilentOver => (~pnom => pend' = None) /\ (pnom /\ ~(ev'.k = "stun" /\ ev'.nom) => pend' = pend)]_vars
NominationWins ==
  [][(ev'.k = "stun" /\ ev'.fresh /\ ev'.auth /\ ev'.nom /\ ev'.c = cred /\ sel # None /\ ev'.a # sel) => pend' = ev'.a /\ pnom']_vars
ErrorEndsProposal == [][ev'.k = "answererr" => UNCHANGED sel]_vars
\* who cannot receive at x never gets application traffic sent there; what x can get is
\* the answer to a request, probes, and handshake flights before DTLS is up (capped)
NoVictim == [][\A o \in out' : o.to = "x" => o.k \in {"err", "ok", "sf", "probe"}]_vars
SetupBounded ==
  [][/\ (phase' = "up" /\ phase # "up") => sage < STO /\ ~lapsed
     /\ (gen' = gen /\ phase' \in {"ice", "dtls"}) => sage' >= sage]_vars
PhaseOrder ==
  [][phase' # phase =>
       <<phase, phase'>> \in {<<"free", "ice">>, <<"ice", "dtls">>, <<"dtls", "up">>, <<"dtls", "ice">>, <<"up", "ice">>}
       \/ phase' = "free"]_vars
BackOnlyByNewGen == [][(phase \in {"dtls", "up"} /\ phase' \in {"ice", "dtls"} /\ phase' # phase) => gen' = gen + 1]_vars
NewGenClean == [][gen' # gen => phase' = "ice" /\ cred' > cred /\ ~stop]_vars
RestartKeeps ==
  [][ev'.k = "restart" => cred' # cred /\ UNCHANGED <<phase, gen, sel, cage, sage, hs, key, proven, there>>]_vars
PeerCloseCloses ==
  [][ev'.k = "cn" /\ ev'.fresh /\ ev'.g = gen /\ phase = "up" /\ ev'.a = sel /\ ~lapsed /\ ~SilentOver => phase' = "free"]_vars
LapsedOnlyCloses == [][lapsed /\ gen' = gen /\ phase' # "free" => UNCHANGED <<sel, pend, key, phase, cred, hs>> /\ lapsed']_vars

\* only what cannot be repeated ends the silence, and a check never does
ThereIsNew ==
  [][(gen' = gen /\ phase = "up" /\ phase' = "up") =>
       /\ ev'.k = "tick" => there' = Inc(there, LTO)
       /\ there' < there => /\ ev'.k \in {"media", "finagain", "answer"} /\ ev'.auth /\ ev'.fresh
                            /\ ev'.g = gen /\ there' = 0
       /\ (ev'.k = "media" /\ ev'.fresh /\ ev'.g = gen /\ ev'.a = sel /\ ~ConsentOver) => there' = 0]_vars
\* after that much silence nothing is sent or taken, whatever the checks say
SilentOnlyCloses ==
  [][SilentOver => /\ \A o \in out' : o.k = "err"
                   /\ \/ phase' = "free" \/ gen' # gen
                      \/ UNCHANGED <<sel, pend, key, phase, cred, hs, proven, there>>]_vars

\* the client commits to one server flight, so a repeated hello must not replace it
RepeatedHelloKeeps == [][ev'.k = "hello" /\ ev'.g = hs => UNCHANGED <<hs, acc>>]_vars
\* naming the address in use ends a proposal (the client moved back, or a copy made it)
LatestNominationWins == [][ev'.k = "stun" /\ ev'.fresh /\ ev'.nom /\ ev'.c = cred /\ ev'.a = sel => pend' \in {None, sel}]_vars
CloseCauses == [][phase # "free" /\ phase' = "free" => ev'.k \in {"sweep", "aclose", "stop", "cn"}]_vars

-----------------------------------------------------------------------------
(* Liveness *)

Fair ==
  /\ WF_vars(Tick) /\ WF_vars(Sweep)

HonestFair ==
  /\ WF_vars(\E a \in Honest, nom \in BOOLEAN : StunCheck(a, nom))
  /\ WF_vars(Hello(gen, loc)) /\ WF_vars(Resend)
  /\ SF_vars(PeerGetsFlight) /\ SF_vars(\E a \in Honest : Finished(a))
  /\ SF_vars(ClientUp) /\ WF_vars(~cup /\ gen > 0 /\ FinAgain(gen, loc, TRUE))
  /\ WF_vars(Reprobe) /\ SF_vars(\E i \in Probes : Answer(i, loc, TRUE))

FreeSpec == Spec /\ Fair
UpSpec   == Spec /\ HonestFair
OnceSpec == UpSpec /\ WF_vars(Tick)

Connecting(g) == gen = g /\ phase \in {"ice", "dtls"}
\* whatever happens, a slot leaves the connecting phases; without checks it is freed
SetupEnds   == \A g \in Gens : Connecting(g) ~> ~Connecting(g)
NeverConnectsFreed == \A g \in Gens : Connecting(g) ~> (gen # g \/ phase = "free")
ConsentEnds == \A g \in Gens : (gen = g /\ phase = "up" /\ lapsed) ~> (gen # g \/ phase = "free")
\* who stays up for good goes on sending records or answers; checks are not enough
StaysByTalking == <>[](phase = "up") => []<>(there = 0)
\* an honest client gets up at both ends, also when it changes address on the way
HonestGetsUp == (phase = "ice") ~> (phase = "up" /\ cup)
PathFollows  == (phase = "up" /\ loc = "a2") ~> (sel = "a2")
=============================================================================
