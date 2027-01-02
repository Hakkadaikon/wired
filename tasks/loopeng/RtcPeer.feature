# Source: RtcPeer.tla (+ RtcPeer*.cfg) and RtcReoffer.tla, 2027-01-02.
# Every scenario is an acceptance path of the checked design. "M.." tags name the guard whose
# removal produced the counterexample trace behind the scenario (table in
# tasks/test-design/RtcPeer.md). a1, a2 = addresses of the honest client, x = an address the
# attacker spoofs. g1, g2 = generations of the slot; c1, c2 = ICE credentials, a new pair for every
# accepted offer and every ICE restart.
# "probe" = a STUN Binding request of the server to a pending address, one transaction per proposal.
# "fresh" = not seen before: a new STUN transaction id, a DTLS/SRTP record inside the replay window.

Feature: Lifecycle of one server-side WebRTC peer slot

  Background:
    Given consent lasts 30 s and a peer has a setup limit counted from its offer

  # --- the normal path -------------------------------------------------------

  @M29 @M48 @M73
  Scenario: An offer becomes an open peer
    Given an offer was accepted as g1 with credentials c1
    When an authenticated check without USE-CANDIDATE arrives from a1
    Then it is answered, no address is selected and no DTLS is accepted
    When a fresh authenticated check with USE-CANDIDATE arrives from a1
    Then a1 is the selected address and the peer waits for a ClientHello
    When the ClientHello and then the client's Certificate, CertificateVerify and Finished arrive from a1
    And the certificate matches the fingerprint of the offer
    Then SRTP keys are installed, on_open is reported once and the final flight goes to a1

  @M34
  Scenario: The ClientHello arrives before the nomination
    Given g1 has no selected address
    When a ClientHello arrives from a1
    Then it is dropped: no answer, no handshake state
    When a1 is nominated and the browser repeats its ClientHello
    Then the handshake runs and g1 gets up

  @M35 @M36
  Scenario: A ClientHello from an address that is not selected
    Given a1 is selected
    When a ClientHello arrives from x or from a2
    Then nothing is sent, neither to its source nor to a1, and the handshake state is unchanged

  @M41
  Scenario: Our handshake flight is lost
    Given the ClientHello was answered and the flight was lost
    When the retransmission timer fires, or the same ClientHello arrives again
    Then the flight is sent again to the selected address

  @M70
  Scenario: A repeated ClientHello does not start a new handshake
    Given the client has accepted our flight and its answer is on the way
    When a duplicate of the same ClientHello arrives
    Then the same flight is sent again and the client's Finished still completes the handshake

  @M67 @M47
  Scenario: Our final flight is lost
    Given g1 is up and the client did not get the final flight
    When the client repeats its Finished in a new record
    Then the final flight is sent again
    And on_open is not reported a second time

  @M39
  Scenario: A forged ClientHello came first
    Given a forged or stale ClientHello from the selected address started a handshake
    When the client's own, different ClientHello arrives
    Then the unfinished handshake is replaced and the client gets up

  @M37
  Scenario: A ClientHello while the peer is up
    Given g1 is up
    When any ClientHello arrives from the selected address
    Then it is ignored and keys, media and phase are unchanged

  # --- who the client is -----------------------------------------------------

  @M42 @M43 @M46
  Scenario: The certificate does not match the offer
    Given g2 replaced g1 and the handshake runs on the selected address
    When the handshake is completed with the certificate of g1, or with any other certificate
    Then no keys are installed, on_open is not reported and nothing is delivered
    And the handshake state is wiped and a new ClientHello can start over until the setup limit

  @M76 @M72
  Scenario: A failed handshake does not end the slot
    Given a handshake is running
    When it fails (protected alert, protocol error, wrong certificate)
    Then the peer stays in its phase with no handshake, and on_close is not reported
    And only the setup limit, a new offer, the application or a shutdown ends it

  @M52 @M63
  Scenario: Nothing flows before the client is verified
    Given the client sent media right behind its Finished and the network delivered the media first
    Then the media is not delivered to the application
    And a send by the application is refused until on_open

  # --- attacker --------------------------------------------------------------

  @M21 @M22 @M23
  Scenario: An unauthenticated check changes nothing
    When a Binding request without or with a wrong MESSAGE-INTEGRITY arrives from any address
    Then at most one STUN error answer goes back to its source
    And selection, pending address, consent age and phase are unchanged

  @M49 @M50 @M51
  Scenario Outline: Injected garbage is silent
    Given a peer in any phase
    When <datagram> arrives from the selected address or from x
    Then nothing is sent and nothing changes

    Examples:
      | datagram                                |
      | an undecryptable DTLS record            |
      | a plaintext fatal alert or close_notify |
      | an RTP or RTCP packet with a wrong tag  |

  @M28 @M79
  Scenario: A copied nomination does not move the path
    Given a1 is selected, with the handshake running or up
    When the attacker sends a copy of a valid USE-CANDIDATE request from x
    Then x is only the pending address and gets a probe
    And handshake flights, media, data and close_notify keep going to a1
    And without an answer from x the proposal ends at the probe limit

  @M61
  Scenario: A client with valid credentials spoofs a victim's address
    Given a client is up on a1 and cannot receive at x
    When it sends fresh nominations and fresh protected datagrams with x as their source
    Then x gets probes, and never media, data or close_notify

  Scenario: The address is swapped just before the handshake ends
    Given a client received our flight at a1
    When it nominates x and sends its Finished with x as the source
    Then the Finished is dropped and the peer is not up on x

  @M26 @M74 @M25
  Scenario: A repeated STUN request has no effect beyond its answer
    Given a request with this transaction id was already accepted
    When it arrives again, from the same or from another address
    Then at most the answer is sent again
    And it neither selects, proposes nor refreshes consent

  @M54
  Scenario: Repeated protected records
    Given g1 is up on a1 and x is pending
    When a record already received is replayed from a1 or from x
    Then nothing is delivered

  @M55
  Scenario: Authentic media from an address that was never nominated
    Given g1 is up on a1
    When a fresh protected datagram of g1 arrives from a2, which is neither selected nor pending
    Then it is dropped and the path does not move

  # --- changing address ------------------------------------------------------

  @M45 @M89
  Scenario: The client changes address during the handshake
    Given a1 is selected and the handshake is running
    When a fresh nomination with the current credentials arrives from a2
    Then a2 is pending and probed, and handshake records from a2 are dropped
    When a2 answers the probe
    Then a2 is selected, the same handshake goes on and its flights go to a2

  @M60 @M59 @M04 @M85
  Scenario: The client changes address while up
    Given g1 is up on a1
    When a fresh nomination arrives from a2
    Then a2 is pending, a probe with a new random transaction id goes to a2
    And everything else still goes to a1, also the answer to a Finished repeated from a2
    And fresh protected datagrams from a2 are delivered but do not move the path
    When a valid success answer to the probe arrives from a2
    Then a2 is the selected address and nothing is pending

  @M84
  Scenario: The probe or its answer is lost
    Given a2 is pending and no answer came
    When the probe timer fires before the probe limit
    Then the same request is sent again with the same transaction id
    And an answer to any copy of it confirms a2

  @M78
  Scenario: The pending address is nominated again
    Given a2 is pending and its probe is running
    When another fresh nomination arrives from a2
    Then the running transaction is kept, so a late answer still counts

  @M57 @M87
  Scenario: The probe expires
    Given the probe limit for a2 has passed
    When the answer arrives
    Then it is ignored and the path stays on a1
    When a2 is nominated again
    Then a new probe with a new transaction id is sent

  @M80 @M83
  Scenario: A newer nomination supersedes the probe
    Given a2 is pending and probed
    When a fresh nomination arrives from a third address
    Then only the third address is pending, with its own transaction id
    And an answer to the older probe confirms nothing, whatever its source

  @M90 @M92 @M95 @M99
  Scenario: The client moves without nominating again (Firefox)
    Given g1 is up on a1 and fresh checks without USE-CANDIDATE arrive from a2
    When something fresh and authentic came from a1 less than 2 s ago
    Then the checks are answered and start no probe
    When nothing fresh and authentic came from a1 for 2 s and the next such check arrives from a2
    Then a2 is pending and probed, and a1 stays the selected address
    When a valid success answer to the probe arrives from a2
    Then a2 is the selected address
    And during the handshake the same holds, and before the first selection such checks start none
    And the DTLS flight that waits for an answer goes to a2 at the next tick

  @M93 @M100
  Scenario: A check without nomination gives nothing but the probe
    Given g1 is up on a1 and silent for 2 s
    When a fresh check without USE-CANDIDATE arrives from a2
    Then the consent age of a1 is unchanged
    When an already accepted check without USE-CANDIDATE is repeated from x
    Then no probe is started

  @M94 @M98
  Scenario: The selected address is heard again
    Given a2 is probed because a1 was silent
    When a fresh check or protected datagram arrives from a1
    Then nothing is pending any more and the 2 s start again
    But a proposal made by a nomination goes on

  @M91 @M96 @M97
  Scenario: Nomination goes before silence
    Given a2 is probed because a1 was silent
    When a fresh check without USE-CANDIDATE arrives from x
    Then a2 stays pending with the same transaction
    When a fresh nomination arrives from a2
    Then the same probe goes on and counts as nominated
    When a fresh nomination arrives from x instead
    Then only x is pending, with a new transaction id

  @M58
  Scenario: An on-path copy of the answer
    Given a2 is pending and probed
    When a copy of the valid answer arrives from x or a1
    Then it is ignored
    When the answer, or a copy with a2 as its source, arrives
    Then a2 is selected, and a second copy has no effect

  @M81 @M82
  Scenario: Answers that confirm nothing
    Given a2 is pending and probed
    When an answer with a wrong transaction id or a wrong or missing MESSAGE-INTEGRITY arrives from a2
    Then it is ignored and the probe goes on
    When an error answer with the right transaction id and a valid MESSAGE-INTEGRITY arrives from a2
    Then the proposal ends and the path stays on a1

  @M86 @M88
  Scenario: The selected address expires while a probe runs
    Given consent for a1 ran out and the peer is not closed yet
    When the probe timer fires or the answer arrives
    Then no probe is sent, the path does not move and the peer is closed

  @M33
  Scenario: The address in use is nominated again
    Given g1 is up on a1 and a2 or x is pending
    When a fresh nomination arrives from a1
    Then nothing is pending any more

  @M32
  Scenario: A confirmed address starts with its own consent
    Given the last check from a1 is 25 s old and a2 is probed
    When the valid answer arrives from a2
    Then consent for a2 ends 30 s after that answer unless a check from a2 arrives

  # --- consent ---------------------------------------------------------------

  @M30 @M31 @M18 @M75
  Scenario: Only the address in use keeps its consent alive
    Given g1 is up on a1
    When checks arrive only from a2, or a2 is proposed, or ICE is restarted
    Then consent for a1 still ends 30 s after the last fresh check from a1

  @M64 @M12 @M40 @M38 @M56 @M68
  Scenario: Consent runs out
    Given the last fresh check from the selected address is 30 s old
    And the timer that closes the peer has not run yet
    When the application sends, a handshake timer fires, or any datagram arrives
    Then nothing is sent, close_notify included, and nothing is delivered
    And the peer is closed, on_close is reported once and the slot is free

  Scenario: Checks alone do not keep a peer
    Given a peer is up and only ICE checks arrive from its address
    When no new SRTP, SRTCP or DTLS record and no answer to a path check came for 120 s
    Then the peer ends as on lost consent, and sends nothing

  @M27 @M19
  Scenario: A late check or ICE restart does not revive consent
    Given consent ran out and the peer is not closed yet
    When an authenticated check or an ICE restart arrives
    Then the peer is closed; the client needs a new offer

  # --- ICE restart -----------------------------------------------------------

  @M15 @M20 @M24 @M16
  Scenario: ICE restart while up
    Given g1 is up on a1 with credentials c1 and a2 is pending
    When an offer with new ICE credentials and the same fingerprint is accepted
    Then the answer carries c2, and DTLS, keys and the selected address a1 stay
    And nothing is pending any more
    And checks with c1, also nominations still in flight, are treated as unauthenticated
    When a fresh nomination with c2 and then the answer to its probe arrive from a2
    Then the path moves to a2

  @M17
  Scenario: ICE restarts do not extend the setup limit
    Given g1 never gets up
    When it restarts ICE again and again
    Then it is still closed when the setup limit counted from the offer is reached

  # --- ending ----------------------------------------------------------------

  @M69 @M77 @M71 @M44
  Scenario: A peer that never gets up is freed
    Given g1 was accepted
    When the setup limit passes, with no check at all or with a stuck handshake
    Then g1 is closed, on_close is reported once without on_open, and the slot is free
    And a Finished that arrives at or after the limit does not open the peer

  @M62 @M06 @M13
  Scenario Outline: A peer is closed
    Given g1 is <phase>
    When <cause>
    Then on_close is reported once, keys are wiped and the slot is free
    And <goodbye>

    Examples:
      | phase       | cause                                    | goodbye                          |
      | up          | a protected close_notify or fatal alert  | close_notify goes to a1          |
      | up          | the application closes the handle        | close_notify goes to a1          |
      | up          | the server shuts down                    | close_notify goes to a1          |
      | handshaking | the application closes the handle        | nothing is sent                  |
      | waiting     | the server shuts down                    | nothing is sent                  |

  @M07 @M66
  Scenario: A closed slot is silent
    Given g1 was closed
    When the application closes or sends on its handle again, or datagrams of g1 arrive
    Then nothing is sent, nothing is delivered and no callback is made

  @M10 @M11
  Scenario: Server shutdown
    When the server shuts down
    Then the peer is closed with one on_close
    And later offers are refused and take no slot

  # --- reuse -----------------------------------------------------------------

  @M09 @M14
  Scenario: The same participant offers again
    Given g1 is in any phase
    When the participant's new offer replaces it
    Then on_close is reported once for g1, and g2 starts with new credentials and a new setup limit

  @M01 @M02 @M03 @M05
  Scenario: A new generation starts clean
    Given g1 was up, with a pending address and a running setup timer behind it
    When the slot is used for g2
    Then g2 has no selected or pending address, no handshake, no keys and its own timers

  @M53
  Scenario: Old datagrams reach the new generation
    Given g2 is up on the same address g1 used
    When checks, ClientHellos, media, a Finished or a close_notify of g1 arrive late
    Then none of them is delivered, answered with more than one STUN error, or closes g2

  @M08 @M65
  Scenario: An old handle does not touch the new peer
    Given the application still holds the handle of g1 and the slot belongs to g2
    When it sends on or closes that handle
    Then the call is refused and g2 is unchanged

  # --- the first address is asked, and proven by its answer --------------------

  Scenario: The first address answers the question
    Given a1 was nominated first, is selected and was asked
    When its success response with a valid MESSAGE-INTEGRITY arrives from a1
    Then a1 is proven, the round trip is known if it was asked once, and the path stays

  Scenario: The client moves before the first question is answered (Firefox)
    Given a1 is selected and unproven, and nothing came from it for 2 s
    When a check without USE-CANDIDATE arrives from a2
    Then a2 is asked instead, and the path moves when a2 answers

  # --- later offers, RtcReoffer.tla --------------------------------------------

  Scenario: An offer changes the sections
    Given the peer is up
    When an offer with a higher version adds, holds, stops or recycles sections
    Then it is answered, what runs follows the answer, and on_open and on_close are not reported
    And a section that only paused goes on under its SSRC and sequence numbers

  Scenario: An offer ends, adds or renews the data section
    Given the peer is up
    When the port of its m= line is 0, or its a=sctp-port is another one
    Then the association ends, and another one starts on another pair of ports if there is a port
    And the peer stays up

  Scenario: An old offer comes late
    Given offers 1 and 2 were taken
    When offer 1 arrives again
    Then it is refused and nothing changes
    When offer 2 arrives again
    Then it gets the same answer and nothing changes

  Scenario: An offer cannot be answered
    When the answer does not fit, or an SSRC is needed and none is left
    Then the offer is refused and not one octet of the peer changes

  Scenario: An offer from inside a callback
    Given a callback of the peer runs
    When an offer is taken there
    Then streams and association change after the outermost call has ended
    And a further offer before that is refused

  # --- known limit, RtcPeer_relay.cfg ------------------------------------------

  @limit
  Scenario: An attacker that also receives at x
    Given an attacker diverts nominations and can receive and answer what is sent to x
    When x answers the probe with a valid MESSAGE-INTEGRITY
    Then the path moves to x: x has proved that it receives, so it is not a victim
    And what it gets stays encrypted
