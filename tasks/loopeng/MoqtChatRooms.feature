# Source: MoqtChatRooms.tla (+ MoqtChatRooms*.cfg), 2026-11-25, round 4 (R1-R10); round 6 (2026-11-27) adds
# the host-event skew bound.
# Every scenario is an acceptance path of the checked design. The current traces TLC
# produced when one guard was removed (G01-G80) are in mcr/mut/G*/tlc.log, indexed by
# mcr/guard-mutants.log. mcr/MoqtChatRooms.counterexamples.gen.feature is the machine
# conversion of the round-2 traces only (G01-G43, 2026-11-24) and is not regenerated.
# S-057 (same-key takeover of a full auth room) has no scenario: it is outside the model
# and pinned by the unit test test_chatroom_full_takeover.
# Keys: p1 owns NIP-05 domain d1, p2 owns d2, pX owns none.

Feature: moqt_chat multi-room hub lifecycle
  One hub serves up to MaxRooms rooms. A creator is admitted at once into a
  verifying room; the room goes live only on its own positive NIP-05 verdict.
  Rooms end by host request, lifetime, alone timeout, empty grace or a failed
  verification, and every member is closed with a final reason.

  Scenario: Create a room and go live after NIP-05
    Given p1 holds a valid create token for room A (open, nip05 d1)
    When p1 connects with ?room=A&host=p1
    Then the hub admits p1 at once and room A is verifying
    And a NIP-05 request carrying (slot, instance nonce) is outstanding
    When the resolver answers "ok" for that request
    Then room A is live
    # guards: create guard, VerifyingHasRequest, LiveCreatorVerified

  Scenario: Two rooms coexist on one hub
    Given p1's room A is live
    When p2 creates auth room B with its own key and domain
    Then both rooms are in the table under distinct room ids

  Scenario: No free slot
    Given every room slot is occupied
    When another creator with its own key and domain creates a room
    Then the hub refuses it with no-room-slots and the table is unchanged

  Scenario: No such room
    Given no room with id C is in the table (never created, or ended and freed)
    When a session connects with ?room=C&host=p1, with or without a token
    Then the hub refuses it with no-such-room
    And a client that had joined an ended room is refused the same way when it rejoins

  Scenario: Room full
    Given room A is live with MaxMembers members
    When one more session joins
    Then the hub refuses it with room-full

  Scenario: An auth room refuses a session without a token
    Given p2's auth room B is live
    When a session without a token joins with ?room=B&host=p2
    Then the hub refuses it with unauthorized
    And a session with a valid token for B (any key, e.g. pX) is admitted

  Scenario: A verifying room admits only its creator
    Given p2 created auth room B and B is verifying
    When p1 joins B with a valid token
    Then the hub refuses it with no-such-room

  Scenario: The creator reconnects while verifying
    Given room A is verifying with creator p1
    When p1 connects again with a freshly signed create token for room A
    Then the hub admits it as a join (the create tag is ignored for an existing room)

  Scenario: NIP-05 failure or timeout ends the room
    Given room A is verifying
    When the verdict is "fail", or no verdict arrives within the verify timeout
    Then room A ends and every member is closed with nip05-unverified

  Scenario: A late NIP-05 verdict is ignored
    Given p1 created room A, the verification timed out and A ended with nip05
    And the slot was freed and pX created a new room A in the same slot claiming d1
    When the resolver finally answers "ok" for p1's original request
    Then the hub drops the verdict because its instance nonce names the old room
    And pX's room A stays verifying until its own lookup fails
    And a verdict for a room that already ended never makes it live again

  Scenario: The host ends the room
    Given room A is live and its host has published a 30313 "open"
    When a host-signed 30313 "ended" for A arrives with created_at at or after
      the room's creation second and not older than the newest "open"
    Then room A ends and every member is closed with room-ended
    And an "ended" with the same created_at as the newest "open" also ends it

  Scenario: Old host events are ignored
    Given p1's room A ended and was freed, and p1 created room A again a second later
    When the first room's 30313 "ended" (created before the new room) is replayed
    Then the new room A keeps running
    And when an "ended" older than the newest recorded "open" arrives, the room keeps running

  Scenario: A host event dated too far ahead is ignored
    Given room A is live
    When a host-signed 30313 "open" or "ended" for A arrives with created_at more than 30 s ahead of the hub's clock
    Then the hub ignores it: the "open" is not recorded and the "ended" does not end the room
    And an "open" or "ended" dated at most 30 s ahead is handled as usual (an "ended" exactly 30 s ahead ends the room)

  Scenario: Lifetime ends the room
    Given room A is live
    When its age reaches the lifetime
    Then the hub eventually ends room A and frees its slot

  Scenario: Alone timeout, restarted by a join
    Given room A has exactly one member and its alone timer runs
    When a second member joins and later leaves
    Then the alone timer restarts from zero when the count is 1 again
    And the hub ends room A once the restarted timer reaches the alone timeout
    And it ends the room on the tick where the timer reaches the limit, before time moves on

  Scenario: Empty grace
    Given room A is live
    When its last member leaves and nobody joins within the grace period
    Then the hub ends room A (empty)

  Scenario: Ending closes every member with the reason
    Given room A is ending with two members
    Then the hub closes each member directly with room-ended
      (nip05-unverified when the end reason is NIP-05)
    And detaches each closed member from A and releases its id
    And only the id-taken close ever happens to a member of a room that is not ending

  Scenario: The slot is freed once, after the last member is detached
    Given room A is ending
    When the last member has been closed and detached
    Then the hub frees A's slot exactly once
    And a later close callback for an already detached session changes nothing

  Scenario: No join into an ending room
    Given room A is ending
    When a session connects with ?room=A&host=p1
    Then the hub refuses it

  Scenario: Invalid tokens are refused and spend nothing
    Given a session presents a token with a bad signature, a wrong u or method, a
      malformed body, or a created_at outside the window
    Then the hub refuses it and the replay cache is unchanged
    And the genuine token with the same id is still admitted later

  Scenario: A refused admission does not spend the token
    Given p1 holds a valid create token for room C while p1 already owns a verifying room
    When p1 connects with it
    Then the hub refuses it with no-room-slots
    And the token id is not recorded in the replay cache

  Scenario: A token is admitted only once
    Given p1 was admitted with token tA1, so tA1 is in the replay cache
    When a session presents tA1 again while it is still fresh
    Then the hub refuses it with unauthorized
    And the cache never evicts an id whose token can still be fresh

  Scenario: A full replay cache refuses with server-busy
    Given the replay cache holds CacheCap fresh ids
    When a session presents another valid token
    Then the hub refuses it with server-busy without inserting the id

  Scenario: Host mismatch is refused
    Given p1's room A is live
    When a session joins room A with a link whose host is not p1
    Then the hub refuses it with unauthorized
    And a create token whose link names another key as host is refused the same way

  Scenario: Participant ids are unique and released
    Given s1 is in room A and claimed user1
    When s2 joins room A and publishes user1
    Then the hub closes s2 with id-taken (open room, or a different key in an auth room)
    And a member that already holds an id cannot claim a second one
    And when s1 leaves, user1 becomes free again

  Scenario: An auth-room member's own reconnect takes its id over
    Given p2 is in its auth room B on session s1 holding user1
    When p2 reconnects on session s2 with a fresh token and publishes user1
    Then the hub closes s1 with replaced and detaches it
    And s2 holds user1
    And a different key asking for user1, or anyone in an open room, is closed with id-taken instead

  Scenario: Refusals carry the reason of the rule that refused
    Given a session is refused at SETUP
    Then the close token names the rule that applied: expired-auth for a stale token,
      unauthorized for a forged or replayed token, a wrong host or an auth room without a token,
      server-busy for a full replay cache, no-room-slots for no free slot or a busy key or domain,
      no-such-room for a missing, ending or not-yet-verified room, room-full for a full room

  Scenario: A closed session's transport goes away
    Given the hub closed a session (room ended, id-taken or replaced)
    Then its transport eventually finishes and the session is gone
    And a session never moves back (gone never becomes closing, a member never becomes idle)

  Scenario: Namespace confinement
    Given s1 is a member of room A holding user1
    When s1 subscribes under wired/moqt_chat/B/ or publishes wired/moqt_chat/A/user2
    Then the authorize hooks refuse it (hook tests; the model checks the membership facts they read)
    And once s1 has left or room A is ending, every request of s1 is refused,
      even after A's slot is reused by another room

  Scenario: One verifying-or-live room per key and per domain
    Given p1's room A (domain d1) is verifying or live
    When p1 creates room C, or pX creates room C claiming domain d1
    Then the hub refuses it with no-room-slots

  Scenario: A refused or closed session never comes back
    Given a session was refused at SETUP or closed by the hub
    Then it is never admitted again (a reconnect is a new session with a new token)

  Scenario: Room clocks run from creation and are never reset by other events
    Given room A was created and its lifetime clock has advanced
    When anything else happens in the hub (a join elsewhere, a refusal, a token expiring)
    Then room A's lifetime, verify and host-timestamp memory do not go back
    And while A is verifying its verify clock equals its age (capped at the timeout)
    And a running alone or empty timer advances whenever the room clock advances

  Scenario: An ended room id cannot be re-created at once
    Given room A went live and then ended because its host ended it, its lifetime ran out, or it stayed alone or empty
    When anyone asks for room A within 60 s of that end, with or without the create tag and whatever ?host= says
    Then the hub refuses it with room-ended before the create, host and join rules
    And the token is not spent
    And once 60 s have passed a create for A is judged by the normal rules again

  Scenario: A room that never went live can be re-created at once
    Given room A ended while it was still verifying (its NIP-05 check failed or timed out, or its host ended it)
    When its creator creates room A again
    Then the hub does not refuse it with room-ended

  Scenario: A full recently-ended ring forgets its oldest id (accepted residual)
    Given the ring holds one entry per twice the room slots and every entry ended less than 60 s ago
    When another room that went live ends
    Then its id overwrites the oldest entry
    And the overwritten id can be created again before its 60 s are over
    # accepted residual (server.md 5.2): only NIP-05-verified rooms that reach live fill the ring, and the
    # effect is that a host's auto-rejoin may re-create its own ended room; MoqtChatRooms_ringstrong.cfg
