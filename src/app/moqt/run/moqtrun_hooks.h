#ifndef WIRED_MOQTRUN_HOOKS_H
#define WIRED_MOQTRUN_HOOKS_H

#include "app/moqt/run/moqtrun_types.h"

/** @file
 * The policy hooks a wired_moqt_hub calls (moqtrun.h): the authorizers,
 * session admission and the Object tap. Each gets the session it acts
 * for, so a policy can be per session (e.g. room membership). */

/** draft-ietf-moq-transport-19 SS13.3 authorization hook: as
 * authorize_subscribe the hub calls it once per SUBSCRIBE, TRACK_STATUS
 * and FETCH naming its track (a Joining FETCH rides a SUBSCRIBE already
 * granted), before looking the track up, and once per track it is about
 * to offer a SUBSCRIBE_TRACKS; as authorize_publish once per PUBLISH.
 * Each call gets the Full Track Name, the presented AUTHORIZATION TOKEN
 * (Alias Type USE_VALUE; 0 when the message carried none), and s, the
 * requesting session (the one wired_moqt_admit_fn admitted). Return
 * non-zero to grant, 0 to answer REQUEST_ERROR UNAUTHORIZED. A track
 * offer has no message of its own: token is 0 (authorize_namespace was
 * shown the SUBSCRIBE_TRACKS's token, with the same s), and a refusal
 * sends nothing, neither PUBLISH nor PUBLISH_SKIPPED; that track is not
 * tried again until it is published anew. The token scheme (CAT / Privacy
 * Pass) is the deployment's to verify -- this SDK carries the bytes, not
 * the policy. */
typedef int (*wired_moqt_authorize_fn)(
    void*               ctx,
    wired_wt_session*   s,
    const moqctl_ftn*   name,
    const moqctl_token* token);

/** draft-ietf-moq-transport-19 10.15 / 10.18 namespace authorization
 * hook: the hub calls it once per PUBLISH_NAMESPACE, SUBSCRIBE_NAMESPACE
 * or SUBSCRIBE_TRACKS (msg_type MOQNS_T_PUBLISH_NAMESPACE /
 * MOQNS_T_SUBSCRIBE_NAMESPACE / MOQCTL_T_SUBSCRIBE_TRACKS) with the
 * Track Namespace or Prefix, the presented AUTHORIZATION TOKEN
 * (Alias Type USE_VALUE; 0 when the message carried none) and s, the
 * requesting session. Return non-zero to grant, 0 to answer REQUEST_ERROR
 * UNAUTHORIZED. */
typedef int (*wired_moqt_authorize_ns_fn)(
    void*               ctx,
    wired_wt_session*   s,
    u64                 msg_type,
    const moqctl_ns*    ns,
    const moqctl_token* token);

/** What the client's SETUP carried, for wired_moqt_admit_fn. Views are
 * valid during the call only. */
typedef struct {
  /** First AUTHORIZATION TOKEN option carrying a value, 0 when none. */
  const moqctl_token* token;
  /** 1 when the SETUP carried PATH (raw QUIC only). */
  int has_path;
  /** Its value, already syntax-checked and accepted by raw_policy; may be
   * empty. */
  wired_span path;
  /** 1 when the SETUP carried AUTHORITY (raw QUIC only). */
  int has_authority;
  /** Its value, already syntax-checked and accepted by raw_policy. */
  wired_span authority;
} wired_moqt_admit_req;

/** Admission hook (draft-ietf-moq-transport-22 9.1.4): the hub calls it
 * once per session, synchronously, when the client's SETUP decoded, with
 * what that SETUP carried (rq): the first AUTHORIZATION TOKEN option with
 * a value and, on raw QUIC, the PATH and AUTHORITY options (9.1.1-2),
 * after wired_moqt_hub.raw_policy accepted the ones present. The hub does
 * not refuse an absent PATH or AUTHORITY itself: an application that
 * requires either one refuses here (MOQRAW_CLOSE_INVALID_PATH /
 * MOQRAW_CLOSE_INVALID_AUTHORITY). A WebTransport session's request has
 * neither. Until it admits, no request of the session is handled (those
 * sent before the SETUP wait for it). Return 0 to admit; any other value
 * is the session close code, sent with *reason (a caller-owned view,
 * empty by default; the transport truncates it to
 * WTCAPSULE_CLOSE_MESSAGE_MAX = 1024 bytes on
 * WebTransport and to 48 bytes on raw QUIC) -- nothing the session sent,
 * held requests included, is handled after it. The hook may instead close
 * s itself with wired_moqt_close (any return value then refuses). With a
 * hook set, a legacy WebTransport session (no moqt-NN subprotocol, which
 * need never send a SETUP) is closed UNAUTHORIZED at wired_moqt_on_session
 * instead. */
typedef u32 (*wired_moqt_admit_fn)(
    void*                       ctx,
    wired_wt_session*           s,
    const wired_moqt_admit_req* rq,
    wired_span*                 reason);

/** Object tap: the hub calls it, read-only, for every whole Normal Object
 * an open (not closing) session publishes on a Subgroup stream of a track
 * whose namespace starts with wired_moqt_hub.tap_prefix (an empty prefix
 * matches every namespace), when the payload is at most tap_max bytes
 * (0: only empty payloads). ns is the track's encoded Track Namespace
 * (count + Length-prefixed fields, moqctl_ns_take decodes it), name its
 * Track Name; every view is valid during the call only. The hook may
 * close the publisher with wired_moqt_close: that Object and everything
 * after it are then neither noted, cached, relayed nor tapped. The relay
 * cuts an Object through as it arrives, so the leading bytes of one that
 * spans deliveries may already have gone to subscribers before the whole
 * Object reaches the tap; a close cannot recall them. Datagrams are not
 * tapped. */
typedef void (*wired_moqt_tap_fn)(
    void*             ctx,
    wired_wt_session* s,
    wired_span        ns,
    wired_span        name,
    wired_span        payload);

#endif
