#include "app/http3/server/srvloop/srvloop_crit.h"
#include "app/http3/server/srvrun/srvrun_impl.h"

/* The wt/wt1 and wt_active/wt1_active scalars alias slots 0 and 1. */
_Static_assert(
    __builtin_offsetof(srvrun_conn, wt1) ==
        __builtin_offsetof(srvrun_conn, wt_slots[1]),
    "wt1 aliases wt_slots[1]");
_Static_assert(
    __builtin_offsetof(srvrun_conn, wt1_active) ==
        __builtin_offsetof(srvrun_conn, wt_slot_active[1]),
    "wt1_active aliases wt_slot_active[1]");

static int wt_slot_is_connect_id(const srvrun_conn* c, int i, u64 stream_id);
static int srvrun_wt_conn_flow_control(const srvrun_conn* c);
static int srvrun_wt_free_slot_any(const srvrun_conn* c);
static int srvrun_wt_single_session_full(const srvrun_conn* c);
static int srvrun_wt_signal_session(const u8* sig, u8 have, u64* sid);
static int srvrun_wt_slot_by_session_id(srvrun_conn* c, u64 sid);
static int srvrun_wt_owner_live(const srvrun_conn* c, int offered, int owner);

/* Index-based view over the session slots (wt_slots/wt_slot_active) so
 * every routing helper below can loop 0..SRVRUN_MAX_WT_SESSIONS uniformly.
 * c is never NULL in this file's own call sites (every caller already holds
 * a live srvrun_conn*); i is always in [0, SRVRUN_MAX_WT_SESSIONS) since
 * every caller loops against it. */
wired_wt_session* srvrun_wt_slot(srvrun_conn* c, int i) {
  return &c->wt_slots[i];
}

int* srvrun_wt_active_slot(srvrun_conn* c, int i) {
  return &c->wt_slot_active[i];
}

/* const-correct sibling of srvrun_wt_slot for read-only callers. */
const wired_wt_session* srvrun_wt_slot_c(const srvrun_conn* c, int i) {
  return &c->wt_slots[i];
}

int srvrun_wt_is_active(const srvrun_conn* c, int i) {
  return c->wt_slot_active[i];
}

/* The session slot index whose OWN connect_stream_id equals stream_id and is
 * currently active, or -1 if none (draft-ietf-webtrans-http3-15 SS4.3 / RFC
 * 9220 3: a WebTransport session's identity IS its CONNECT stream's id, so
 * this is the routing key every stream/datagram reference resolves through).
 * A stream_id with no matching active slot is a foreign reference: the
 * caller must not route it to any session. */
static int wt_slot_is_connect_id(const srvrun_conn* c, int i, u64 stream_id) {
  return srvrun_wt_is_active(c, i) &&
         srvrun_wt_slot_c(c, i)->connect_stream_id == stream_id;
}

/* Slot i last held the session of CONNECT stream stream_id and closed it
 * (wired_wt_session_close; srvrun_close_wt_session_slot frees the slot but
 * leaves its session CLOSED until the slot is reused). */
static int wt_slot_closed_for(const srvrun_conn* c, int i, u64 stream_id) {
  const wired_wt_session* s = srvrun_wt_slot_c(c, i);
  return !srvrun_wt_is_active(c, i) && s->state == WIRED_WT_CLOSED &&
         s->connect_stream_id == stream_id;
}

int srvrun_wt_closed_connect_id(const srvrun_conn* c, u64 stream_id) {
  for (int i = 0; i < SRVRUN_MAX_WT_SESSIONS; i++) {
    if (wt_slot_closed_for(c, i, stream_id)) {
      return 1;
    }
  }
  return 0;
}

int srvrun_wt_slot_by_connect_id(const srvrun_conn* c, u64 stream_id) {
  for (int i = 0; i < SRVRUN_MAX_WT_SESSIONS; i++) {
    if (wt_slot_is_connect_id(c, i, stream_id)) {
      return i;
    }
  }
  return -1;
}

/* draft-ietf-webtrans-http3-16 SS5.1: 1 iff this connection has flow control
 * enabled -- both endpoints sent a non-zero SETTINGS_WT_INITIAL_*; this
 * server always does (control_settings.c), so the client's own SETTINGS
 * (latched connection-wide in peer_wt_initial, priority_ctrl.c) decide.
 * Every session on one connection shares this: SS5.1 names it per
 * connection ("allows a WebTransport session to share an underlying
 * transport connection with other WebTransport sessions"), and the client's
 * SETTINGS are sent once, so there is nothing session-specific to read
 * before the session itself exists (srvrun_wt_seed_limits applies the SAME
 * three values to every slot's own wired_wt_session.flow_control). */
static int srvrun_wt_conn_flow_control(const srvrun_conn* c) {
  const u64* v = c->l.peer_wt_initial;
  return (v[0] | v[1] | v[2]) != 0;
}

/* The first inactive slot whose session is (closed == 1) or is not
 * (closed == 0) CLOSED, or -1. */
static int srvrun_wt_free_as(const srvrun_conn* c, int i, int closed) {
  return !srvrun_wt_is_active(c, i) &&
         (srvrun_wt_slot_c(c, i)->state == WIRED_WT_CLOSED) == closed;
}

static int srvrun_wt_free_slot_of(const srvrun_conn* c, int closed) {
  for (int i = 0; i < SRVRUN_MAX_WT_SESSIONS; i++) {
    if (srvrun_wt_free_as(c, i, closed)) {
      return i;
    }
  }
  return -1;
}

/* An inactive session slot, or -1 if every one holds an open session. A
 * slot whose session this connection closed comes last: its CLOSED record
 * makes a late DATAGRAM for the old CONNECT stream a silent drop
 * (srvrun_wt_closed_connect_id) until the slot is reused. */
static int srvrun_wt_free_slot_any(const srvrun_conn* c) {
  int i = srvrun_wt_free_slot_of(c, 0);
  return i >= 0 ? i : srvrun_wt_free_slot_of(c, 1);
}

/* draft-ietf-webtrans-http3-16 SS5.1: 1 iff flow control is disabled on this
 * connection AND a session is already active -- at most one WebTransport
 * session is ever allowed without it, so a second is never a free slot
 * regardless of SRVRUN_MAX_WT_SESSIONS. */
static int srvrun_wt_single_session_full(const srvrun_conn* c) {
  return !srvrun_wt_conn_flow_control(c) && c->wt_active;
}

/* The first currently-inactive session slot, or -1 if every slot holds an
 * open session (SRVRUN_MAX_WT_SESSIONS reached), or -- SS5.1 -- flow
 * control is disabled on this connection and a session is already active.
 * The accept-path capacity check (accept below the limit, reject at it) and
 * the reuse point once a slot frees. */
int srvrun_wt_free_slot(const srvrun_conn* c) {
  if (srvrun_wt_single_session_full(c)) {
    return -1;
  }
  return srvrun_wt_free_slot_any(c);
}

/* Active WT sessions (every slot) on one connection. */
static usz srvrun_wt_active_on(const srvrun_conn* c) {
  usz n = 0;
  for (int s = 0; s < SRVRUN_MAX_WT_SESSIONS; s++) {
    n += (usz)c->wt_slot_active[s];
  }
  return n;
}

/* Active WT sessions (every slot) across every connection of env. */
usz srvrun_wt_active_total(const wired_srvrun_env* env) {
  usz n = 0;
  for (usz i = 0; i < WIRED_CONNTABLE_CAP; i++) {
    n += srvrun_wt_active_on(&env->conns[i]);
  }
  return n;
}

/* c holds no more sessions: every slot taken, or an aux connection
 * (wired_srvrun_opt.aux_conns) already holds its one. */
static int srvrun_wt_conn_full(const srvrun_conn* c) {
  return srvrun_wt_free_slot(c) < 0 || (c->aux && srvrun_wt_active_on(c) > 0);
}

/* Active WT sessions across env's connections on listener aux. */
static usz srvrun_wt_active_pool(const wired_srvrun_env* env, int aux) {
  usz n = 0;
  for (usz i = 0; i < WIRED_CONNTABLE_CAP; i++) {
    n += (usz)(env->conns[i].aux == aux) * srvrun_wt_active_on(&env->conns[i]);
  }
  return n;
}

/* RFC 9114 10.5.2: 1 if a new session cannot open -- c is full
 * (srvrun_wt_conn_full), or c's listener holds its share
 * (srvrun_pool_cap) of SRVRUN_MAX_WT_SESSIONS_GLOBAL, so one listener's
 * sessions never starve the other's. */
int srvrun_wt_no_room(const srvrun_cfg* cfg, const srvrun_conn* c) {
  return srvrun_wt_conn_full(c) ||
         srvrun_wt_active_pool(cfg->env, c->aux) >=
             srvrun_pool_cap(cfg->env, c->aux) ||
         c->wt_sess_window_count >= SRVRUN_MAX_WT_SESSIONS_PER_WINDOW;
}

/* The first active session slot, -1 if none: the target of a stream that
 * carries no signal (raw QUIC's implicit session). */
static int srvrun_wt_slot_for_new_stream(const srvrun_conn* c) {
  for (int i = 0; i < SRVRUN_MAX_WT_SESSIONS; i++) {
    if (srvrun_wt_is_active(c, i)) {
      return i;
    }
  }
  return -1;
}

/* draft-ietf-webtrans-http3-15 4.3: the Session ID a stream's signal names
 * -- the second varint of the leading signal bytes sig[0..have) (the first
 * is the 0x41/0x54 type). 1 with *sid set, 0 when there is no signal. */
static int srvrun_wt_signal_session(const u8* sig, u8 have, u64* sid) {
  usz        off = 0;
  wired_span s   = wired_span_of(sig, have);
  if (!varint_take(s, &off, sid)) {
    return 0;
  }
  return varint_take(s, &off, sid);
}

/* draft-ietf-webtrans-http3-16 4: "If an endpoint receives a session ID on
 * a unidirectional stream, bidirectional stream, or datagram that does not
 * correspond to a client-initiated bidirectional stream ID, the endpoint
 * MUST close the connection with an H3_ID_ERROR error code" (latched for
 * srvrun_close_on_h3). An id of a closed session is still valid; it just
 * misses the slot table (WTH3-031). */
static int srvrun_wt_slot_by_session_id(srvrun_conn* c, u64 sid) {
  if (sid & 3) {
    srvloop_h3_fail(&c->l, H3_ID_ERROR);
    return -1;
  }
  return srvrun_wt_slot_by_connect_id(c, sid);
}

/* The session slot a new WT stream belongs to: the live session whose
 * CONNECT stream its signal names (a stream naming no live session goes
 * to none, -1), or -- no signal at all (raw QUIC) -- the first active one. */
int srvrun_wt_slot_for_signal(srvrun_conn* c, const u8* sig, u8 have) {
  u64 sid;
  if (!srvrun_wt_signal_session(sig, have, &sid)) {
    return srvrun_wt_slot_for_new_stream(c);
  }
  return srvrun_wt_slot_by_session_id(c, sid);
}

/* 1 iff a stream offered (offered) to session slot owner may still deliver
 * there: that session is still open. A closed session's own streams were
 * reset and freed with it (srvrun_close_wt_session_slot), and a closing
 * connection has no open session left (srvrun_close_send). */
static int srvrun_wt_owner_live(const srvrun_conn* c, int offered, int owner) {
  return offered && srvrun_wt_is_active(c, owner);
}

/* The session slot a WT stream delivers to: the one it was offered to
 * (wt_session_slot, recorded at offer time), never a fresh first-active
 * lookup -- once that slot closes and an Extended CONNECT reuses it, a
 * recompute would hand one session's bytes to another
 * (draft-ietf-webtrans-http3-16 4.2/4.3: a stream carries its Session
 * ID). -1 when nothing may be delivered. */
int srvrun_wt_stream_owner(const srvrun_conn* c, int offered, int owner) {
  return srvrun_wt_owner_live(c, offered, owner) ? owner : -1;
}

/* Free a WT bidi slot whose stream has ended, owing the peer one stream of
 * bidi credit back if the stream was client-initiated (RFC 9000 2.1: the
 * low bit clear) -- a server-opened stream never consumed it. */
void srvrun_wt_bidi_slot_free(
    srvrun_conn* c, wired_srvloop_wt_stream_slot* slot) {
  c->wt_bidi_credit_owed += !(slot->stream_id & 1);
  srvrun_wtfc_release_bidi(c, slot);
  /* records the id as closed, so a late frame cannot reopen it */
  wired_srvloop_wt_slot_release(&c->l, slot->stream_id);
}
