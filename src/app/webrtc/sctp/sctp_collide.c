#include "app/webrtc/sctp/sctp_impl.h"

/* COOKIE ECHO and COOKIE ACK: RFC 9260 5.1.5, 5.2.4 to 5.2.6. */

static void sctp_established(sctp_call* c) {
  sctp* s        = c->s;
  s->state       = SCTP_ESTABLISHED;
  s->tm[SCTP_T1] = 0;
  s->errors      = 0;
  s->rto         = SCTP_RTO_INITIAL;
  sctp_hb_arm(c);
  sctp_pm_start(c);
  c->io->on_up(c->io->ctx);
}

static void sctp_ck_adopt_peer(sctp* s, const u32* w) {
  const sctp_peer p = {
      .tag  = w[SCTP_CK_PEER_TAG],
      .tsn  = w[SCTP_CK_PEER_TSN],
      .rwnd = w[SCTP_CK_RWND],
      .out  = (u16)(w[SCTP_CK_STREAMS] >> 16),
      .in   = (u16)w[SCTP_CK_STREAMS],
      .ext  = w[SCTP_CK_EXT],
  };
  sctp_tcb_peer(s, &p);
}

static int sctp_ck_drop(sctp_call* c, const u32* w) {
  (void)c;
  (void)w;
  return 0;
}

static int sctp_ck_new(sctp_call* c, const u32* w) {
  if (!sctp_rand_ties(c->s)) {
    return 0;
  }
  sctp_tcb_ours(c->s, w[SCTP_CK_MY_TAG], w[SCTP_CK_MY_TSN]);
  sctp_ck_adopt_peer(c->s, w);
  (void)sctp_add(c, SCTP_C_COOKIE_ACK, 0, 0);
  sctp_established(c);
  return 1;
}

/* Action A. */
static int sctp_ck_restart(sctp_call* c, const u32* w) {
  if (c->s->state == SCTP_SHUT_ACK_SENT) {
    sctp_add_shut_ack(c);
    sctp_add_error(c, SCTP_E_COOKIE_LATE, wired_span_of(0, 0));
    return 0;
  }
  sctp_die(c, SCTP_DOWN_RESTART);
  return sctp_ck_new(c, w);
}

static int sctp_ck_ack(sctp_call* c) {
  (void)sctp_add(c, SCTP_C_COOKIE_ACK, 0, 0);
  if (sctp_in(c->s, SCTP_IN_SETUP)) {
    sctp_established(c);
  }
  return 1;
}

/* Action B: the peer answered our INIT, then sent its own with another tag.
 * While our cookie is out, the rest comes from this cookie too. Once the
 * association stands, only the tag does: TSNs, window and extensions are in
 * use. */
static int sctp_ck_collide(sctp_call* c, const u32* w) {
  if (sctp_in(c->s, SCTP_IN_SETUP)) {
    sctp_ck_adopt_peer(c->s, w);
  }
  c->s->peer_tag = w[SCTP_CK_PEER_TAG];
  return sctp_ck_ack(c);
}

/* Action D. */
static int sctp_ck_dup(sctp_call* c, const u32* w) {
  (void)w;
  return sctp_ck_ack(c);
}

typedef int (*sctp_ck_fn)(sctp_call* c, const u32* w);

static int sctp_ck_tied(const sctp* s, const u32* w) {
  return w[SCTP_CK_TIE_MY] == s->tie[0] && w[SCTP_CK_TIE_PEER] == s->tie[1];
}

/* Table 12, by local tag match and peer tag match; C and whatever it does
 * not list are dropped. */
static sctp_ck_fn sctp_ck_action(const sctp* s, const u32* w) {
  static const sctp_ck_fn fn[2][2] = {
      {sctp_ck_restart, sctp_ck_drop}, {sctp_ck_collide, sctp_ck_dup}};
  int mine   = w[SCTP_CK_MY_TAG] == s->my_tag;
  int theirs = w[SCTP_CK_PEER_TAG] == s->peer_tag;
  if (s->state == SCTP_CLOSED) {
    return sctp_ck_new;
  }
  if (!(mine | theirs | sctp_ck_tied(s, w))) {
    return sctp_ck_drop;
  }
  return fn[mine][theirs];
}

static int sctp_ck_expired(const sctp_call* c, const u32* w) {
  u64 at = (u64)w[SCTP_CK_AT_HI] << 32 | w[SCTP_CK_AT_LO];
  return c->now - at > w[SCTP_CK_LIFE];
}

static int sctp_ck_stale(sctp_call* c, const u32* w) {
  static const u8 zero[4] = {0};
  sctp_drop(c);
  c->tag = w[SCTP_CK_PEER_TAG];
  c->sum = SCTP_SUM_CRC;
  sctp_add_error(c, SCTP_E_STALE, wired_span_of(zero, sizeof zero));
  sctp_flush(c);
  return 0;
}

static int sctp_ck_run(sctp_call* c, const u32* w) {
  sctp_ck_fn fn = sctp_ck_action(c->s, w);
  if (fn != sctp_ck_dup && sctp_ck_expired(c, w)) {
    return sctp_ck_stale(c, w);
  }
  return fn(c, w);
}

int sctp_on_cookie(sctp_call* c, const sctp_chunk* k, u32 tag) {
  u32 w[SCTP_CK_WORDS];
  if (!sctp_cookie_open(c->s, k->body, w) || w[SCTP_CK_MY_TAG] != tag) {
    return 0;
  }
  return sctp_ck_run(c, w);
}

int sctp_on_cookie_ack(sctp_call* c, const sctp_chunk* k) {
  (void)k;
  sctp_established(c);
  return 1;
}

int sctp_stale_cookie(wired_span body) {
  wired_span tlv;
  usz        off = 0;
  while (sctp_next_tlv(body, &off, &tlv)) {
    if (be_get_be16(tlv.p) == SCTP_E_STALE) {
      return 1;
    }
  }
  return 0;
}

/* 5.2.6: a new INIT, as often as T1 would send one. */
static void sctp_init_again(sctp_call* c) {
  c->s->state    = SCTP_COOKIE_WAIT;
  c->s->peer_tag = 0;
  c->s->peer0    = 0;
  sctp_send_init(c);
}

static int sctp_cookie_stale(const sctp* s, wired_span body) {
  return s->state == SCTP_COOKIE_ECHOED && sctp_stale_cookie(body);
}

int sctp_on_error(sctp_call* c, const sctp_chunk* k) {
  if (!sctp_cookie_stale(c->s, k->body)) {
    return 1;
  }
  if (!sctp_strike(c, SCTP_MAX_INIT)) {
    sctp_init_again(c);
  }
  return 0;
}
