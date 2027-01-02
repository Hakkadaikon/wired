#include "app/webrtc/sctp/sctp_impl.h"
#include "common/bytes/util/ct.h"
#include "common/platform/rng/rng.h"
#include "crypto/symmetric/hash/hash/hmac.h"

/* The State Cookie (RFC 9260 5.1.3): what the association needs, sealed
 * with HMAC-SHA-256. Nothing in it is secret: the tags are on the wire
 * anyway and the tie-tags are random. */

static void sctp_cookie_mac(const sctp* s, const u8* body, u8 mac[32]) {
  hmac_sha256(
      wired_span_of(s->key, sizeof s->key),
      wired_span_of(body, SCTP_CK_WORDS * 4), mac);
}

/* 5.1.3: a new key each hour. Cookies out under the old one die: the
 * peer's INIT retransmission gets a new one. */
static int sctp_cookie_rekey(sctp_call* c) {
  if (c->now - c->s->key_at < SCTP_KEY_LIFE) {
    return 1;
  }
  c->s->key_at = c->now;
  return rng_bytes(c->s->key, sizeof c->s->key);
}

int sctp_cookie_seal(sctp_call* c, u32* w, u8* out) {
  const sctp_cfg* cfg = &c->s->cfg;
  if (!sctp_cookie_rekey(c)) {
    return 0;
  }
  w[SCTP_CK_AT_HI] = (u32)(c->now >> 32);
  w[SCTP_CK_AT_LO] = (u32)c->now;
  w[SCTP_CK_LIFE]  = SCTP_COOKIE_LIFE;
  w[SCTP_CK_PORTS] = (u32)cfg->local_port << 16 | cfg->remote_port;
  for (usz i = 0; i < SCTP_CK_WORDS; i++) {
    be_put_be32(out + 4 * i, w[i]);
  }
  sctp_cookie_mac(c->s, out, out + SCTP_CK_WORDS * 4);
  return 1;
}

/* Authentic, and made for these ports (5.1.5 steps 1 to 3). */
static int sctp_cookie_true(const sctp* s, wired_span ck) {
  u8 mac[32];
  if (ck.n != SCTP_COOKIE_LEN) {
    return 0;
  }
  sctp_cookie_mac(s, ck.p, mac);
  return !ct_diff32(mac, ck.p + SCTP_CK_WORDS * 4);
}

static u32 sctp_cookie_ports(const sctp_cfg* cfg) {
  return (u32)cfg->local_port << 16 | cfg->remote_port;
}

int sctp_cookie_open(const sctp* s, wired_span ck, u32* w) {
  if (!sctp_cookie_true(s, ck)) {
    return 0;
  }
  for (usz i = 0; i < SCTP_CK_WORDS; i++) {
    w[i] = be_get_be32(ck.p + 4 * i);
  }
  return w[SCTP_CK_PORTS] == sctp_cookie_ports(&s->cfg);
}
