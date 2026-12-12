#include "tls/handshake/core/tls/newsessionticket.h"

#include "common/bytes/util/be.h"
#include "common/platform/rng/rng.h"
#include "tls/ext/tlsext/earlydata.h"
#include "tls/handshake/core/tls/handshake.h"

/* fixed prefix: ticket_lifetime(4) ticket_age_add(4) ticket_nonce_len(1)=1
 * ticket_nonce(1) ticket_len(2) ticket(sealed) -- extensions_len(2) plus any
 * extensions follow (put_nst_exts below). */
#define NST_PREFIX_LEN (4 + 4 + 1 + 1 + 2 + TICKET_SEALED_LEN)

/* RFC 9846 4.7.1: "Servers MUST NOT use any value greater than 604800
 * seconds (7 days)." Clamp rather than reject -- an over-long caller value
 * degrades to the RFC's own ceiling instead of failing the whole ticket. */
#define NST_MAX_LIFETIME_SECS 604800

static u32 nst_clamp_lifetime(u32 lifetime_secs) {
  return lifetime_secs > NST_MAX_LIFETIME_SECS ? NST_MAX_LIFETIME_SECS
                                               : lifetime_secs;
}

/* RFC 9846 4.7.1: ticket_age_add MUST be a fresh random value per ticket, so
 * an observer cannot correlate ticket_age across issuances. 0 when the RNG
 * fails. */
static int nst_random_age_add(u32* age_add) {
  u8  b[4] = {0};
  int ok   = rng_bytes(b, 4);
  *age_add = be_get_be32(b);
  return ok;
}

/* A fresh ticket_age_add, then the sealed ticket; 0 when either RNG draw
 * fails, so no ticket goes out. */
static int nst_seal(ticket* t, const u8 key[TICKET_KEY_LEN], u8* sealed) {
  return nst_random_age_add(&t->age_add) && ticket_seal(t, key, sealed);
}

static int nst_room(usz off, usz cap) {
  return off != 0 && cap - off >= NST_PREFIX_LEN + 2;
}

static void put_nst_prefix(
    u8* body, const ticket* t, u32 age_add, const u8* sealed) {
  usz i;
  be_put_be32(body, t->lifetime_secs);
  be_put_be32(body + 4, age_add);
  body[8] = 1; /* ticket_nonce_len */
  body[9] = t->ticket_nonce;
  be_put_be16(body + 10, TICKET_SEALED_LEN);
  for (i = 0; i < TICKET_SEALED_LEN; i++) {
    body[12 + i] = sealed[i];
  }
}

/* RFC 9846 4.3.10: extensions_len(2) followed by early_data(4+4) when
 * max_early_data_size is nonzero, or extensions_len(2)=0 alone otherwise.
 * Returns the bytes written (2 or 10). */
static usz put_nst_exts(u8* p, usz cap, u32 max_early_data_size) {
  wired_obuf eob;
  if (max_early_data_size == 0 || cap < 10) {
    be_put_be16(p, 0);
    return 2;
  }
  eob = obuf_of(p + 2, cap - 2);
  tlsext_early_data_nst(max_early_data_size, &eob);
  be_put_be16(p, (u16)eob.len);
  return 2 + eob.len;
}

usz tls_new_session_ticket_encode(
    u8*           out,
    usz           cap,
    const ticket* t,
    const u8      key[TICKET_KEY_LEN],
    u32           max_early_data_size) {
  u8     sealed[TICKET_SEALED_LEN];
  ticket sealed_t        = *t;
  usz    off             = hs_begin(out, cap, HS_NEW_SESSION_TICKET);
  sealed_t.lifetime_secs = nst_clamp_lifetime(t->lifetime_secs);
  if (!nst_room(off, cap) || !nst_seal(&sealed_t, key, sealed)) {
    return 0;
  }
  put_nst_prefix(out + off, &sealed_t, sealed_t.age_add, sealed);
  off += NST_PREFIX_LEN;
  off += put_nst_exts(out + off, cap - off, max_early_data_size);
  hs_finish(out, off);
  return off;
}

/* be16 read; the shared util only has the 32/64-bit loads (util/be.h). */
static u16 get_be16(const u8* p) { return (u16)(((u16)p[0] << 8) | p[1]); }

/* Whether type/body_len are a well-formed NewSessionTicket header carrying at
 * least the 11-byte prefix (with an empty ticket_nonce) before the ticket
 * bytes. */
static int nst_header_ok(u8 type, usz body_len) {
  return type == HS_NEW_SESSION_TICKET && body_len >= 11;
}

/* Whether body_len legitimately carries a TICKET_SEALED_LEN ticket
 * starting right after the 11 + nonce_len prefix. */
static int nst_ticket_fits(usz body_len, usz pre, usz ticket_len) {
  return ticket_len == TICKET_SEALED_LEN && body_len >= pre + ticket_len;
}

/* Body-level check + the sealed-ticket view, once the header parsed and
 * passed nst_header_ok. RFC 9846 4.7.1: ticket_nonce is opaque<0..255>, so
 * the ticket field sits after a variable-length nonce. */
static int nst_take_ticket(wired_span msg, usz body_len, wired_span* sealed) {
  usz pre = 11 + msg.p[4 + 8];
  if (body_len < pre) {
    return 0;
  }
  usz ticket_len = get_be16(msg.p + 4 + pre - 2);
  if (!nst_ticket_fits(body_len, pre, ticket_len)) {
    return 0;
  }
  *sealed = wired_span_of(msg.p + 4 + pre, ticket_len);
  return 1;
}

int tls_new_session_ticket_parse(wired_span msg, wired_span* sealed) {
  u8  type;
  usz body_len;
  if (hs_parse(msg, &type, &body_len) == 0) {
    return 0;
  }
  if (!nst_header_ok(type, body_len)) {
    return 0;
  }
  return nst_take_ticket(msg, body_len, sealed);
}
