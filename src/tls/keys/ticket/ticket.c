#include "tls/keys/ticket/ticket.h"

#include "common/bytes/util/be.h"
#include "common/platform/rng/rng.h"
#include "crypto/symmetric/aead/chacha/aead.h"

/* version(be32) || tp[](be64 each), the layout's tail. */
static void ticket_encode_tail(const ticket* t, u8* p) {
  be_put_be32(p, t->version);
  for (usz i = 0; i < STP_REMEMBERED_N; i++) {
    be_put_be64(p + 4 + 8 * i, t->tp[i]);
  }
}

static void ticket_decode_tail(const u8* p, ticket* t) {
  t->version = be_get_be32(p);
  for (usz i = 0; i < STP_REMEMBERED_N; i++) {
    t->tp[i] = be_get_be64(p + 4 + 8 * i);
  }
}

/* Serialize ticket into the fixed plaintext layout: secret ||
 * issued_at(be64) || lifetime_secs(be32) || age_add(be32) || alpn(1) ||
 * ticket_nonce(1) || suite(be16) || sni(32) || origin_at(be64) ||
 * version(be32) || tp[STP_REMEMBERED_N](be64 each). */
static void ticket_encode(const ticket* t, u8 out[TICKET_PLAIN_LEN]) {
  usz i;
  for (i = 0; i < TICKET_SECRET_LEN; i++) {
    out[i] = t->secret[i];
  }
  u8* ts = out + TICKET_SECRET_LEN;
  be_put_be64(ts, t->issued_at);
  be_put_be32(ts + 8, t->lifetime_secs);
  be_put_be32(ts + 12, t->age_add);
  ts[16] = t->alpn;
  ts[17] = t->ticket_nonce;
  be_put_be16(ts + 18, t->suite);
  for (i = 0; i < TICKET_SNI_LEN; i++) {
    ts[20 + i] = t->sni[i];
  }
  be_put_be64(ts + 20 + TICKET_SNI_LEN, t->origin_at);
  ticket_encode_tail(t, ts + 28 + TICKET_SNI_LEN);
}

static void ticket_decode(const u8 in[TICKET_PLAIN_LEN], ticket* t) {
  usz i;
  for (i = 0; i < TICKET_SECRET_LEN; i++) {
    t->secret[i] = in[i];
  }
  const u8* ts     = in + TICKET_SECRET_LEN;
  t->issued_at     = be_get_be64(ts);
  t->lifetime_secs = be_get_be32(ts + 8);
  t->age_add       = be_get_be32(ts + 12);
  t->alpn          = ts[16];
  t->ticket_nonce  = ts[17];
  t->suite         = be_get_be16(ts + 18);
  for (i = 0; i < TICKET_SNI_LEN; i++) {
    t->sni[i] = ts[20 + i];
  }
  t->origin_at = be_get_be64(ts + 20 + TICKET_SNI_LEN);
  ticket_decode_tail(ts + 28 + TICKET_SNI_LEN, t);
}

int ticket_seal(const ticket* t, const u8 key[TICKET_KEY_LEN], u8* out) {
  u8  plain[TICKET_PLAIN_LEN];
  u8* nonce = out;
  if (!rng_bytes(nonce, TICKET_NONCE_LEN)) {
    return 0;
  }
  ticket_encode(t, plain);

  chapoly_ctx c = {key, nonce, {0, 0}};
  chapoly_seal(
      &c, wired_span_of(plain, TICKET_PLAIN_LEN), out + TICKET_NONCE_LEN);
  return 1;
}

int ticket_open(wired_span in, const u8 key[TICKET_KEY_LEN], ticket* out) {
  if (in.n != TICKET_SEALED_LEN) {
    return 0;
  }

  const u8*   nonce    = in.p;
  const u8*   body     = in.p + TICKET_NONCE_LEN;
  usz         body_len = TICKET_PLAIN_LEN + TICKET_TAG_LEN;
  chapoly_ctx c        = {key, nonce, {0, 0}};

  u8 plain[TICKET_PLAIN_LEN];
  if (!chapoly_open(&c, wired_span_of(body, body_len), plain)) {
    return 0;
  }

  ticket_decode(plain, out);
  return 1;
}
