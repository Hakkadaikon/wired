#include "common/bytes/util/be.h"
#include "common/bytes/util/bytes.h"
#include "common/platform/rng/rng.h"
#include "crypto/kdf/hkdf/hkdf.h"
#include "tls/handshake/core/tls/x25519.h"
#include "tls/handshake/roles/tcpserver/tlss_impl.h"

int tlss_init_seeded(tlss* t, const tlss_cfg* cfg, const u8 seed[64]) {
  sdrv_init_in in = *cfg->id;
  u8           pub[32];
  bytes_memset(t, 0, sizeof(*t));
  bytes_memcpy(t->srv_random, seed, 32);
  wired_x25519_base(pub, seed + 32);
  in.server_priv_x25519 = seed + 32;
  in.server_pub_x25519  = pub; /* view-ok: sdrv_init copies the key */
  sdrv_init(&t->drv, &in);
  sdrv_set_tcp(&t->drv, 1);
  sdrv_set_raw_alpns(&t->drv, cfg->alpns);
  sdrv_set_alpn_absent(&t->drv, cfg->alpn_absent);
  transcript_init(&t->tr);
  t->keylog_path = cfg->keylog_path;
  t->state       = TLSS_HANDSHAKE;
  return 1;
}

void tlss_init(tlss* t, const tlss_cfg* cfg) {
  u8 seed[64];
  if (!rng_bytes(seed, sizeof(seed))) {
    bytes_memset(t, 0, sizeof(*t));
    t->state = TLSS_ERR;
  } else {
    tlss_init_seeded(t, cfg, seed);
  }
  bytes_wipe(seed, sizeof(seed)); /* a failed read may be partial */
}

/* The bytes of the record being received: its header, then the whole
 * record once the header is in (and was checked); while final, what is
 * there already (no room). */
static usz tlss_want(const tlss* t) {
  if (!tlss_live(t)) {
    return t->rx_len;
  }
  if (t->rx_len < TLSREC_HDR) {
    return TLSREC_HDR;
  }
  return TLSREC_HDR + be_get_be16(t->rx + 3);
}

wired_mspan tlss_room(tlss* t) {
  return wired_mspan_of(t->rx + t->rx_len, tlss_want(t) - t->rx_len);
}

/* RFC 9846 5.1/5.2: a known content type and a length within the limit
 * of its kind (2^14 in plaintext, 2^14 + 256 protected); checked as soon
 * as the header is in, before the body is buffered. 0 accepts. */
static u8 tlss_hdr_alert(const u8* h) {
  static const u16 lim[4] = {
      TLSREC_PLAIN_MAX, TLSREC_PLAIN_MAX, TLSREC_PLAIN_MAX, TLSREC_CT_MAX};
  usz k = (usz)h[0] - TLSREC_CCS;
  if (k >= 4) {
    return TLSS_AL_UNEXPECTED_MESSAGE;
  }
  if (be_get_be16(h + 3) > lim[k]) {
    return TLSS_AL_RECORD_OVERFLOW;
  }
  return TLSS_AL_NONE;
}

/* 1 when rx holds a whole record whose header passed. */
static int tlss_whole(tlss* t) {
  u8 alert;
  if (t->rx_len < TLSREC_HDR) {
    return 0;
  }
  alert = tlss_hdr_alert(t->rx);
  if (alert != TLSS_AL_NONE) {
    return tlss_fail(t, alert);
  }
  return t->rx_len == tlss_want(t);
}

/* n more bytes in rx; more than tlss_room offered is a caller bug, not
 * the peer's: no alert. Nothing is processed once the state is final
 * (a partial record left behind by tlss_alert stays unread). */
static int tlss_fill(tlss* t, usz n) {
  if (!tlss_live(t) || n > tlss_room(t).n) {
    return tlss_fail(t, TLSS_AL_NONE);
  }
  t->rx_len += n;
  return 1;
}

int tlss_take(tlss* t, usz n, wired_obuf* out, wired_obuf* app) {
  tlss_io io = {out, app};
  if (tlss_fill(t, n) && tlss_whole(t)) {
    tlss_record(t, &io);
    t->rx_len = 0;
  }
  tlss_alert_flush(t, out);
  return t->state;
}

static int tlss_alert_due(const tlss* t) {
  return t->state == TLSS_ERR && t->alert != TLSS_AL_NONE && !t->wr_shut;
}

/* RFC 9846 7.3: under the write key once there is one (the flight
 * stage), else plaintext. */
static void tlss_alert_put(tlss* t, wired_span b, wired_obuf* out) {
  if (t->stage >= TLSS_ST_FIN) {
    tlsrec_seal(&t->wr, TLSREC_ALERT, b, out);
    return;
  }
  tlsrec_put_plain(TLSREC_ALERT, 3, b, out);
}

/* RFC 9846 6: a failed connection's secrets and keys are forgotten,
 * the handshake ones sdrv holds included (the transcript hash covers only
 * public messages). */
static void tlss_forget(tlss* t) {
  sdrv_discard_ecdhe(&t->drv);
  bytes_wipe(t->drv.hs_secret, sizeof(t->drv.hs_secret));
  bytes_wipe(t->drv.s_hs_traffic, sizeof(t->drv.s_hs_traffic));
  bytes_wipe(t->c_hs, sizeof(t->c_hs));
  bytes_wipe(t->c_ap, sizeof(t->c_ap));
  bytes_wipe(t->s_ap, sizeof(t->s_ap));
  bytes_wipe(&t->rd, sizeof(t->rd));
  bytes_wipe(&t->wr, sizeof(t->wr));
}

/* RFC 9846 6: error alerts are sent at level fatal (2); once the alert
 * is out (or none is due) a failed connection forgets its keys. */
void tlss_alert_flush(tlss* t, wired_obuf* out) {
  const u8 body[2] = {2, t->alert};
  if (tlss_alert_due(t)) {
    t->wr_shut = 1;
    tlss_alert_put(t, wired_span_of(body, 2), out);
  }
  if (t->state == TLSS_ERR) {
    tlss_forget(t);
  }
}

usz tlss_alert(tlss* t, u8 desc, wired_obuf* out) {
  usz before = out->len;
  if (!tlss_live(t)) {
    return 0;
  }
  tlss_fail(t, desc);
  tlss_alert_flush(t, out);
  return out->len - before;
}

wired_span tlss_alpn(const tlss* t) {
  if (t->drv.alpn != SALPN_RAW) {
    return wired_span_of(0, 0);
  }
  return t->drv.alpn_tok;
}

u8 tlss_last_alert(const tlss* t) { return t->last_alert; }

void tlss_derive(
    const tlss* t, const u8* secret, const char* label, u8 out[32]) {
  u8         h[32];
  hkdf_label l;
  transcript_hash(&t->tr, h);
  l = (hkdf_label){label, wired_cstr_len(label), wired_span_of(h, 32)};
  hkdf_expand_label(secret, &l, wired_mspan_of(out, 32));
}
