#include "crypto/symmetric/aead/gcm/gcm.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/roles/tcpserver/tlss_impl.h"

/* After the handshake: KeyUpdate both ways (RFC 9846 4.7.3), the key
 * usage limit (5.5), application data and close_notify out (6.1). */

/* A protected record of n plaintext bytes (RFC 9846 5.2, no padding). */
#define TLSS_PROT(n) (TLSREC_HDR + (n) + 1 + GCM_TAG)

/* RFC 9846 4.7.3: KeyUpdate(update_not_requested) under the old write
 * key, then the write key advances. Returns the record length, 0 (no key
 * change) when out has no room. */
static usz tlss_ku_send(tlss* t, wired_obuf* out) {
  static const u8 ku[5] = {HS_KEY_UPDATE, 0, 0, 1, 0};
  usz n = tlsrec_seal(&t->wr, TLSREC_HANDSHAKE, wired_span_of(ku, 5), out);
  if (n != 0) {
    tlsrec_ku_next(&t->wr, t->s_ap);
    t->ku_answered = 1;
  }
  return n;
}

/* RFC 9846 4.7.3: request_update is 0 or 1 (else illegal_parameter) and
 * the KeyUpdate ends its record. 0 accepts. */
static u8 tlss_ku_alert(const tlss* t, wired_span msg) {
  if (msg.n != 5) {
    return TLSS_AL_DECODE_ERROR;
  }
  if (msg.p[4] > 1) {
    return TLSS_AL_ILLEGAL_PARAMETER;
  }
  return tlss_boundary_alert(t);
}

/* update_requested is answered unless the write side is closed (6.1)
 * or an answer already went out since our last application data
 * (4.7.3: a burst of requests gets one answer). */
static int tlss_ku_answers(const tlss* t, wired_span msg) {
  return msg.p[4] == 1 && !t->wr_shut && !t->ku_answered;
}

/* 0 when an answer is due and does not fit. */
static int tlss_ku_reply(tlss* t, wired_span msg, wired_obuf* out) {
  return !tlss_ku_answers(t, msg) || tlss_ku_send(t, out) != 0;
}

/* RFC 9846 4.7.3: every KeyUpdate advances the read key once; an answer
 * that does not fit fails the connection (the peer would wait forever). */
int tlss_on_ku(tlss* t, wired_span msg, tlss_io* io) {
  u8 alert = tlss_ku_alert(t, msg);
  if (alert != TLSS_AL_NONE) {
    return tlss_fail(t, alert);
  }
  tlsrec_ku_next(&t->rd, t->c_ap);
  if (!tlss_ku_reply(t, msg, io->out)) {
    return tlss_fail(t, TLSS_AL_INTERNAL_ERROR);
  }
  return 1;
}

static int tlss_wr_open(const tlss* t) { return tlss_keyed(t) && !t->wr_shut; }

/* RFC 9846 5.5: the record that would take the write key to
 * TLSREC_SEAL_LIMIT is a KeyUpdate instead, so the data goes under the
 * next key; both records must fit. close_notify and alerts skip this:
 * they are the last record and may use the last sequence number. */
static int tlss_rekey_fits(usz pt_n, const wired_obuf* out) {
  return pt_n <= TLSREC_PLAIN_MAX &&
         obuf_fits(out, TLSS_PROT(5) + TLSS_PROT(pt_n));
}

static int tlss_rekey(tlss* t, usz pt_n, wired_obuf* out) {
  if (t->wr.seq + 1 < TLSREC_SEAL_LIMIT) {
    return 1;
  }
  return tlss_rekey_fits(pt_n, out) && tlss_ku_send(t, out) != 0;
}

usz tlss_seal(tlss* t, wired_span pt, wired_obuf* out) {
  usz before = out->len, mid;
  if (!tlss_wr_open(t) || !tlss_rekey(t, pt.n, out)) {
    return 0;
  }
  mid = out->len; /* after a rekey KeyUpdate */
  tlsrec_seal(&t->wr, TLSREC_APPDATA, pt, out);
  t->ku_answered &= out->len == mid; /* data out: answer the next */
  return out->len - before;
}

/* RFC 9846 6.1: close_notify (0) at level warning (1). */
usz tlss_close(tlss* t, wired_obuf* out) {
  static const u8 body[2] = {1, 0};
  usz             n;
  if (!tlss_wr_open(t)) {
    return 0;
  }
  n          = tlsrec_seal(&t->wr, TLSREC_ALERT, wired_span_of(body, 2), out);
  t->wr_shut = n != 0;
  return n;
}
