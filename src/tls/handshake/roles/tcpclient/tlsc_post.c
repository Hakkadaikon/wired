#include "common/bytes/util/bytes.h"
#include "crypto/kdf/hkdf/hkdf.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"

/* RFC 9846 4.7: the messages accepted after the handshake. */

/* RFC 9846 4.7.1: a NewSessionTicket is ignored (no resumption). */
int tlsc_on_nst(tlsc* c, wired_span msg, tlsc_io* io) {
  (void)c, (void)msg, (void)io;
  return 1;
}

/* RFC 9846 7.2: application_traffic_secret_N+1 = HKDF-Expand-Label(
 * application_traffic_secret_N, "traffic upd", "", 32) replaces secret,
 * and its key and iv (7.3) replace d's; the sequence number restarts
 * (5.3). Nothing of generation N is left. */
static void tlsc_ku_next(u8 secret[32], tlsrec_dir* d) {
  static const hkdf_label l = {"traffic upd", 11, {0, 0}};
  u8                      next[32];
  hkdf_expand_label(secret, &l, wired_mspan_of(next, sizeof(next)));
  bytes_memcpy(secret, next, sizeof(next));
  bytes_wipe(next, sizeof(next));
  tlsrec_keys(d, secret);
}

/* RFC 9846 4.7.3: the body is one byte (decode_error), 0 or 1
 * (illegal_parameter), and the message ends its record, because the
 * next record is under the new key (5.1). 0 accepts. */
static u8 tlsc_ku_alert(const tlsc* c, wired_span msg) {
  if (msg.n != 5) {
    return TLSC_AL_DECODE_ERROR;
  }
  if (msg.p[4] > 1) {
    return TLSC_AL_ILLEGAL_PARAMETER;
  }
  return tlsc_boundary_alert(c);
}

/* RFC 9846 4.7.3: update_requested (1) is answered unless the write side
 * is closed (6.1) or the answer would take the sending epoch past 2^48-1
 * (the request is then ignored). */
static int tlsc_ku_answers(const tlsc* c, wired_span msg) {
  return msg.p[4] == 1 && !c->wr_shut && c->wr_epoch < TLSC_KU_MAX;
}

/* RFC 9846 4.7.3: KeyUpdate(update_not_requested) under the old write
 * key (27 bytes); only then does the write key advance. A refused seal
 * (no room in out, the seal limit) fails the connection: the peer would
 * wait for the answer. */
static int tlsc_ku_answer(tlsc* c, tlsc_io* io) {
  static const u8 ku[5] = {HS_KEY_UPDATE, 0, 0, 1, 0};
  if (!tlsrec_seal(&c->wr, TLSREC_HANDSHAKE, wired_span_of(ku, 5), io->out)) {
    return tlsc_fail(c, TLSC_ERR, TLSC_AL_INTERNAL_ERROR);
  }
  tlsc_ku_next(c->c_ap, &c->wr);
  c->wr_epoch++;
  return 1;
}

/* RFC 9846 4.7.3: every KeyUpdate advances the receiving keys once; how
 * many the peer has made is not checked. */
int tlsc_on_ku(tlsc* c, wired_span msg, tlsc_io* io) {
  u8 alert = tlsc_ku_alert(c, msg);
  if (alert != TLSC_AL_NONE) {
    return tlsc_fail(c, TLSC_ERR, alert);
  }
  tlsc_ku_next(c->s_ap, &c->rd);
  if (!tlsc_ku_answers(c, msg)) {
    return 1;
  }
  return tlsc_ku_answer(c, io);
}
