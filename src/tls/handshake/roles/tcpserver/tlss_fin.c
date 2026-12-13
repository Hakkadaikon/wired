#include "common/bytes/util/bytes.h"
#include "common/platform/keylog/keylog.h"
#include "tls/handshake/core/tls/finished.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/master.h"
#include "tls/handshake/roles/tcpserver/tlss_impl.h"

/* NSS key log lines (the SSLKEYLOGFILE format) for the four traffic
 * secrets, when a path is configured; a failed write is ignored. */
static void tlss_keylog(const tlss* t, const u8 s_hs[32]) {
  const char* p = t->keylog_path;
  if (p == 0) {
    return;
  }
  wired_keylog_append(
      p, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", t->cli_random,
      wired_span_of(t->c_hs, 32));
  wired_keylog_append(
      p, "SERVER_HANDSHAKE_TRAFFIC_SECRET", t->cli_random,
      wired_span_of(s_hs, 32));
  wired_keylog_append(
      p, "CLIENT_TRAFFIC_SECRET_0", t->cli_random, wired_span_of(t->c_ap, 32));
  wired_keylog_append(
      p, "SERVER_TRAFFIC_SECRET_0", t->cli_random, wired_span_of(t->s_ap, 32));
}

/* RFC 9846 7.1: the application secrets over ClientHello..server
 * Finished (the transcript so far); the server writes under s_ap from
 * here on (0.5-RTT data, RFC 9846 2) and reads c_hs until the client
 * Finished. */
static void tlss_ap_keys(tlss* t, const u8* hs) {
  u8 master[32];
  tls_master_secret(hs, master);
  tlss_derive(t, master, "c ap traffic", t->c_ap);
  tlss_derive(t, master, "s ap traffic", t->s_ap);
  tlsrec_keys(&t->wr, t->s_ap);
  bytes_wipe(master, sizeof(master));
}

/* RFC 9846 7.1: the handshake traffic secrets over ClientHello..
 * ServerHello (7.3: read c_hs, write s_hs) and the flight sealed under
 * s_hs. sdrv's copies of the secrets are wiped once used. */
void tlss_keys(tlss* t, wired_span fl, wired_obuf* out) {
  const u8* hs;
  u8        s_hs[32];
  sdrv_handshake_secret(&t->drv, &hs);
  tlss_derive(t, hs, "c hs traffic", t->c_hs);
  tlss_derive(t, hs, "s hs traffic", s_hs);
  tlsrec_keys(&t->rd, t->c_hs);
  tlsrec_keys(&t->wr, s_hs);
  tlsrec_seal(&t->wr, TLSREC_HANDSHAKE, fl, out);
  transcript_add(&t->tr, fl.p, fl.n);
  tlss_ap_keys(t, hs);
  tlss_keylog(t, s_hs);
  bytes_wipe(s_hs, sizeof(s_hs));
  bytes_wipe(t->drv.hs_secret, sizeof(t->drv.hs_secret));
  bytes_wipe(t->drv.s_hs_traffic, sizeof(t->drv.s_hs_traffic));
  sdrv_discard_ecdhe(&t->drv);
  t->stage = TLSS_ST_FIN;
}

/* RFC 9846 4.5.3: a wrong verify_data is decrypt_error; the Finished
 * ends its record (5.1: the keys change). 0 accepts. */
static u8 tlss_fin_alert(const tlss* t, wired_span msg) {
  u8 h[32];
  if (msg.n != 4 + 32) {
    return TLSS_AL_DECODE_ERROR;
  }
  transcript_hash(&t->tr, h);
  return tls_finished_check(t->c_hs, h, msg.p + 4) ? tlss_boundary_alert(t)
                                                   : TLSS_AL_DECRYPT_ERROR;
}

int tlss_on_fin(tlss* t, wired_span msg, tlss_io* io) {
  u8 alert = tlss_fin_alert(t, msg);
  (void)io;
  if (alert != TLSS_AL_NONE) {
    return tlss_fail(t, alert);
  }
  tlsrec_keys(&t->rd, t->c_ap);
  bytes_wipe(t->c_hs, sizeof(t->c_hs));
  t->stage = TLSS_ST_DONE;
  t->state = TLSS_OPEN;
  return 1;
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

/* update_requested is answered unless the write side is closed (6.1). */
static int tlss_ku_answers(const tlss* t, wired_span msg) {
  return msg.p[4] == 1 && !t->wr_shut;
}

/* KeyUpdate(update_not_requested) under the old write key, then the
 * write key advances; without room the peer would wait forever, so the
 * connection fails. */
static int tlss_ku_answer(tlss* t, tlss_io* io) {
  static const u8 ku[5] = {HS_KEY_UPDATE, 0, 0, 1, 0};
  if (!tlsrec_seal(&t->wr, TLSREC_HANDSHAKE, wired_span_of(ku, 5), io->out)) {
    return tlss_fail(t, TLSS_AL_INTERNAL_ERROR);
  }
  tlsrec_ku_next(&t->wr, t->s_ap);
  return 1;
}

/* RFC 9846 4.7.3: every KeyUpdate advances the read key once. */
int tlss_on_ku(tlss* t, wired_span msg, tlss_io* io) {
  u8 alert = tlss_ku_alert(t, msg);
  if (alert != TLSS_AL_NONE) {
    return tlss_fail(t, alert);
  }
  tlsrec_ku_next(&t->rd, t->c_ap);
  if (tlss_ku_answers(t, msg)) {
    return tlss_ku_answer(t, io);
  }
  return 1;
}
