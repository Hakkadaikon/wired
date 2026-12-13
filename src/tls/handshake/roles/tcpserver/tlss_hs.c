#include "common/bytes/util/bytes.h"
#include "tls/ext/salpn/ch_ext.h"
#include "tls/handshake/core/hrr/hrr_build.h"
#include "tls/handshake/roles/tcpserver/tlss_impl.h"

/* A plaintext ChangeCipherSpec record and the overhead of a protected one
 * (header, inner type, AES-GCM tag; RFC 9846 5.2). */
#define TLSS_CCS_N (TLSREC_HDR + 1)
#define TLSS_SEAL_N (TLSREC_HDR + 1 + 16)

/* The alert sdrv recorded for its refusal (err_crypto: 0x100 | alert). */
static int tlss_drv_fail(tlss* t) {
  u8 alert = (u8)sdrv_last_error(&t->drv);
  return tlss_fail(t, alert ? alert : TLSS_AL_INTERNAL_ERROR);
}

/* RFC 9846 E.4: one dummy ChangeCipherSpec right after the first server
 * handshake record, only when the client sent a legacy_session_id (it is
 * then in middlebox compatibility mode). */
static void tlss_ccs(tlss* t, wired_obuf* out) {
  static const u8 one[1] = {1};
  if (t->ccs_sent || t->drv.client_sid_len == 0) {
    return;
  }
  tlsrec_put_plain(TLSREC_CCS, 3, wired_span_of(one, 1), out);
  t->ccs_sent = 1;
}

/* RFC 9846 4.2.4: the HelloRetryRequest; the transcript restarts as
 * message_hash(Hash(ClientHello1)) || HelloRetryRequest (4.1). */
static int tlss_hrr(tlss* t, tlss_io* io) {
  u8         hrr[256], mh[4 + 32];
  wired_obuf hb = obuf_of(hrr, sizeof(hrr));
  usz        mh_n;
  if (!sdrv_build_hrr(&t->drv, &hb) ||
      !obuf_fits(io->out, TLSREC_HDR + hb.len + TLSS_CCS_N)) {
    return tlss_fail(t, TLSS_AL_INTERNAL_ERROR);
  }
  mh_n = hrr_message_hash(t->drv.ch1_hash, 32, mh, sizeof(mh));
  transcript_init(&t->tr);
  transcript_add(&t->tr, mh, mh_n);
  transcript_add(&t->tr, hrr, hb.len);
  tlsrec_put_plain(TLSREC_HANDSHAKE, 3, wired_span_of(hrr, hb.len), io->out);
  tlss_ccs(t, io->out);
  t->stage = TLSS_ST_CH2;
  return 1;
}

/* RFC 9846 4.2.3: the ServerHello in plaintext, then the rest of the
 * flight (EncryptedExtensions..Finished, at most SDRV_FLIGHT_MAX =
 * TLSREC_PLAIN_MAX bytes) in one record under the server handshake key;
 * written whole or not at all. */
static int tlss_flight(tlss* t, tlss_io* io) {
  u8              sh[512];
  wired_obuf      shb = obuf_of(sh, sizeof(sh));
  wired_obuf      flb = obuf_of(t->fl, sizeof(t->fl));
  sdrv_flight_out fo  = {&shb, &flb};
  if (!sdrv_build_server_flight(&t->drv, t->srv_random, &fo)) {
    return tlss_drv_fail(t);
  }
  if (!obuf_fits(
          io->out, TLSREC_HDR + shb.len + TLSS_CCS_N + TLSS_SEAL_N + flb.len)) {
    return tlss_fail(t, TLSS_AL_INTERNAL_ERROR);
  }
  tlsrec_put_plain(TLSREC_HANDSHAKE, 3, wired_span_of(sh, shb.len), io->out);
  tlss_ccs(t, io->out);
  transcript_add(&t->tr, sh, shb.len);
  tlss_keys(t, wired_span_of(t->fl, flb.len), io->out);
  return 1;
}

/* An accepted ClientHello: a HelloRetryRequest the first time no usable
 * share was offered (never a second one: illegal_parameter, RFC 9846
 * 4.2.4), else the flight. */
static int tlss_ch_next(tlss* t, wired_span msg, tlss_io* io) {
  if (!sdrv_hrr_pending(&t->drv)) {
    transcript_add(&t->tr, msg.p, msg.n);
    return tlss_flight(t, io);
  }
  if (t->stage != TLSS_ST_CH) {
    return tlss_fail(t, TLSS_AL_ILLEGAL_PARAMETER);
  }
  return tlss_hrr(t, io);
}

/* RFC 9846 4.3.10: early_data is never accepted (no PSK over TCP), so
 * its offer only means 0-RTT records may follow and must be skipped. A
 * second ClientHello carries none (4.2.4), clearing the flag. */
static u8 tlss_offers_early(wired_span ch) {
  wired_span ext;
  return (u8)salpn_find_extension(ch, 0x002a, &ext);
}

/* RFC 9846 4.2.2 / 5.1: the ClientHello ends its record (the keys change
 * after it). */
int tlss_on_ch(tlss* t, wired_span msg, tlss_io* io) {
  u8 alert = tlss_boundary_alert(t);
  if (alert != TLSS_AL_NONE) {
    return tlss_fail(t, alert);
  }
  if (!sdrv_recv_client_hello(&t->drv, msg.p, msg.n)) {
    return tlss_drv_fail(t);
  }
  bytes_memcpy(t->cli_random, msg.p + 6, 32); /* header(4) version(2) */
  t->early = tlss_offers_early(msg);
  return tlss_ch_next(t, msg, io);
}
