#include "tls/handshake/core/sdrv/sdrv_tcp_impl.h"
#include "tls/handshake/roles/eebuild/eebuild.h"

/* TLS 1.3 over TCP records (sdrv_set_tcp): the checks and choices that
 * differ from QUIC, each a one-branch predicate on s->tcp. */

void sdrv_set_tcp(sdrv* s, int on) { s->tcp = on != 0; }

void sdrv_set_alpn_absent(sdrv* s, const char* tok) { s->alpn_absent = tok; }

void sdrv_set_client_version(sdrv* s, u32 version) {
  s->client_version = version;
}

/* RFC 9001 8.2 / RFC 9000 7.3-7.4 / RFC 10069 2.1 / RFC 9368 4 / RFC 9287 3
 * / draft-ietf-quic-reliable-stream-reset-11 3: the
 * quic_transport_parameters gates, in SDRV_CH_GATES order. */
static const sdrv_ch_gate SDRV_TP_GATES[] = {
    sdrv_ch_require_tp_ext,        sdrv_ch_reject_dup_tp,
    sdrv_ch_check_client_tp,       sdrv_ch_check_iscid,
    sdrv_ch_check_max_path_id,     sdrv_ch_check_version_information,
    sdrv_ch_check_grease_quic_bit, sdrv_ch_check_reset_stream_at,
};

/* QUIC runs the transport-parameter gates; TCP has no such extension and
 * ignores one a client sends. */
int sdrv_ch_quic_tp(sdrv* s, const u8* ch_msg, usz ch_len) {
  if (s->tcp) {
    return 1;
  }
  return sdrv_ch_run_table(
      SDRV_TP_GATES, sizeof SDRV_TP_GATES / sizeof *SDRV_TP_GATES, s, ch_msg,
      ch_len);
}

/* The TCP record layer (tlsrec) speaks only TLS_AES_128_GCM_SHA256, and
 * cipher_select prefers it, so any other pick means it was not offered:
 * handshake_failure (alert 40). */
int sdrv_tcp_suite_ok(sdrv* s) {
  if (!s->tcp || s->cipher_suite == TLS_AES_128_GCM_SHA256) {
    return 1;
  }
  s->last_error = err_crypto(40);
  return 0;
}

/* The negotiated ALPN by [tcp][pick]: over TCP h3 and hq-interop are
 * refused (QUIC-only ids), leaving only the configured raw ids. */
const salpn_choice SDRV_ALPN_BY_MODE[2][4] = {
    {SALPN_NONE, SALPN_H3, SALPN_HQ, SALPN_RAW},
    {SALPN_NONE, SALPN_NONE, SALPN_NONE, SALPN_RAW},
};

static int sdrv_alpn_absent_taken(const sdrv* s) {
  return s->tcp && s->alpn_absent;
}

/* RFC 7301 3.2: no ALPN extension -- over TCP, the configured
 * sdrv_set_alpn_absent id stands in (a raw choice viewing alpn_absent);
 * otherwise SALPN_NONE stays and the flight refuses with alert 120. */
void sdrv_alpn_absent(sdrv* s) {
  if (!sdrv_alpn_absent_taken(s)) {
    return;
  }
  s->alpn = SALPN_RAW;
  s->alpn_tok =
      wired_span_of((const u8*)s->alpn_absent, wired_cstr_len(s->alpn_absent));
}

/* The ALPN came from sdrv_alpn_absent rather than the ClientHello. */
static int sdrv_alpn_implied(const sdrv* s) {
  return sdrv_alpn_absent_taken(s) &&
         s->alpn_tok.p == (const u8*)s->alpn_absent;
}

/* The EncryptedExtensions carries no quic_transport_parameters over TCP,
 * and no ALPN when the client sent none (RFC 7301 3.2). */
unsigned sdrv_tcp_ee_flags(const sdrv* s) {
  unsigned no_tp = s->tcp ? EEBUILD_NO_TP : 0;
  return no_tp | (sdrv_alpn_implied(s) ? EEBUILD_NO_ALPN : 0);
}
