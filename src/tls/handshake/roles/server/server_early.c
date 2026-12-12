#include "tls/handshake/roles/server/server_impl.h"

/* RFC 9001 4.9 / RFC 9846 7.1 (0.5-RTT) */
int wired_server_early_send_keys(wired_server* s) {
  if (s->phase != WIRED_SERVER_HS_FLIGHT_SENT) {
    return 0;
  }
  return srvfin_early_send_keys(&s->fin, s->tr, s->tr_through_flight);
}

/* At confirmation, once 1-RTT keys are installed. RFC 9001 4.9.3: the
 * 0-RTT keys must not outlive the switch. RFC 9846 F.1: the ECDHE private
 * key and shared secret go (srv_derive_hs, their only reader, ran before).
 * RFC 9846 7.1: resumption_secret = Derive-Secret(Main Secret,
 * "res master", ClientHello...client Finished) -- the transcript spans all
 * handshake messages through the CLIENT's Finished, not the server's. It is
 * kept for the tickets issued once confirmed; then F.1: nothing reads the
 * Handshake Secret, the server handshake traffic secret or the Main Secret
 * any more. The application traffic secrets (Key Update) and
 * exporter_secret stay. */
void server_retire_hs_secrets(wired_server* s) {
  derive_secret_in in;
  sdrv_discard_early_keys(&s->sdrv);
  sdrv_discard_ecdhe(&s->sdrv);
  in.secret   = s->sched.master;
  in.label    = wired_span_of((const u8*)"res master", 10);
  in.messages = wired_span_of(s->tr, s->tr_through_client_fin);
  in.suite    = s->sdrv.cipher_suite;
  tls_derive_secret(&in, s->res_secret);
  bytes_wipe(s->sdrv.hs_secret, sizeof s->sdrv.hs_secret);
  s->sdrv.hs_ready = 0; /* sdrv_handshake_secret refuses from now on */
  bytes_wipe(s->sdrv.s_hs_traffic, sizeof s->sdrv.s_hs_traffic);
  bytes_wipe(s->sched.master, sizeof s->sched.master);
}

int wired_server_resumption_secret(const wired_server* s, u8* out) {
  if (!wired_server_is_confirmed(s)) {
    return 0;
  }
  bytes_memcpy(out, s->res_secret, server_srv_hash(s)->len);
  return 1;
}

int wired_server_early_data_used(const wired_server* s) {
  return s->sdrv.early_data_accepted;
}

int wired_server_is_confirmed(const wired_server* s) {
  return s->phase == WIRED_SERVER_HS_CONFIRMED;
}

void wired_server_set_limits(
    wired_server* s,
    u64           max_data,
    u64           max_streams_bidi,
    u64           max_streams_uni,
    u64           max_datagram_frame_size) {
  s->sdrv.limits.max_data                = max_data;
  s->sdrv.limits.max_streams_bidi        = max_streams_bidi;
  s->sdrv.limits.max_streams_uni         = max_streams_uni;
  s->sdrv.limits.max_datagram_frame_size = max_datagram_frame_size;
}
