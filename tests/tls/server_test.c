#include "tls/handshake/roles/server/server.h"

#include "common/bytes/util/bytes.h"
#include "common/diag/error/codes.h"
#include "common/diag/error/error.h"
#include "crypto/kdf/keys/keyset.h"
#include "test.h"
#include "tls/ext/tlsext/preshared.h"
#include "tls/ext/tlsext/pskmodes.h"
#include "tls/handshake/core/tls/appkeys.h"
#include "tls/handshake/core/tls/binder.h"
#include "tls/handshake/core/tls/clienthello.h"
#include "tls/handshake/core/tls/finished.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/master.h"
#include "tls/handshake/core/tls/schedule.h"
#include "tls/handshake/core/tls/serverhello.h"
#include "tls/handshake/core/tls/transcript.h"
#include "tls/handshake/core/tls/x25519.h"
#include "tls/keys/schedule_drive/keyschedule.h"
#include "tls/keys/ticket/ticket.h"
#include "transport/conn/pnspace/crypto_stream/crypto_tx.h"

/* RFC 9846 4 / RFC 9001 4.1.2: drive the server orchestrator through a full
 * handshake by buffer injection (no socket): a real ClientHello, the server
 * flight, then a genuine vs. forged client Finished. The central safety
 * property is that a forged Finished promotes nothing. */

/* Test fixture: the bytes a client needs to forge a genuine Finished. */
struct srv_fix {
  wired_server s;
  u8           ch[512];
  usz          ch_len;
  u8           sh[256];
  usz          sh_len;
  u8           flight[2048];
  usz          flight_len;
  u8           srv_random[32];
  u8           cli_priv[32];
  u8           sh_pub[32];  /* server x25519 public from ServerHello */
  u8           cli_fin[64]; /* genuine client Finished message */
  usz          cli_fin_len;
};

/* Build a ClientHello with a real x25519 key_share and the given server_name
 * (sni.n 0 to omit) into f. */
static void make_client_hello_sni(struct srv_fix* f, wired_span sni) {
  u8 cli_pub[32];
  for (usz i = 0; i < 32; i++) {
    f->cli_priv[i]   = (u8)(i + 1);
    f->srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, f->cli_priv);
  f->ch_len = tls_client_hello(
      &(clienthello_in){f->srv_random, cli_pub, sni, wired_span_of(0, 0)},
      &(wired_obuf){f->ch, sizeof(f->ch), 0});
}

/* Build a ClientHello with a real x25519 key_share into f. */
static void make_client_hello(struct srv_fix* f) {
  make_client_hello_sni(f, wired_span_of(0, 0));
}

/* Bring the server to FLIGHT_SENT and capture the flight bytes. */
static void drive_to_flight(struct srv_fix* f) {
  u8 srv_priv[32], srv_pub[32], cert_seed[32];
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_seed[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);

  wired_server_init_in sin   = {srv_priv, srv_pub, cert_seed, 0, 0, 0, 0, 0};
  wired_obuf           sh_ob = obuf_of(f->sh, sizeof(f->sh));
  wired_obuf           fl_ob = obuf_of(f->flight, sizeof(f->flight));
  sdrv_flight_out      fo    = {&sh_ob, &fl_ob};
  wired_server_init(&f->s, &sin);
  CHECK(wired_server_recv_initial(&f->s, f->ch, f->ch_len) == 1);
  CHECK(f->s.phase == WIRED_SERVER_HS_CH_RECVD);
  CHECK(wired_server_build_flight(&f->s, f->srv_random, &fo) == 1);
  f->sh_len     = sh_ob.len;
  f->flight_len = fl_ob.len;
  CHECK(f->s.phase == WIRED_SERVER_HS_FLIGHT_SENT);
}

/* RFC 9846 4.5.3: compute the genuine client Finished the way the client does:
 * base key = client hs traffic secret over the transcript through ServerHello;
 * verify_data over the transcript hash through the server Finished. */
static void make_client_finished(struct srv_fix* f) {
  serverhello_out sh;
  u8              hs[32], c_traffic[32], th[32];
  transcript      tr;
  usz             off;
  CHECK(
      tls_parse_server_hello(wired_span_of(f->sh, f->sh_len), f->sh_pub, &sh));
  {
    u8 shared[32];
    wired_x25519(shared, f->cli_priv, f->sh_pub);
    tls_handshake_secret(shared, hs);
  }
  transcript_init(&tr);
  transcript_add(&tr, f->ch, f->ch_len);
  transcript_add(&tr, f->sh, f->sh_len);
  transcript_hash(&tr, th); /* through ServerHello */
  hkdf_label chl = {"c hs traffic", 12, {th, 32}};
  hkdf_expand_label(hs, &chl, wired_mspan_of(c_traffic, 32));
  transcript_add(&tr, f->flight, f->flight_len);
  transcript_hash(&tr, th); /* through server Finished */

  off = hs_begin(f->cli_fin, sizeof(f->cli_fin), HS_FINISHED);
  tls_finished_verify_data(c_traffic, th, f->cli_fin + off);
  f->cli_fin_len = off + TLS_VERIFY_DATA;
  hs_finish(f->cli_fin, f->cli_fin_len);
}

/* Wrap a TLS message as a CRYPTO-frame payload for wired_server_feed. */
static usz srv_wrap_crypto(const u8* msg, usz len, u8* out, usz cap) {
  usz                   n;
  wired_obuf            ob  = obuf_of(out, cap);
  crypto_stream_emit_in ein = {0, 256};
  if (!crypto_stream_emit(wired_span_of(msg, len), &ein, &ob)) {
    return 0;
  }
  n = ob.len;
  return n;
}

/* Happy path: CH -> flight -> good Finished -> confirmed -> HANDSHAKE_DONE. */
static void test_server_happy(void) {
  struct srv_fix f;
  u8             payload[256], hsdone[4];
  usz            plen;
  wired_obuf     hd_ob;
  make_client_hello(&f);
  drive_to_flight(&f);

  /* 1-RTT not armed, not confirmed at flight time. */
  CHECK(wired_server_is_confirmed(&f.s) == 0);
  {
    const initial_keys* k;
    CHECK(keyset_for_level(&f.s.keys, LEVEL_ONERTT, &k) == 0);
    CHECK(keyset_for_level(&f.s.keys, LEVEL_HANDSHAKE, &k) == 1);
  }

  make_client_finished(&f);
  plen = srv_wrap_crypto(f.cli_fin, f.cli_fin_len, payload, sizeof(payload));
  CHECK(plen != 0);
  CHECK(wired_server_feed(&f.s, payload, plen) == 1);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  CHECK(f.s.phase == WIRED_SERVER_HS_CONFIRMED);
  {
    const initial_keys* k;
    CHECK(keyset_for_level(&f.s.keys, LEVEL_ONERTT, &k) == 1);
  }

  /* HANDSHAKE_DONE exactly once, once a buffer can hold it. */
  hd_ob = obuf_of(hsdone, 0);
  CHECK(wired_server_handshake_done(&f.s, &hd_ob) == 0);
  hd_ob = obuf_of(hsdone, sizeof(hsdone));
  CHECK(wired_server_handshake_done(&f.s, &hd_ob) == 1);
  CHECK(hd_ob.len == 1 && hsdone[0] == 0x1e);
  CHECK(wired_server_handshake_done(&f.s, &hd_ob) == 0);
}

/* RFC 9846 F.1: the ECDHE private key and the shared secret are erased once
 * the handshake completes; until then the flight still holds them. */
static void test_server_ecdhe_wiped_on_confirm(void) {
  static const u8 zero[32] = {0};
  struct srv_fix  f;
  u8              payload[256];
  usz             plen;
  make_client_hello(&f);
  drive_to_flight(&f);
  CHECK(ct_diffn(f.s.sdrv.ecdhe_secret, zero, 32) != 0);
  CHECK(ct_diffn(f.s.sdrv.server_priv, zero, 32) != 0);
  make_client_finished(&f);
  plen = srv_wrap_crypto(f.cli_fin, f.cli_fin_len, payload, sizeof(payload));
  CHECK(wired_server_feed(&f.s, payload, plen) == 1);
  CHECK(f.s.phase == WIRED_SERVER_HS_CONFIRMED);
  CHECK(ct_diffn(f.s.sdrv.ecdhe_secret, zero, 32) == 0);
  CHECK(ct_diffn(f.s.sdrv.server_priv, zero, 32) == 0);
  {
    const initial_keys* k;
    CHECK(keyset_for_level(&f.s.keys, LEVEL_ONERTT, &k) == 1);
  }
}

/* RFC 9846 7.1: resumption_secret = Derive-Secret(Main Secret,
 * "res master", ClientHello..client Finished), recomputed from hs. */
static void srvt_res_secret(
    const u8 hs[32], const wired_server* s, u8 out[32]) {
  u8 master[32];
  tls_master_secret(hs, master);
  tls_derive_secret(
      &(derive_secret_in){
          master, wired_span_of((const u8*)"res master", 10),
          wired_span_of(s->tr, s->tr_through_client_fin),
          TLS_AES_128_GCM_SHA256},
      out);
}

/* RFC 9846 F.1: confirmation erases the Handshake Secret, the server
 * handshake traffic secret and the Main Secret; the application traffic
 * secrets (Key Update), exporter_secret and the resumption secret stay. */
static void test_server_hs_secrets_wiped_on_confirm(void) {
  static const u8 zero[32] = {0};
  struct srv_fix  f;
  u8              payload[256], res[32], hs[32], want[32];
  usz             plen;
  const u8*       left;
  make_client_hello(&f);
  drive_to_flight(&f);
  bytes_memcpy(hs, f.s.sdrv.hs_secret, 32);
  CHECK(ct_diffn(hs, zero, 32) != 0);
  CHECK(ct_diffn(f.s.sdrv.s_hs_traffic, zero, 32) != 0);
  make_client_finished(&f);
  plen = srv_wrap_crypto(f.cli_fin, f.cli_fin_len, payload, sizeof(payload));
  CHECK(wired_server_feed(&f.s, payload, plen) == 1);
  CHECK(f.s.phase == WIRED_SERVER_HS_CONFIRMED);
  CHECK(ct_diffn(f.s.sdrv.hs_secret, zero, 32) == 0);
  CHECK(sdrv_handshake_secret(&f.s.sdrv, &left) == 0);
  CHECK(ct_diffn(f.s.sdrv.s_hs_traffic, zero, 32) == 0);
  CHECK(ct_diffn(f.s.sched.master, zero, 32) == 0);
  CHECK(ct_diffn(f.s.sched.client_ap_secret, zero, 32) != 0);
  CHECK(ct_diffn(f.s.sched.server_ap_secret, zero, 32) != 0);
  CHECK(ct_diffn(f.s.sched.exporter_secret, zero, 32) != 0);
  CHECK(ct_diffn(f.s.ku_secret, zero, 32) != 0);
  CHECK(wired_server_resumption_secret(&f.s, res) == 1);
  CHECK(f.s.tr_through_client_fin == f.s.tr_through_flight + f.cli_fin_len);
  srvt_res_secret(hs, &f.s, want);
  CHECK(ct_diffn(res, want, 32) == 0);
  wired_server_close(&f.s); /* F.1.4: teardown takes it too */
  CHECK(ct_diffn(f.s.res_secret, zero, 32) == 0);
}

/* RFC 9001 4.6.1/9.2 + 4.9.3: the orchestrator exposes whether 0-RTT was
 * accepted (wired_server_early_data_used) and, the moment the client
 * Finished verifies and 1-RTT keys are installed, discards the cached 0-RTT
 * keys (zeroed, sdrv_early_keys refuses them) while the "used" answer
 * survives. Tearing the connection down then wipes the schedule's retained
 * exporter_secret (RFC 9846 F.1.4). The 0-RTT accept itself is
 * sdrv's (sdrv_test); here it is staged directly on the driver state. */
static void test_wired_server_exposes_early_data_used(void) {
  struct srv_fix f;
  u8             payload[256];
  usz            plen;
  initial_keys   ek;
  int            nonzero = 0;
  make_client_hello(&f);
  drive_to_flight(&f);
  CHECK(wired_server_early_data_used(&f.s) == 0);
  f.s.sdrv.early_data_accepted = 1;
  for (usz i = 0; i < sizeof(f.s.sdrv.early_keys.key); i++) {
    f.s.sdrv.early_keys.key[i] = (u8)(0x5a + i);
  }
  CHECK(wired_server_early_data_used(&f.s) == 1);
  CHECK(sdrv_early_keys(&f.s.sdrv, &ek) == 1);

  make_client_finished(&f);
  plen = srv_wrap_crypto(f.cli_fin, f.cli_fin_len, payload, sizeof(payload));
  CHECK(wired_server_feed(&f.s, payload, plen) == 1);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  CHECK(wired_server_early_data_used(&f.s) == 1);
  CHECK(sdrv_early_keys(&f.s.sdrv, &ek) == 0);
  for (usz i = 0; i < sizeof(f.s.sdrv.early_keys.key); i++) {
    CHECK(f.s.sdrv.early_keys.key[i] == 0);
  }

  for (usz i = 0; i < 32; i++) {
    nonzero |= f.s.sched.exporter_secret[i];
  }
  CHECK(nonzero != 0);
  f.s.fd = wired_udp_socket();
  CHECK(f.s.fd >= 0);
  wired_server_close(&f.s); /* closes the socket, then wipes */
  CHECK(f.s.fd == -1);
  for (usz i = 0; i < 32; i++) {
    CHECK(f.s.sched.exporter_secret[i] == 0);
  }
  {
    const u8* exp;
    CHECK(keysched_exporter_secret(&f.s.sched, &exp) == 0);
  }
}

/* RFC 9846 7.1: the resumption_secret folds the transcript through
 * the verified client Finished ONLY. Bytes smeared into the crypto stream
 * behind the Finished (a coalesced-datagram ClientHello retransmit landing
 * in the same reassembly, observed live in picoquic's handshakeloss run)
 * must not leak into that transcript: a connection that folded them issued
 * session tickets whose secret no client could ever match, and every later
 * resumption died on a binder mismatch (alert 40). */
static void test_server_finished_trailing_bytes_not_in_transcript(void) {
  struct srv_fix f;
  u8             junk[24], jpay[64], payload[256];
  usz            jlen, plen;
  make_client_hello(&f);
  drive_to_flight(&f);
  make_client_finished(&f);
  /* junk CRYPTO arrives FIRST, at the offset right behind the Finished */
  for (usz i = 0; i < sizeof junk; i++) {
    junk[i] = (u8)(0xa0 + i);
  }
  {
    crypto_stream_emit_in ein = {0, 256};
    wired_obuf            ob  = obuf_of(jpay, sizeof jpay);
    ein.base_offset           = f.cli_fin_len;
    CHECK(crypto_stream_emit(wired_span_of(junk, sizeof junk), &ein, &ob));
    jlen = ob.len;
  }
  CHECK(wired_server_feed(&f.s, jpay, jlen) == 0); /* prefix incomplete */
  plen = srv_wrap_crypto(f.cli_fin, f.cli_fin_len, payload, sizeof payload);
  CHECK(plen != 0);
  CHECK(wired_server_feed(&f.s, payload, plen) == 1);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  /* exactly the 4+32-byte Finished went into the transcript */
  CHECK(f.s.tr_through_client_fin - f.s.tr_through_flight == f.cli_fin_len);
}

/* One server flight computes the x25519 shared secret exactly once: the
 * connection's packet-protection key schedule reuses the secret sdrv already
 * derived for its flight. The expected 2 = drive_to_flight's own fixture
 * base-mult + that single ECDHE. */
static void test_server_single_ecdhe(void) {
  struct srv_fix f;
  make_client_hello(&f);
  x25519_mult_count = 0;
  drive_to_flight(&f);
  CHECK(x25519_mult_count == 2);
}

/* CENTRAL SAFETY: a forged client Finished promotes nothing. */
static void test_server_forged_finished(void) {
  struct srv_fix f;
  u8             payload[256], hsdone[4];
  usz            plen;
  wired_obuf     hd_ob;
  make_client_hello(&f);
  drive_to_flight(&f);
  make_client_finished(&f);
  f.cli_fin[4] ^= 0x01; /* tamper verify_data */

  plen = srv_wrap_crypto(f.cli_fin, f.cli_fin_len, payload, sizeof(payload));
  CHECK(wired_server_feed(&f.s, payload, plen) == 0);
  CHECK(wired_server_is_confirmed(&f.s) == 0);
  CHECK(f.s.phase == WIRED_SERVER_HS_FLIGHT_SENT);
  {
    const initial_keys* k;
    CHECK(keyset_for_level(&f.s.keys, LEVEL_ONERTT, &k) == 0);
  }
  hd_ob = obuf_of(hsdone, sizeof(hsdone));
  CHECK(wired_server_handshake_done(&f.s, &hd_ob) == 0);
}

/* Forbidden order: flight before the ClientHello is refused, no Handshake key.
 */
static void test_server_flight_before_ch(void) {
  struct srv_fix       f;
  u8                   srv_priv[32], srv_pub[32], cert_seed[32];
  u8                   sh[256], flight[2048], rnd[32];
  wired_obuf           sh_ob = obuf_of(sh, sizeof(sh));
  wired_obuf           fl_ob = obuf_of(flight, sizeof(flight));
  sdrv_flight_out      fo    = {&sh_ob, &fl_ob};
  wired_server_init_in sin;
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_seed[i] = (u8)(0x80 + i);
    rnd[i]       = (u8)i;
  }
  wired_x25519_base(srv_pub, srv_priv);
  sin = (wired_server_init_in){srv_priv, srv_pub, cert_seed, 0, 0, 0, 0, 0};
  wired_server_init(&f.s, &sin);
  CHECK(wired_server_build_flight(&f.s, rnd, &fo) == 0);
  {
    const initial_keys* k;
    CHECK(keyset_for_level(&f.s.keys, LEVEL_HANDSHAKE, &k) == 0);
  }
}

/* RFC 9000 17.4: wired_server_init draws this connection's spin decision
 * and disabled-state random value (sentinel 7 becomes a 0/1 draw). */
static void test_server_init_draws_spin(void) {
  static struct srv_fix f;
  u8                    priv[32] = {1}, pub[32], seed[32] = {2};
  wired_server_init_in  sin = {priv, pub, seed, 0, 0, 0, 0, 0};
  wired_x25519_base(pub, priv);
  f.s.spin_off[0]  = 7;
  f.s.spin_rand[0] = 7;
  wired_server_init(&f.s, &sin);
  CHECK(f.s.spin_off[0] == 0 || f.s.spin_off[0] == 1);
  CHECK(f.s.spin_rand[0] == 0 || f.s.spin_rand[0] == 1);
}

/* Forbidden order: a client Finished before the flight is rejected. */
static void test_server_fin_before_flight(void) {
  struct srv_fix f;
  u8             payload[256];
  usz            plen;
  make_client_hello(&f);
  {
    u8                   srv_priv[32], srv_pub[32], cert_seed[32];
    wired_server_init_in sin;
    for (usz i = 0; i < 32; i++) {
      srv_priv[i]  = (u8)(0x40 + i);
      cert_seed[i] = (u8)(0x80 + i);
    }
    wired_x25519_base(srv_pub, srv_priv);
    sin = (wired_server_init_in){srv_priv, srv_pub, cert_seed, 0, 0, 0, 0, 0};
    wired_server_init(&f.s, &sin);
    CHECK(wired_server_recv_initial(&f.s, f.ch, f.ch_len) == 1);
  }
  /* still CH_RECVD: any Finished-like payload must not promote */
  {
    u8  fin[40];
    usz off = hs_begin(fin, sizeof(fin), HS_FINISHED);
    for (usz i = 0; i < 32; i++) {
      fin[off + i] = 0;
    }
    hs_finish(fin, off + 32);
    plen = srv_wrap_crypto(fin, off + 32, payload, sizeof(payload));
  }
  CHECK(wired_server_feed(&f.s, payload, plen) == 0);
  CHECK(wired_server_is_confirmed(&f.s) == 0);
  CHECK(f.s.phase == WIRED_SERVER_HS_CH_RECVD);
}

/* Concatenate the raw transcript through the server Finished into buf. */
static usz client_transcript(struct srv_fix* f, u8* buf) {
  usz n = 0, i;
  for (i = 0; i < f->ch_len; i++) {
    buf[n++] = f->ch[i];
  }
  for (i = 0; i < f->sh_len; i++) {
    buf[n++] = f->sh[i];
  }
  for (i = 0; i < f->flight_len; i++) {
    buf[n++] = f->flight[i];
  }
  return n;
}

/* Derive the application keys the way the client does: master secret from the
 * shared ECDHE, then app_keys over the raw transcript through the server
 * Finished (CH..SH..server flight) — never the client Finished. */
static void client_ap_keys(
    struct srv_fix* f, int is_server, initial_keys* out) {
  u8  shared[32], hs[32], master[32], tr[3072];
  usz tlen;
  wired_x25519(shared, f->cli_priv, f->sh_pub);
  tls_handshake_secret(shared, hs);
  tls_master_secret(hs, master);
  tlen = client_transcript(f, tr);
  tls_app_keys(
      &(app_keys_in){master, wired_span_of(tr, tlen), is_server, 0}, out);
}

/* Whole key material (key+iv+hp) is identical. */
static int ap_keys_eq(const initial_keys* a, const initial_keys* b) {
  const u8 *pa = (const u8*)a, *pb = (const u8*)b;
  int       diff = 0;
  for (usz i = 0; i < sizeof(initial_keys); i++) {
    diff |= pa[i] ^ pb[i];
  }
  return diff == 0;
}

/* The server's installed AP keys for one direction equal the client's. */
static void check_dir_matches(struct srv_fix* f, int which, int is_server) {
  const initial_keys* got;
  initial_keys        want;
  CHECK(keysched_get(&f->s.sched, which, &got) == 1);
  client_ap_keys(f, is_server, &want);
  CHECK(ap_keys_eq(got, &want));
}

/* RFC 9846 7.1: server and client reach the SAME 1-RTT keys. The server must
 * derive over the server Finished, not the client Finished, or these diverge
 * and curl's 1-RTT cannot be decrypted. */
static void test_server_ap_keys_match_client(void) {
  struct srv_fix f;
  u8             payload[256];
  usz            plen;
  make_client_hello(&f);
  drive_to_flight(&f);
  make_client_finished(&f);
  plen = srv_wrap_crypto(f.cli_fin, f.cli_fin_len, payload, sizeof(payload));
  CHECK(wired_server_feed(&f.s, payload, plen) == 1);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  check_dir_matches(&f, KS_SERVER_AP, 1);
  check_dir_matches(&f, KS_CLIENT_AP, 0);
}

/* Init a server driver with the same fixed self-signed key material
 * drive_to_flight uses (cert SAN "localhost"), without driving a ClientHello
 * through it. */
static void init_plain_server(wired_server* s) {
  u8                   srv_priv[32], srv_pub[32], cert_seed[32];
  wired_server_init_in sin;
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_seed[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  sin = (wired_server_init_in){srv_priv, srv_pub, cert_seed, 0, 0, 0, 0, 0};
  wired_server_init(s, &sin);
}

/* RFC 6066 3: a ClientHello naming a host the certificate does not cover is
 * rejected by wired_server_recv_initial, with last_error carrying
 * unrecognized_name -- the wiring server.c's doc says a caller MAY add. */
static void test_server_sni_mismatch_rejected(void) {
  struct srv_fix f;
  const u8       host[] = "unrelated.example";
  make_client_hello_sni(&f, wired_span_of(host, sizeof(host) - 1));
  init_plain_server(&f.s);
  CHECK(wired_server_recv_initial(&f.s, f.ch, f.ch_len) == 0);
  CHECK(f.s.phase == WIRED_SERVER_HS_INITIAL);
  CHECK(sdrv_last_error(&f.s.sdrv) == err_crypto(TLS_ALERT_UNRECOGNIZED_NAME));
}

/* A server_name matching the self-signed cert's "localhost" SAN is accepted
 * (regression: enforce_sni must not reject a genuine match). */
static void test_server_sni_match_accepted(void) {
  struct srv_fix f;
  const u8       host[] = "localhost";
  make_client_hello_sni(&f, wired_span_of(host, sizeof(host) - 1));
  init_plain_server(&f.s);
  CHECK(wired_server_recv_initial(&f.s, f.ch, f.ch_len) == 1);
  CHECK(f.s.phase == WIRED_SERVER_HS_CH_RECVD);
}

/* No server_name offered is accepted (regression: RFC 6066 3 absent is not a
 * mismatch). */
static void test_server_sni_absent_accepted(void) {
  struct srv_fix f;
  make_client_hello(&f);
  init_plain_server(&f.s);
  CHECK(wired_server_recv_initial(&f.s, f.ch, f.ch_len) == 1);
  CHECK(f.s.phase == WIRED_SERVER_HS_CH_RECVD);
}

/* ClientHello.random (RFC 9846 4.2.2) is recorded verbatim off ch_msg. */
static void test_server_records_client_random(void) {
  struct srv_fix f;
  make_client_hello(&f);
  drive_to_flight(&f);
  /* ch_msg layout (RFC 9846 4.2.2): 4-byte handshake header, then
   * legacy_version(2), then random(32) -- offset 6. */
  for (usz i = 0; i < 32; i++) {
    CHECK(f.s.client_random[i] == f.ch[6 + i]);
  }
}

#include "test_sys.h"
#define SRVT_AT_FDCWD (-100)
static const char srvt_keylog_path[] = "build/server_keylog_test.tmp";

static void srvt_keylog_unlink(void) {
  syscall3(TEST_SYS_unlinkat, SRVT_AT_FDCWD, srvt_keylog_path, 0);
}

/* No keylog path set (the default): a verified Finished writes nothing. */
static void test_server_no_keylog_path_writes_nothing(void) {
  struct srv_fix f;
  u8             payload[256];
  usz            plen;
  make_client_hello(&f);
  drive_to_flight(&f);
  make_client_finished(&f);
  plen = srv_wrap_crypto(f.cli_fin, f.cli_fin_len, payload, sizeof(payload));
  srvt_keylog_unlink();
  CHECK(wired_server_feed(&f.s, payload, plen) == 1);
  {
    u8  out[8] = {0};
    ssz n = wired_fio_read(srvt_keylog_path, wired_mspan_of(out, sizeof out));
    CHECK(n < 0); /* file never created */
  }
}

/* A keylog path set before the flight: a verified Finished appends the key
 * log, led by CLIENT_HANDSHAKE_TRAFFIC_SECRET keyed by ClientHello.random
 * (the full label set is pinned in tests/tls/keylog_test.c). */
static void test_server_keylog_path_writes_line(void) {
  struct srv_fix f;
  u8             payload[256];
  usz            plen;
  make_client_hello(&f);
  drive_to_flight(&f);
  wired_server_set_keylog_path(&f.s, srvt_keylog_path);
  make_client_finished(&f);
  plen = srv_wrap_crypto(f.cli_fin, f.cli_fin_len, payload, sizeof(payload));
  srvt_keylog_unlink();
  CHECK(wired_server_feed(&f.s, payload, plen) == 1);
  {
    u8  out[1024] = {0}; /* all five lines, ~800 bytes */
    ssz n = wired_fio_read(srvt_keylog_path, wired_mspan_of(out, sizeof out));
    const char label[] = "CLIENT_HANDSHAKE_TRAFFIC_SECRET";
    usz        label_n = sizeof(label) - 1;
    CHECK(n > 0);
    for (usz i = 0; i < label_n; i++) {
      CHECK(out[i] == (u8)label[i]);
    }
    CHECK(out[label_n] == ' ');
    CHECK(out[label_n + 1] == 'a' && out[label_n + 2] == '0'); /* ch[6]=0xa0 */
  }
  srvt_keylog_unlink();
}

/* PSK-resumption round trip through the connection-level key schedule
 * (keyschedule.c/server.c), not just sdrv's own flight (already covered by
 * tests/tls/sdrv_test.c's PSK fixtures). A resumption ClientHello carries a
 * pre_shared_key identifying a ticket sealed under the same ticket_key the
 * server was initialized with, with a correctly computed binder. */
/* RFC 9846 4.7.1: mirrors sdrv.c's sdrv_psk_from_ticket_secret -- the PSK a
 * ticket offers is HKDF-Expand-Label(resumption_secret,
 * "resumption", ticket_nonce, 32), ticket_nonce the single byte 0x00. */
static void srvt_psk_from_res_master(
    const u8 res_master_secret[TICKET_SECRET_LEN], u8 psk_out[32]) {
  static const u8 nonce[1] = {0};
  hkdf_label      l        = {"resumption", 10, {nonce, 1}};
  hkdf_expand_label(res_master_secret, &l, wired_mspan_of(psk_out, 32));
}

typedef struct {
  u8 ticket_key[TICKET_KEY_LEN];
  u8 secret[TICKET_SECRET_LEN]; /* resumption_secret */
  u8 psk[32];                   /* HKDF-Expand-Label(secret, ...) */
  u8 sealed[TICKET_SEALED_LEN];
} srvt_psk_fixture;

static void srvt_psk_fixture_init(srvt_psk_fixture* f) {
  ticket t    = {{0}, 0, 7200,      0,  0, 0, TLS_AES_128_GCM_SHA256,
                 {0}, 0, VERSION_1, {0}};
  t.issued_at = wired_clock_epoch_secs(); /* within its lifetime */
  for (usz i = 0; i < TICKET_KEY_LEN; i++) {
    f->ticket_key[i] = (u8)(0xd0 + i);
  }
  for (usz i = 0; i < TICKET_SECRET_LEN; i++) {
    f->secret[i] = (u8)(0x60 + i);
    t.secret[i]  = f->secret[i];
  }
  srvt_psk_from_res_master(f->secret, f->psk);
  ticket_seal(&t, f->ticket_key, f->sealed);
}

/* Append psk_key_exchange_modes then a pre_shared_key extension (single
 * identity/binder) to a ClientHello previously built by make_client_hello
 * (same fixed extensions layout as sdrv_test.c's sdrv_test_append_psk: no
 * session_id, one cipher suite). RFC 9846 4.3.9: pre_shared_key requires a
 * qualifying psk_key_exchange_modes, so that goes first, keeping
 * pre_shared_key the last extension (4.3.11). Sets *psk_ext_off to
 * pre_shared_key's own TLV offset (header included). */
static usz srvt_psk_append(
    u8*                  out,
    usz                  out_cap,
    const u8*            ch,
    usz                  ch_len,
    const tlsext_psk_in* psk,
    usz*                 psk_ext_off) {
  usz        exts_len_off = 45; /* see sdrv_test.c's sdrv_test_append_psk */
  usz        old_exts_len;
  u8         modes[8], scratch[320];
  usz        modes_len;
  wired_obuf eob = obuf_of(scratch, sizeof(scratch));
  if (!tlsext_psk_modes(modes, sizeof(modes), &modes_len)) {
    return 0;
  }
  if (!tlsext_pre_shared_key(psk, &eob)) {
    return 0;
  }
  if (ch_len + modes_len + eob.len > out_cap) {
    return 0;
  }
  for (usz i = 0; i < ch_len; i++) {
    out[i] = ch[i];
  }
  old_exts_len = (usz)out[exts_len_off] << 8 | out[exts_len_off + 1];
  for (usz i = 0; i < modes_len; i++) {
    out[ch_len + i] = modes[i];
  }
  *psk_ext_off = ch_len + modes_len;
  for (usz i = 0; i < eob.len; i++) {
    out[ch_len + modes_len + i] = scratch[i];
  }
  be_put_be16(out + exts_len_off, (u16)(old_exts_len + modes_len + eob.len));
  hs_finish(out, ch_len + modes_len + eob.len);
  return ch_len + modes_len + eob.len;
}

/* RFC 9846 4.3.11.2 truncation point, see sdrv.c's sdrv_psk_truncate. */
static usz srvt_psk_truncate_len(usz psk_ext_off, usz id_len) {
  return psk_ext_off + 12 + id_len;
}

/* Build a resumption ClientHello (a plain one, plus a valid pre_shared_key
 * offering f's ticket with a correctly computed binder) into ch2/ch2_len
 * (ch2_cap bytes available at ch2). */
static void make_psk_client_hello(
    struct srv_fix*         f,
    const srvt_psk_fixture* pf,
    u8*                     ch2,
    usz                     ch2_cap,
    usz*                    ch2_len) {
  u8  binder[HKDF_PRK];
  usz psk_ext_off, trunc_len;
  make_client_hello(f);
  {
    u8            zero_binder[HKDF_PRK] = {0};
    tlsext_psk_in psk                   = {
        wired_span_of(pf->sealed, sizeof(pf->sealed)), 0,
        wired_span_of(zero_binder, sizeof(zero_binder))};
    *ch2_len =
        srvt_psk_append(ch2, ch2_cap, f->ch, f->ch_len, &psk, &psk_ext_off);
    CHECK(*ch2_len != 0);
  }
  trunc_len = srvt_psk_truncate_len(psk_ext_off, sizeof(pf->sealed));
  tls_binder_compute(pf->psk, wired_span_of(ch2, trunc_len), binder);
  {
    tlsext_psk_in psk = {
        wired_span_of(pf->sealed, sizeof(pf->sealed)), 0,
        wired_span_of(binder, sizeof(binder))};
    *ch2_len =
        srvt_psk_append(ch2, ch2_cap, f->ch, f->ch_len, &psk, &psk_ext_off);
    CHECK(*ch2_len != 0);
  }
}

/* Bring the server to FLIGHT_SENT from a resumption ClientHello, with
 * resumption enabled via ticket_key. Mirrors drive_to_flight. */
static void drive_psk_to_flight(
    struct srv_fix* f, const srvt_psk_fixture* pf, const u8* ch2, usz ch2_len) {
  u8 srv_priv[32], srv_pub[32], cert_seed[32];
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_seed[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);

  wired_server_init_in sin   = {srv_priv, srv_pub, cert_seed, 0,
                                0,        0,       0,         pf->ticket_key};
  wired_obuf           sh_ob = obuf_of(f->sh, sizeof(f->sh));
  wired_obuf           fl_ob = obuf_of(f->flight, sizeof(f->flight));
  sdrv_flight_out      fo    = {&sh_ob, &fl_ob};
  wired_server_init(&f->s, &sin);
  CHECK(wired_server_recv_initial(&f->s, ch2, ch2_len) == 1);
  CHECK(f->s.sdrv.psk_accepted == 1);
  CHECK(wired_server_build_flight(&f->s, f->srv_random, &fo) == 1);
  f->sh_len     = sh_ob.len;
  f->flight_len = fl_ob.len;
  /* Fill f->sh_pub from the real ServerHello: the PSK key-match tests read
   * it directly (without going through make_client_finished_psk, which is
   * where the plain flow first parses it). */
  {
    serverhello_out shp;
    CHECK(tls_parse_server_hello(
        wired_span_of(f->sh, f->sh_len), f->sh_pub, &shp));
  }
  /* client_transcript/make_client_finished below must hash the PSK
   * ClientHello actually folded into the server's transcript, not the
   * plain f->ch make_psk_client_hello started from. */
  CHECK(ch2_len <= sizeof(f->ch));
  f->ch_len = ch2_len;
  for (usz i = 0; i < ch2_len; i++) {
    f->ch[i] = ch2[i];
  }
}

/* Same as make_client_finished, but for a PSK-resumption ClientHello: base
 * key = client hs traffic secret over the PSK-branch Handshake Secret (RFC
 * 9846 7.1: Early = HKDF-Extract(0, PSK)). Otherwise identical. */
static void make_client_finished_psk(
    struct srv_fix* f, const srvt_psk_fixture* pf) {
  serverhello_out sh;
  u8              hs[32], c_traffic[32], th[32];
  transcript      tr;
  usz             off;
  CHECK(
      tls_parse_server_hello(wired_span_of(f->sh, f->sh_len), f->sh_pub, &sh));
  {
    u8 shared[32];
    wired_x25519(shared, f->cli_priv, f->sh_pub);
    tls_handshake_secret_psk(pf->psk, shared, hs);
  }
  transcript_init(&tr);
  transcript_add(&tr, f->ch, f->ch_len);
  transcript_add(&tr, f->sh, f->sh_len);
  transcript_hash(&tr, th); /* through ServerHello */
  hkdf_label chl = {"c hs traffic", 12, {th, 32}};
  hkdf_expand_label(hs, &chl, wired_mspan_of(c_traffic, 32));
  transcript_add(&tr, f->flight, f->flight_len);
  transcript_hash(&tr, th); /* through server Finished */

  off = hs_begin(f->cli_fin, sizeof(f->cli_fin), HS_FINISHED);
  tls_finished_verify_data(c_traffic, th, f->cli_fin + off);
  f->cli_fin_len = off + TLS_VERIFY_DATA;
  hs_finish(f->cli_fin, f->cli_fin_len);
}

/* Derive the application keys the way a resuming client does: PSK-branch
 * Handshake Secret (RFC 9846 7.1: Early = HKDF-Extract(0, PSK)) from the
 * shared ECDHE and the ticket's resumption secret, then Main Secret and
 * app_keys over the raw transcript through the server Finished -- the PSK
 * counterpart of client_ap_keys above. */
static void client_ap_keys_psk(
    struct srv_fix*         f,
    const srvt_psk_fixture* pf,
    int                     is_server,
    initial_keys*           out) {
  u8  shared[32], hs[32], master[32], tr[3072];
  usz tlen;
  wired_x25519(shared, f->cli_priv, f->sh_pub);
  tls_handshake_secret_psk(pf->psk, shared, hs);
  tls_master_secret(hs, master);
  tlen = client_transcript(f, tr);
  tls_app_keys(
      &(app_keys_in){master, wired_span_of(tr, tlen), is_server, 0}, out);
}

/* A PSK-accepted connection's Handshake Secret (recomputed the RFC
 * 9846 7.1 PSK way from the accepted ticket's secret + the real ECDHE) must
 * equal BOTH sdrv's own internal Handshake Secret (used to build sdrv's
 * flight, sdrv_flight.c's sdrv_flight_derive_secret) AND, downstream, the
 * connection's real application traffic keys the server actually installs --
 * proving server.c's srv_advance_handshake branch and keyschedule.c's PSK entry
 * point are wired to the identical ecdhe/transcript sdrv used, not a
 * silently diverging computation. */
static void test_server_psk_accepted_keys_match_client(void) {
  struct srv_fix   f;
  srvt_psk_fixture pf;
  u8               ch2[800];
  usz              ch2_len;
  u8               payload[256];
  usz              plen;
  const u8*        sdrv_hs;
  u8               want_hs[32], shared[32];

  srvt_psk_fixture_init(&pf);
  make_psk_client_hello(&f, &pf, ch2, sizeof(ch2), &ch2_len);
  drive_psk_to_flight(&f, &pf, ch2, ch2_len);

  /* sdrv's own Handshake Secret (sdrv_flight.c's PSK branch) equals an
   * independent recomputation from the same ECDHE and the ticket secret. */
  wired_x25519(shared, f.cli_priv, f.sh_pub);
  tls_handshake_secret_psk(pf.psk, shared, want_hs);
  CHECK(sdrv_handshake_secret(&f.s.sdrv, &sdrv_hs) == 1);
  for (usz i = 0; i < 32; i++) {
    CHECK(sdrv_hs[i] == want_hs[i]);
  }

  /* The connection's real Handshake-level keys (keyschedule.c, via
   * server.c's srv_advance_handshake) match a client's PSK derivation too,
   * over the transcript through ServerHello (ClientHello || ServerHello),
   * the same span srv_derive_hs feeds keysched_advance_handshake_psk. */
  {
    const initial_keys* got;
    initial_keys        want;
    u8                  tr_sh[1024];
    usz                 tr_sh_len = 0;
    for (usz i = 0; i < f.ch_len; i++) {
      tr_sh[tr_sh_len++] = f.ch[i];
    }
    for (usz i = 0; i < f.sh_len; i++) {
      tr_sh[tr_sh_len++] = f.sh[i];
    }
    CHECK(keysched_get(&f.s.sched, KS_SERVER_HS, &got) == 1);
    tls_handshake_keys(
        &(handshake_keys_in){want_hs, wired_span_of(tr_sh, tr_sh_len), 1, 0},
        &want);
    CHECK(ap_keys_eq(got, &want));
  }

  /* Full round trip: verified client Finished promotes to CONFIRMED and
   * installs 1-RTT keys that match a resuming client's own PSK-branch
   * derivation -- the real proof the whole downstream chain (Handshake ->
   * Master -> application traffic secrets) carries the PSK through. */
  make_client_finished_psk(&f, &pf);
  plen = srv_wrap_crypto(f.cli_fin, f.cli_fin_len, payload, sizeof(payload));
  CHECK(wired_server_feed(&f.s, payload, plen) == 1);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  {
    const initial_keys* got;
    initial_keys        want;
    CHECK(keysched_get(&f.s.sched, KS_SERVER_AP, &got) == 1);
    client_ap_keys_psk(&f, &pf, 1, &want);
    CHECK(ap_keys_eq(got, &want));
    CHECK(keysched_get(&f.s.sched, KS_CLIENT_AP, &got) == 1);
    client_ap_keys_psk(&f, &pf, 0, &want);
    CHECK(ap_keys_eq(got, &want));
  }
}

/* 1 if a and b's key material differs anywhere (own copy, not reusing
 * keyschedule_test.c's identically-shaped helper -- both are unity-built
 * into the same TU, but each test file should stand alone rather than lean
 * on another file's include order). */
static int srvt_keys_differ(const initial_keys* a, const initial_keys* b) {
  int d = 0;
  for (usz i = 0; i < INITIAL_KEY; i++) {
    d |= (a->key[i] != b->key[i]);
  }
  return d;
}

/* Regression guard: a PSK-accepted connection's application keys
 * genuinely differ from what a plain (non-PSK) derivation over the same
 * ECDHE/transcript would produce -- proves the PSK secret is actually mixed
 * into the key schedule, not silently ignored. */
static void test_server_psk_keys_differ_from_plain(void) {
  struct srv_fix      f;
  srvt_psk_fixture    pf;
  u8                  ch2[800];
  usz                 ch2_len;
  const initial_keys* got;
  initial_keys        plain;

  srvt_psk_fixture_init(&pf);
  make_psk_client_hello(&f, &pf, ch2, sizeof(ch2), &ch2_len);
  drive_psk_to_flight(&f, &pf, ch2, ch2_len);

  CHECK(keysched_get(&f.s.sched, KS_SERVER_HS, &got) == 1);
  client_ap_keys(&f, 1, &plain); /* plain (non-PSK) derivation, same ecdhe */
  CHECK(srvt_keys_differ(got, &plain));
}

/* Regression guard: a connection with NO pre_shared_key offered takes the
 * plain path -- byte-identical Handshake/AP keys to a non-PSK client's own
 * derivation, proving server.c's srv_advance_handshake branch is a true
 * no-op when psk_accepted stays 0. Duplicates
 * test_server_ap_keys_match_client under its own name so a future
 * regression here reads as a resumption failure, not a generic AP-keys
 * failure. */
static void test_server_no_psk_regression_unchanged(void) {
  test_server_ap_keys_match_client();
}

/* --- RFC 9846 4 / A.2: handshake message order (state x message) ------- */

/* The server's phases a test can reach, and the next handshake message
 * kinds a client could send it. */
enum { SRVT_INITIAL, SRVT_CH_RECVD, SRVT_FLIGHT_SENT, SRVT_CONFIRMED };
enum { SRVT_FIN, SRVT_FIN_FORGED, SRVT_CH, SRVT_CERT, SRVT_KEY_UPDATE };

/* Bring f to phase (after make_client_hello + make_client_finished's
 * inputs); CONFIRMED consumes the genuine Finished at stream offset 0. */
static void srvt_to_phase(struct srv_fix* f, int phase) {
  u8                   srv_priv[32], srv_pub[32], cert_seed[32], pl[256];
  wired_server_init_in sin;
  make_client_hello(f);
  if (phase >= SRVT_FLIGHT_SENT) {
    drive_to_flight(f);
    make_client_finished(f);
  }
  if (phase == SRVT_CONFIRMED) {
    usz n = srv_wrap_crypto(f->cli_fin, f->cli_fin_len, pl, sizeof pl);
    CHECK(wired_server_feed(&f->s, pl, n) == 1);
  }
  if (phase >= SRVT_FLIGHT_SENT) {
    return;
  }
  /* no flight yet: a well-framed (unverifiable) Finished stands in */
  f->cli_fin_len = hs_begin(f->cli_fin, sizeof f->cli_fin, HS_FINISHED) + 32;
  bytes_memset(f->cli_fin + 4, 0, 32);
  hs_finish(f->cli_fin, f->cli_fin_len);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_seed[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  sin = (wired_server_init_in){srv_priv, srv_pub, cert_seed, 0, 0, 0, 0, 0};
  wired_server_init(&f->s, &sin);
  if (phase == SRVT_CH_RECVD) {
    CHECK(wired_server_recv_initial(&f->s, f->ch, f->ch_len) == 1);
  }
}

/* The message bytes of kind into msg; returns its length. */
static usz srvt_message(struct srv_fix* f, int kind, u8* msg) {
  static const u8 types[] = {0, 0, 0, 11, 24}; /* Certificate, KeyUpdate */
  usz             n       = 4 + 32;
  if (kind == SRVT_CH) {
    bytes_memcpy(msg, f->ch, f->ch_len);
    return f->ch_len;
  }
  bytes_memcpy(msg, f->cli_fin, f->cli_fin_len);
  if (kind == SRVT_FIN_FORGED) {
    msg[4] ^= 0x01;
  }
  if (kind >= SRVT_CERT) {
    msg[0] = types[kind];
  }
  return n;
}

/* RFC 9846 4: "If an implementation receives an unexpected message, it MUST
 * abort the handshake with an unexpected_message alert"; 4.5.3: a Finished
 * that does not verify is decrypt_error. Every phase x every next
 * Handshake-space message (a CONFIRMED server sees it after the Finished
 * it consumed, at stream offset 36): only the genuine Finished in
 * FLIGHT_SENT advances, with no alert. */
static void test_server_message_order_table(void) {
  static const u64 want[4][5] = {
      /* FIN    FORGED  CH     CERT   KEY_UPDATE */
      {0x10a, 0x10a, 0x10a, 0x10a, 0x10a}, /* INITIAL */
      {0x10a, 0x10a, 0x10a, 0x10a, 0x10a}, /* CH_RECVD */
      {0, 0x133, 0x10a, 0x10a, 0x10a},     /* FLIGHT_SENT */
      {0x10a, 0x10a, 0x10a, 0x10a, 0x10a}, /* CONFIRMED */
  };
  for (int ph = 0; ph < 4; ph++) {
    for (int k = 0; k < 5; k++) {
      struct srv_fix        f;
      u8                    msg[600], pl[700];
      usz                   n, pn;
      wired_obuf            ob;
      crypto_stream_emit_in ein = {0, 1024};
      srvt_to_phase(&f, ph);
      n               = srvt_message(&f, k, msg);
      ein.base_offset = ph == SRVT_CONFIRMED ? f.cli_fin_len : 0;
      ob              = obuf_of(pl, sizeof pl);
      CHECK(crypto_stream_emit(wired_span_of(msg, n), &ein, &ob));
      pn = ob.len;
      CHECK(wired_server_feed(&f.s, pl, pn) == (want[ph][k] == 0));
      CHECK(wired_server_take_hs_error(&f.s) == want[ph][k]);
      CHECK(wired_server_take_hs_error(&f.s) == 0); /* cleared by the read */
    }
  }
}

/* A CONFIRMED server's retransmitted Finished (the same bytes at the same
 * offset) is no new message: no alert. */
static void test_server_finished_retransmit_no_alert(void) {
  struct srv_fix f;
  u8             pl[256];
  usz            n;
  srvt_to_phase(&f, SRVT_CONFIRMED);
  n = srv_wrap_crypto(f.cli_fin, f.cli_fin_len, pl, sizeof pl);
  CHECK(wired_server_feed(&f.s, pl, n) == 0);
  CHECK(wired_server_take_hs_error(&f.s) == 0);
}

/* RFC 9846 4.2.2 (8446-014): a ClientHello once TLS 1.3 is negotiated (any
 * phase past INITIAL) is refused with unexpected_message. */
static void test_server_second_client_hello_unexpected(void) {
  for (int ph = SRVT_CH_RECVD; ph <= SRVT_CONFIRMED; ph++) {
    struct srv_fix f;
    srvt_to_phase(&f, ph);
    CHECK(wired_server_recv_initial(&f.s, f.ch, f.ch_len) == 0);
    CHECK(sdrv_last_error(&f.s.sdrv) == 0x10a);
  }
}

/* RFC 9846 4 / RFC 9001 4.1.3 by encryption level: Initial CRYPTO inside
 * the accepted ClientHello (a retransmission) is ignored, past it is
 * PROTOCOL_VIOLATION (an earlier level, 4.1.3); 1-RTT carries no handshake
 * message at all; Handshake past the consumed Finished is
 * PROTOCOL_VIOLATION once confirmed. Initial is never dispatched. */
static void test_server_crypto_level_routing(void) {
  struct srv_fix        f;
  u8                    pl[700];
  wired_obuf            ob;
  crypto_stream_emit_in ein  = {0, 1024};
  static const u8       ping = 0x01;
  srvt_to_phase(&f, SRVT_CONFIRMED);
  ob = obuf_of(pl, sizeof pl);
  CHECK(crypto_stream_emit(wired_span_of(f.ch, f.ch_len), &ein, &ob));
  CHECK(
      wired_server_crypto_level_ok(
          &f.s, LEVEL_INITIAL, wired_span_of(pl, ob.len)) == 0);
  CHECK(wired_server_take_hs_error(&f.s) == 0);
  ein.base_offset = f.ch_len;
  ob              = obuf_of(pl, sizeof pl);
  CHECK(crypto_stream_emit(wired_span_of(f.ch, 8), &ein, &ob));
  CHECK(
      wired_server_crypto_level_ok(
          &f.s, LEVEL_INITIAL, wired_span_of(pl, ob.len)) == 0);
  CHECK(wired_server_take_hs_error(&f.s) == ERR_PROTOCOL_VIOLATION);
  CHECK(
      wired_server_crypto_level_ok(
          &f.s, LEVEL_HANDSHAKE, wired_span_of(pl, ob.len)) == 0);
  CHECK(wired_server_take_hs_error(&f.s) == ERR_PROTOCOL_VIOLATION);
  f.s.phase = WIRED_SERVER_HS_FLIGHT_SENT; /* 1-RTT keys not yet installed */
  CHECK(
      wired_server_crypto_level_ok(
          &f.s, LEVEL_HANDSHAKE, wired_span_of(pl, ob.len)) == 1);
  f.s.phase = WIRED_SERVER_HS_CONFIRMED;
  CHECK(
      wired_server_crypto_level_ok(
          &f.s, LEVEL_ONERTT, wired_span_of(&ping, 1)) == 1);
  CHECK(wired_server_take_hs_error(&f.s) == 0);
  CHECK(
      wired_server_crypto_level_ok(
          &f.s, LEVEL_ONERTT, wired_span_of(pl, ob.len)) == 0);
  CHECK(wired_server_take_hs_error(&f.s) == 0x10a);
}

/* The key_share group field of make_client_hello's ClientHello: key_share's
 * type at message offset 74, then ext_len(2) shares_len(2). */
#define SRVT_KEYSHARE_GROUP_OFF (74 + 6)

/* RFC 9846 4.2.4: wired_server_build_hrr answers only a ClientHello that
 * armed an HRR (no x25519 share, x25519 listed), and fails closed when the
 * buffer cannot hold the HelloRetryRequest. */
static void test_server_build_hrr_guards(void) {
  struct srv_fix f;
  u8             small[8];
  wired_obuf     ob = obuf_of(small, sizeof(small));
  init_plain_server(&f.s);
  CHECK(wired_server_build_hrr(&f.s, &ob) == 0); /* nothing pending */
  make_client_hello(&f);
  f.ch[SRVT_KEYSHARE_GROUP_OFF]     = (u8)(GROUP_SECP256R1 >> 8);
  f.ch[SRVT_KEYSHARE_GROUP_OFF + 1] = (u8)GROUP_SECP256R1;
  CHECK(wired_server_recv_initial(&f.s, f.ch, f.ch_len) == 1);
  CHECK(sdrv_hrr_pending(&f.s.sdrv) == 1);
  CHECK(wired_server_build_hrr(&f.s, &ob) == 0);
  CHECK(ob.len == 0);
}

void test_server(void) {
  test_server_build_hrr_guards();
  test_server_happy();
  test_server_ecdhe_wiped_on_confirm();
  test_server_hs_secrets_wiped_on_confirm();
  test_server_init_draws_spin();
  test_wired_server_exposes_early_data_used();
  test_server_finished_trailing_bytes_not_in_transcript();
  test_server_single_ecdhe();
  test_server_forged_finished();
  test_server_flight_before_ch();
  test_server_fin_before_flight();
  test_server_message_order_table();
  test_server_finished_retransmit_no_alert();
  test_server_second_client_hello_unexpected();
  test_server_crypto_level_routing();
  test_server_ap_keys_match_client();
  test_server_records_client_random();
  test_server_no_keylog_path_writes_nothing();
  test_server_keylog_path_writes_line();
  test_server_psk_accepted_keys_match_client();
  test_server_psk_keys_differ_from_plain();
  test_server_no_psk_regression_unchanged();
  test_server_sni_mismatch_rejected();
  test_server_sni_match_accepted();
  test_server_sni_absent_accepted();
}
