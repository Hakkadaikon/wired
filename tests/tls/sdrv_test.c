#include "tls/handshake/core/sdrv/sdrv.h"

#include <stdlib.h> /* malloc/free: hosted test build only, see test.h */

#include "app/datagram/datagram/datagram.h"
#include "app/http3/server/srvboot/srvboot_impl.h"
#include "ch_cookie.h"
#include "ch_groups.h"
#include "common/bytes/util/be.h"
#include "common/diag/error/error.h"
#include "common/platform/clock/clock.h"
#include "crypto/asymmetric/ecc/p256/p256_ecdhe.h"
#include "crypto/asymmetric/ecc/p256/p256_field.h"
#include "crypto/pki/encoding/x509/ec_pubkey.h"
#include "crypto/pki/encoding/x509/spki.h"
#include "crypto/pki/encoding/x509/x509.h"
#include "crypto/pki/trust/castore/castore.h"
#include "crypto/pki/trust/castore/pathvalidate.h"
#include "ee_find.h"
#include "realchain_golden.h"
#include "test.h"
#include "tls/ext/grease/grease.h"
#include "tls/ext/salpn/ch_ext.h"
#include "tls/ext/stp/parse_tp.h"
#include "tls/ext/tlsext/earlydata.h"
#include "tls/ext/tlsext/preshared.h"
#include "tls/ext/tlsext/pskmodes.h"
#include "tls/ext/tparam/tparam.h"
#include "tls/ext/tparam/tpblob.h"
#include "tls/ext/tparam/tpcheck.h"
#include "tls/handshake/core/tls/binder.h"
#include "tls/handshake/core/tls/cert.h"
#include "tls/handshake/core/tls/certverify.h"
#include "tls/handshake/core/tls/cipher.h"
#include "tls/handshake/core/tls/clienthello.h"
#include "tls/handshake/core/tls/finished.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/schedule.h"
#include "tls/handshake/core/tls/serverhello.h"
#include "tls/handshake/core/tls/tpext.h"
#include "tls/handshake/core/tls/x25519.h"
#include "tls/keys/ticket/ticket.h"
#include "transport/version/version/verinfo.h"
#include "transport/version/version/version.h"

/* RFC 9846 4 / RFC 9001 4: a client emits a ClientHello, the server driver
 * builds the real server flight, and the client reaches the same ECDHE shared
 * secret, verifies the CertificateVerify ECDSA P-256 signature against the
 * server's self-built P-256 certificate, and checks the Finished. */

/* Split the server flight (EE || Cert || CertVerify || Finished) into its four
 * messages by walking the 4-byte handshake headers. */
static int next_hs(const u8* b, usz n, usz* p, const u8** msg, usz* len) {
  usz body;
  u8  type;
  if (*p + 4 > n) {
    return 0;
  }
  if (hs_parse(wired_span_of(b + *p, n - *p), &type, &body) != 4) {
    return 0;
  }
  *msg = b + *p;
  *len = 4 + body;
  *p += *len;
  return 1;
}

/* RFC 9846 4.2.2: splice a 32-byte legacy_session_id into a ClientHello that
 * was built with an empty one. Insert the 32 bytes after body offset 34 (the
 * session_id length byte), bump that byte to 32, and patch the 3-byte handshake
 * length. Returns the new total length. */
static usz ch_with_sid(u8* out, const u8* ch, usz ch_len, const u8 sid[32]) {
  usz tail = ch_len - (4 + 35); /* bytes after the len byte */
  for (usz i = 0; i < 4 + 35; i++) {
    out[i] = ch[i];
  }
  for (usz i = 0; i < 32; i++) {
    out[4 + 35 + i] = sid[i];
  }
  for (usz i = 0; i < tail; i++) {
    out[4 + 35 + 32 + i] = ch[4 + 35 + i];
  }
  out[4 + 34] = 32;
  hs_finish(out, ch_len + 32);
  return ch_len + 32;
}

/* RFC 9846 4.2.3: the server echoes the client's legacy_session_id in the
 * ServerHello (legacy_session_id_echo). A compliant QUIC ClientHello's
 * legacy_session_id is always empty (RFC 9001 8.4), so the only in-spec
 * round-trip is echoing an empty one back. */
static void test_sdrv_session_id_echo(void) {
  u8   cli_priv[32], cli_pub[32], srv_priv[32], srv_pub[32], cert_priv[32];
  u8   ch[512], sh[256], flight[2048], srv_random[32];
  usz  ch_len;
  sdrv s;

  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_priv[i]   = (u8)(0x40 + i);
    cert_priv[i]  = (u8)(0x80 + i);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  wired_x25519_base(srv_pub, srv_priv);

  ch_len = tls_client_hello(
      &(clienthello_in){
          srv_random, cli_pub, wired_span_of(0, 0), wired_span_of(0, 0)},
      &(wired_obuf){ch, sizeof(ch), 0});
  CHECK(ch_len != 0);

  /* TLS 1.3 native ClientHello (empty session_id) works: echo len 0. */
  {
    sdrv_init_in din = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(&s, &din);
  }
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  {
    wired_obuf      sh_ob = obuf_of(sh, sizeof(sh));
    wired_obuf      fl_ob = obuf_of(flight, sizeof(flight));
    sdrv_flight_out fo    = {&sh_ob, &fl_ob};
    CHECK(sdrv_build_server_flight(&s, srv_random, &fo));
  }
  /* ServerHello legacy_session_id_echo sits at body offset 34: len byte then
   * the bytes. Header(4) + version(2) + random(32) = 38, len at sh[38]. */
  CHECK(sh[38] == 0);
}

/* RFC 9001 8.4: a ClientHello carrying a non-empty legacy_session_id is a
 * connection error of type PROTOCOL_VIOLATION. */
static void test_sdrv_nonempty_session_id_rejected(void) {
  u8   cli_priv[32], cli_pub[32], srv_priv[32], srv_pub[32], cert_priv[32];
  u8   ch[512], ch2[700], srv_random[32], sid[32];
  usz  ch_len, ch2_len;
  sdrv s;

  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_priv[i]   = (u8)(0x40 + i);
    cert_priv[i]  = (u8)(0x80 + i);
    srv_random[i] = (u8)(0xa0 + i);
    sid[i]        = (u8)(0x10 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  wired_x25519_base(srv_pub, srv_priv);

  ch_len = tls_client_hello(
      &(clienthello_in){
          srv_random, cli_pub, wired_span_of(0, 0), wired_span_of(0, 0)},
      &(wired_obuf){ch, sizeof(ch), 0});
  CHECK(ch_len != 0);
  ch2_len = ch_with_sid(ch2, ch, ch_len, sid);

  {
    sdrv_init_in din = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(&s, &din);
  }
  CHECK(!sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(sdrv_last_error(&s) == ERR_PROTOCOL_VIOLATION);
}

/* Build a ClientHello with a real x25519 key_share, sized for the caller. An
 * empty transport parameters TLV sequence (0 bytes) is a well-formed "no
 * parameters advertised" -- unlike a stray 1-byte payload, which reads as a
 * malformed single-byte id varint to any TLV-sequence walk (RFC 9000 18/7.4).
 */
static usz sdrv_test_client_hello(
    u8* ch, usz ch_cap, const u8* cli_pub, const u8* srv_random) {
  return tls_client_hello(
      &(clienthello_in){
          srv_random, cli_pub, wired_span_of(0, 0), wired_span_of(0, 0)},
      &(wired_obuf){ch, ch_cap, 0});
}

/* Drive an sdrv through ClientHello -> flight with in as the init params,
 * writing the flight bytes into sh/flight and their lengths into *sh_len /
 * *hs_len. */
static void sdrv_test_drive(
    sdrv*               s,
    const sdrv_init_in* in,
    const u8*           ch,
    usz                 ch_len,
    const u8*           srv_random,
    u8*                 sh,
    usz                 sh_cap,
    usz*                sh_len,
    u8*                 flight,
    usz                 flight_cap,
    usz*                hs_len) {
  wired_obuf      sh_ob = obuf_of(sh, sh_cap);
  wired_obuf      fl_ob = obuf_of(flight, flight_cap);
  sdrv_flight_out fo    = {&sh_ob, &fl_ob};
  sdrv_init(s, in);
  CHECK(sdrv_recv_client_hello(s, ch, ch_len));
  CHECK(sdrv_build_server_flight(s, srv_random, &fo));
  *sh_len = sh_ob.len;
  *hs_len = fl_ob.len;
}

/* RFC 9846 4.5.1: driving sdrv with an externally issued [leaf, int] chain
 * sends that chain verbatim (no internally generated certificate), the
 * CertificateVerify verifies against the leaf's real key, and the parsed
 * chain plus the golden root validates as a path (RFC 5280 6.1). */
static void test_sdrv_external_chain(void) {
  u8         cli_priv[32], cli_pub[32], srv_priv[32], srv_pub[32];
  u8         ch[512], sh[256], flight[2048], srv_random[32];
  usz        ch_len, sh_len, hs_len, p = 0;
  const u8 * ee, *cm, *cv, *fin;
  usz        eel, cml, cvl, finl;
  u16        cv_scheme;
  wired_span cv_sig;
  sdrv       s;
  wired_span chain[2] = {
      wired_span_of(realchain_leaf_der, sizeof(realchain_leaf_der)),
      wired_span_of(realchain_int_der, sizeof(realchain_int_der))};

  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_priv[i]   = (u8)(0x40 + i);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  wired_x25519_base(srv_pub, srv_priv);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);

  {
    sdrv_init_in in = {srv_priv, srv_pub, realchain_leaf_priv, chain, 2, 0,
                       0,        0};
    sdrv_test_drive(
        &s, &in, ch, ch_len, srv_random, sh, sizeof(sh), &sh_len, flight,
        sizeof(flight), &hs_len);
  }

  CHECK(next_hs(flight, hs_len, &p, &ee, &eel));
  CHECK(next_hs(flight, hs_len, &p, &cm, &cml));
  CHECK(next_hs(flight, hs_len, &p, &cv, &cvl));
  CHECK(next_hs(flight, hs_len, &p, &fin, &finl));

  /* the Certificate on the wire is the golden [leaf, int] chain verbatim,
   * not an internally generated one. */
  {
    wired_span         ctx;
    tls_cert_entry     entries[TLS_CERT_CHAIN_MAX];
    usz                count;
    tls_cert_chain_out co = {entries, TLS_CERT_CHAIN_MAX, &count};
    CHECK(tls_cert_chain(wired_span_of(cm + 4, cml - 4), &ctx, &co));
    CHECK(count == 2);
    CHECK(entries[0].cert_len == sizeof(realchain_leaf_der));
    for (usz i = 0; i < entries[0].cert_len; i++) {
      CHECK(entries[0].cert_data[i] == realchain_leaf_der[i]);
    }
    CHECK(entries[1].cert_len == sizeof(realchain_int_der));
    for (usz i = 0; i < entries[1].cert_len; i++) {
      CHECK(entries[1].cert_data[i] == realchain_int_der[i]);
    }

    /* CertificateVerify (scheme 0x0403) verifies against the golden leaf's
     * real public key over the transcript through Certificate. */
    {
      transcript tr;
      u8         th[SHA256_DIGEST];
      transcript_init(&tr);
      transcript_add(&tr, ch, ch_len);
      transcript_add(&tr, sh, sh_len);
      transcript_add(&tr, ee, eel);
      transcript_add(&tr, cm, cml);
      transcript_hash(&tr, th);
      CHECK(tls_certverify_parse(
          wired_span_of(cv + 4, cvl - 4), &cv_scheme, &cv_sig));
      CHECK(cv_scheme == 0x0403);
      {
        certverify_in cvin;
        cvin.scheme = 0x0403;
        cvin.cert =
            wired_span_of(realchain_leaf_der, sizeof(realchain_leaf_der));
        cvin.sig             = cv_sig;
        cvin.transcript_hash = th;
        CHECK(tls_verify_cert_signature(&cvin));
      }
    }

    /* the parsed chain, plus the golden root as the trust anchor, validates
     * as an RFC 5280 6.1 path. */
    {
      castore_entry roots[1];
      castore       store;
      wired_span    path[3] = {
          wired_span_of(entries[0].cert_data, entries[0].cert_len),
          wired_span_of(entries[1].cert_data, entries[1].cert_len),
          wired_span_of(realchain_root_der, sizeof(realchain_root_der))};
      castore_init(&store, roots, 1);
      CHECK(
          castore_add(
              &store,
              wired_span_of(realchain_root_der, sizeof(realchain_root_der))) ==
          1);
      CHECK(castore_validate_chain(&store, path, 3, 0) == 1);
    }
  }
}

/* A CertificateVerify signed with an unrelated private key builds a flight
 * (sdrv does not check key/cert agreement) but fails leaf-key verification —
 * the mismatch is caught on the client side, not sdrv's. */
static void test_sdrv_external_chain_wrong_key(void) {
  u8         cli_priv[32], cli_pub[32], srv_priv[32], srv_pub[32];
  u8         wrong_priv[32];
  u8         ch[512], sh[256], flight[2048], srv_random[32];
  usz        ch_len, sh_len, hs_len, p = 0;
  const u8 * ee, *cm, *cv, *fin;
  usz        eel, cml, cvl, finl;
  u16        cv_scheme;
  wired_span cv_sig;
  sdrv       s;
  wired_span chain[2] = {
      wired_span_of(realchain_leaf_der, sizeof(realchain_leaf_der)),
      wired_span_of(realchain_int_der, sizeof(realchain_int_der))};

  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_priv[i]   = (u8)(0x40 + i);
    srv_random[i] = (u8)(0xa0 + i);
    wrong_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  wired_x25519_base(srv_pub, srv_priv);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);

  {
    sdrv_init_in in = {srv_priv, srv_pub, wrong_priv, chain, 2, 0, 0, 0};
    sdrv_test_drive(
        &s, &in, ch, ch_len, srv_random, sh, sizeof(sh), &sh_len, flight,
        sizeof(flight), &hs_len);
  }

  CHECK(next_hs(flight, hs_len, &p, &ee, &eel));
  CHECK(next_hs(flight, hs_len, &p, &cm, &cml));
  CHECK(next_hs(flight, hs_len, &p, &cv, &cvl));
  CHECK(next_hs(flight, hs_len, &p, &fin, &finl));

  {
    transcript tr;
    u8         th[SHA256_DIGEST];
    transcript_init(&tr);
    transcript_add(&tr, ch, ch_len);
    transcript_add(&tr, sh, sh_len);
    transcript_add(&tr, ee, eel);
    transcript_add(&tr, cm, cml);
    transcript_hash(&tr, th);
    CHECK(tls_certverify_parse(
        wired_span_of(cv + 4, cvl - 4), &cv_scheme, &cv_sig));
    {
      certverify_in cvin;
      cvin.scheme = 0x0403;
      cvin.cert = wired_span_of(realchain_leaf_der, sizeof(realchain_leaf_der));
      cvin.sig  = cv_sig;
      cvin.transcript_hash = th;
      CHECK(!tls_verify_cert_signature(&cvin));
    }
  }
}

/* chain_count over TLS_CERT_CHAIN_MAX(10) fails the flight closed:
 * nothing to send, sdrv_build_server_flight returns 0. 11 entries (one
 * past the limit) alternating leaf/intermediate DER -- sdrv_take_chain's
 * count check fires before any entry is copied, so the flight buffer never
 * needs to actually hold 11 certificates worth of bytes. */
static void test_sdrv_chain_overflow(void) {
  u8         cli_priv[32], cli_pub[32], srv_priv[32], srv_pub[32];
  u8         cert_priv[32];
  u8         ch[512], sh[256], flight[2048], srv_random[32];
  usz        ch_len;
  sdrv       s;
  wired_span leaf =
      wired_span_of(realchain_leaf_der, sizeof(realchain_leaf_der));
  wired_span intermediate =
      wired_span_of(realchain_int_der, sizeof(realchain_int_der));
  wired_span chain[11] = {leaf, intermediate, leaf, intermediate,
                          leaf, intermediate, leaf, intermediate,
                          leaf, intermediate, leaf};

  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_priv[i]   = (u8)(0x40 + i);
    cert_priv[i]  = (u8)(0x80 + i);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  wired_x25519_base(srv_pub, srv_priv);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);

  {
    sdrv_init_in    in    = {srv_priv, srv_pub, cert_priv, chain, 11, 0, 0, 0};
    wired_obuf      sh_ob = obuf_of(sh, sizeof(sh));
    wired_obuf      fl_ob = obuf_of(flight, sizeof(flight));
    sdrv_flight_out fo    = {&sh_ob, &fl_ob};
    sdrv_init(&s, &in);
    CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
    CHECK(!sdrv_build_server_flight(&s, srv_random, &fo));
  }
}

/* chain_count AT TLS_CERT_CHAIN_MAX(10, the amplificationlimit
 * boundary minus one for the odd/even leaf-intermediate alternation) builds
 * successfully -- exercises the SDK's own real 9-cert amplificationlimit
 * target, one flight buffer sized for it (16KB, matching srvrun_conn's
 * boot_hs). */
static void test_sdrv_flight_nine_cert_chain(void) {
  u8         cli_priv[32], cli_pub[32], srv_priv[32], srv_pub[32];
  u8         cert_priv[32];
  u8         ch[512], sh[256], srv_random[32];
  static u8  flight[16384];
  usz        ch_len;
  sdrv       s;
  wired_span leaf =
      wired_span_of(realchain_leaf_der, sizeof(realchain_leaf_der));
  wired_span chain[9] = {leaf, leaf, leaf, leaf, leaf, leaf, leaf, leaf, leaf};

  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_priv[i]   = (u8)(0x40 + i);
    cert_priv[i]  = (u8)(0x80 + i);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  wired_x25519_base(srv_pub, srv_priv);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);

  {
    sdrv_init_in    in    = {srv_priv, srv_pub, cert_priv, chain, 9, 0, 0, 0};
    wired_obuf      sh_ob = obuf_of(sh, sizeof(sh));
    wired_obuf      fl_ob = obuf_of(flight, sizeof(flight));
    sdrv_flight_out fo    = {&sh_ob, &fl_ob};
    sdrv_init(&s, &in);
    CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
    CHECK(sdrv_build_server_flight(&s, srv_random, &fo));
  }
}

/* Build a ClientHello with a real x25519 key_share and a caller-supplied
 * transport parameters blob tp (RFC 9001 8.2), so tests can pin
 * sdrv_recv_client_hello's handling of specific parameters. */
static usz sdrv_test_client_hello_tp(
    u8*        ch,
    usz        ch_cap,
    const u8*  cli_pub,
    const u8*  srv_random,
    wired_span tp) {
  return tls_client_hello(
      &(clienthello_in){srv_random, cli_pub, wired_span_of(0, 0), tp},
      &(wired_obuf){ch, ch_cap, 0});
}

/* A fresh sdrv driver plus a ClientHello signing key pair, common to the
 * peer_max_datagram_frame_size tests below. */
static void sdrv_dgram_test_setup(sdrv* s, u8 cli_pub[32], u8 srv_random[32]) {
  u8 cli_priv[32], srv_priv[32], srv_pub[32], cert_priv[32];
  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_priv[i]   = (u8)(0x40 + i);
    cert_priv[i]  = (u8)(0x80 + i);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  wired_x25519_base(srv_pub, srv_priv);
  {
    sdrv_init_in din = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(s, &din);
  }
}

/* A ClientHello carrying max_datagram_frame_size in its transport parameters
 * makes sdrv_recv_client_hello store the exact advertised value on
 * sdrv.peer_max_datagram_frame_size. */
static void test_sdrv_recv_client_hello_stores_peer_max_datagram_frame_size(
    void) {
  u8         cli_pub[32], srv_random[32];
  u8         tpbuf[16], ch[512];
  wired_obuf tob = obuf_of(tpbuf, sizeof(tpbuf));
  usz        tp_len;
  usz        ch_len;
  sdrv       s;
  tp_len = tparam_put_int(&tob, TP_MAX_DATAGRAM_FRAME_SIZE, 65535);
  CHECK(tp_len != 0);
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello_tp(
      ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(s.peer_max_datagram_frame_size == 65535);
}

/* Absent-parameter case: the transport parameters extension is present but
 * does not carry max_datagram_frame_size -- the field must stay 0 (RFC 9221 3
 * is an optional parameter), and the handshake must still succeed. */
static void test_sdrv_recv_client_hello_no_max_datagram_param_stays_zero(void) {
  u8         cli_pub[32], srv_random[32];
  u8         tpbuf[16], ch[512];
  wired_obuf tob = obuf_of(tpbuf, sizeof(tpbuf));
  usz        tp_len;
  usz        ch_len;
  sdrv       s;
  tp_len = tparam_put_int(&tob, TP_MAX_IDLE_TIMEOUT, 30000);
  CHECK(tp_len != 0);
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello_tp(
      ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(s.peer_max_datagram_frame_size == 0);
}

/* Absent-extension case: an older/non-WT ClientHello with no transport
 * parameters extension at all must still succeed, leaving the field at 0. */
static void test_sdrv_recv_client_hello_no_tp_ext_stays_zero(void) {
  u8   cli_pub[32], srv_random[32];
  u8   ch[512];
  usz  ch_len;
  sdrv s;
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(s.peer_max_datagram_frame_size == 0);
}

/* RFC 9000 18.2: a ClientHello carrying initial_max_data in its transport
 * parameters makes sdrv_recv_client_hello store the exact advertised
 * value on sdrv.peer_initial_max_data -- the connection-level send credit
 * this endpoint (the server) may use, before any MAX_DATA update. */
static void test_sdrv_recv_client_hello_stores_peer_initial_max_data(void) {
  u8         cli_pub[32], srv_random[32];
  u8         tpbuf[16], ch[512];
  wired_obuf tob = obuf_of(tpbuf, sizeof(tpbuf));
  usz        tp_len;
  usz        ch_len;
  sdrv       s;
  tp_len = tparam_put_int(&tob, TP_INITIAL_MAX_DATA, 1048576);
  CHECK(tp_len != 0);
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello_tp(
      ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(s.peer_initial_max_data == 1048576);
}

/* RFC 9000 18.2's safe default: a TP extension present but without
 * initial_max_data leaves the send credit at 0 (send nothing), never an
 * uninitialized or stale value. */
static void test_sdrv_recv_client_hello_no_initial_max_data_stays_zero(void) {
  u8         cli_pub[32], srv_random[32];
  u8         tpbuf[16], ch[512];
  wired_obuf tob = obuf_of(tpbuf, sizeof(tpbuf));
  usz        tp_len;
  usz        ch_len;
  sdrv       s;
  tp_len = tparam_put_int(&tob, TP_MAX_IDLE_TIMEOUT, 30000);
  CHECK(tp_len != 0);
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello_tp(
      ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(s.peer_initial_max_data == 0);
}

/* RFC 9000 18.2: a ClientHello carrying initial_max_stream_data_bidi_local
 * makes sdrv_recv_client_hello store the exact advertised value --
 * the per-stream send credit for streams the CLIENT (the TP sender) itself
 * initiates, i.e. HTTP/3 request streams the server replies on. */
static void
test_sdrv_recv_client_hello_stores_peer_initial_max_stream_data_bidi_local(
    void) {
  u8         cli_pub[32], srv_random[32];
  u8         tpbuf[16], ch[512];
  wired_obuf tob = obuf_of(tpbuf, sizeof(tpbuf));
  usz        tp_len;
  usz        ch_len;
  sdrv       s;
  tp_len = tparam_put_int(&tob, TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, 262144);
  CHECK(tp_len != 0);
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello_tp(
      ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(s.peer_initial_max_stream_data_bidi_local == 262144);
}

/* Absent-parameter case, stream-level: the TP extension is present but
 * without initial_max_stream_data_bidi_local -- the per-stream send credit
 * stays 0 (send nothing on any stream until MAX_STREAM_DATA arrives). */
static void
test_sdrv_recv_client_hello_no_initial_max_stream_data_bidi_local_stays_zero(
    void) {
  u8         cli_pub[32], srv_random[32];
  u8         tpbuf[16], ch[512];
  wired_obuf tob = obuf_of(tpbuf, sizeof(tpbuf));
  usz        tp_len;
  usz        ch_len;
  sdrv       s;
  tp_len = tparam_put_int(&tob, TP_MAX_IDLE_TIMEOUT, 30000);
  CHECK(tp_len != 0);
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello_tp(
      ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(s.peer_initial_max_stream_data_bidi_local == 0);
}

/* RFC 9000 18.2: a ClientHello carrying initial_max_stream_data_bidi_remote
 * makes sdrv_recv_client_hello store the exact advertised value --
 * the per-stream send credit for bidi streams the REMOTE endpoint (this
 * server) initiates toward the TP sender, e.g. a server-opened WebTransport
 * bidi stream. */
static void
test_sdrv_recv_client_hello_stores_peer_initial_max_stream_data_bidi_remote(
    void) {
  u8         cli_pub[32], srv_random[32];
  u8         tpbuf[16], ch[512];
  wired_obuf tob = obuf_of(tpbuf, sizeof(tpbuf));
  usz        tp_len;
  usz        ch_len;
  sdrv       s;
  tp_len = tparam_put_int(&tob, TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE, 131072);
  CHECK(tp_len != 0);
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello_tp(
      ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(s.peer_initial_max_stream_data_bidi_remote == 131072);
}

/* RFC 9000 18.2: a ClientHello carrying initial_max_stream_data_uni makes
 * sdrv_recv_client_hello store the exact advertised value -- the
 * per-stream send credit for uni streams this server opens toward the TP
 * sender, e.g. a server-opened WebTransport uni stream. */
static void test_sdrv_recv_client_hello_stores_peer_initial_max_stream_data_uni(
    void) {
  u8         cli_pub[32], srv_random[32];
  u8         tpbuf[16], ch[512];
  wired_obuf tob = obuf_of(tpbuf, sizeof(tpbuf));
  usz        tp_len;
  usz        ch_len;
  sdrv       s;
  tp_len = tparam_put_int(&tob, TP_INITIAL_MAX_STREAM_DATA_UNI, 65536);
  CHECK(tp_len != 0);
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello_tp(
      ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(s.peer_initial_max_stream_data_uni == 65536);
}

/* Absent-parameter case for both server-initiated-stream credits: the TP
 * extension is present but carries neither 0x06 nor 0x07 -- both stay 0
 * (send nothing on a server-opened stream until MAX_STREAM_DATA arrives,
 * RFC 9000 18.2's safe default). */
static void
test_sdrv_recv_client_hello_no_server_initiated_stream_credit_stays_zero(void) {
  u8         cli_pub[32], srv_random[32];
  u8         tpbuf[16], ch[512];
  wired_obuf tob = obuf_of(tpbuf, sizeof(tpbuf));
  usz        tp_len;
  usz        ch_len;
  sdrv       s;
  tp_len = tparam_put_int(&tob, TP_MAX_IDLE_TIMEOUT, 30000);
  CHECK(tp_len != 0);
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello_tp(
      ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(s.peer_initial_max_stream_data_bidi_remote == 0);
  CHECK(s.peer_initial_max_stream_data_uni == 0);
}

/* RFC 9846 4.2.2: the ClientHello's own extensions-length field sits right
 * after the fixed legacy_version(2) + random(32) + empty session_id(1) +
 * one cipher_suite(2+2) + null compression(1+1) prefix, i.e. at body offset
 * 41 (message offset 4 + 41 = 45). sdrv_test_client_hello/_tp always build
 * that exact fixed prefix shape, so the offset is stable across the tests
 * below rather than a magic number. */
#define SDRV_TEST_EXTS_LEN_OFF 45

/* Fixed offsets of the key_share and transport_parameters extension_type
 * fields within the ClientHellos built by sdrv_test_client_hello[_tp]:
 * append_core always emits supported_versions(3+4), supported_groups(4+4),
 * sig_algs(8+4), key_share(38+4) in that order right after the extensions-
 * length field (offset 41 in body / 45 in ch), so key_share's type field
 * sits at 45 + 2+4+2+4+8+4 = 74 (2-byte-aligned running sum: 43 -> supported_
 * versions header, 50 -> supported_groups header, 58 -> sig_algs header,
 * 70 -> key_share header, so its type field is at ch offset 74). ALPN(5+4)
 * follows key_share, then transport_parameters is always appended last, so
 * its type field is at 70+4+38 (past key_share) +4+5 (past ALPN) = 121 in
 * body, i.e. ch offset 125 -- independent of the TP payload's own length,
 * since everything before it is fixed-size. */
#define SDRV_TEST_KEYSHARE_TYPE_OFF 74
#define SDRV_TEST_TP_TYPE_OFF 125

/* sig_algs's own TLV sits at ch offset 62 (see SDRV_TEST_VERSIONS_TYPE_OFF's
 * doc for the running-offset derivation). Its first 2-byte SignatureScheme
 * entry (always ecdsa_secp256r1_sha256, tls_ext_sig_algs's first write)
 * is right past the 4-byte extension header + 2-byte list-length field, at
 * 62 + 6 = 68. */
#define SDRV_TEST_SIG_ALGS_FIRST_SCHEME_OFF 68

/* transport_parameters is the last extension sdrv_test_client_hello[_tp]
 * appends (see SDRV_TEST_TP_TYPE_OFF's doc), so its TLV is always the final
 * header(4)+tp_len bytes of ch. Strip it -- extension_type(2)+extension_data
 * length(2)+tp_len -- and patch the extensions-length field and the
 * handshake length to match, producing a real ClientHello that carries no
 * quic_transport_parameters extension at all (RFC 9001 8.2). */
static usz sdrv_test_strip_tp_ext(u8* ch, usz ch_len, usz tp_len) {
  usz cut                        = 4 + tp_len;
  usz nlen                       = ch_len - cut;
  u16 exts_len                   = (u16)(((usz)ch[SDRV_TEST_EXTS_LEN_OFF] << 8 |
                                          ch[SDRV_TEST_EXTS_LEN_OFF + 1]) -
                                         cut);
  ch[SDRV_TEST_EXTS_LEN_OFF]     = (u8)(exts_len >> 8);
  ch[SDRV_TEST_EXTS_LEN_OFF + 1] = (u8)exts_len;
  hs_finish(ch, nlen);
  return nlen;
}

/* RFC 9001 8.2: a ClientHello with the quic_transport_parameters extension
 * present is accepted and records no error. */
static void test_sdrv_recv_client_hello_tp_ext_present_ok(void) {
  u8   cli_pub[32], srv_random[32];
  u8   ch[512];
  usz  ch_len;
  sdrv s;
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(sdrv_last_error(&s) == 0);
}

/* RFC 9001 8.2: an endpoint MUST close the connection with a
 * missing_extension (RFC 9846 B.2 alert 109, so CRYPTO_ERROR 0x016d) error
 * when the ClientHello carries no quic_transport_parameters extension. */
static void test_sdrv_recv_client_hello_missing_tp_ext_rejected(void) {
  u8   cli_pub[32], srv_random[32];
  u8   ch[512];
  usz  ch_len;
  sdrv s;
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  ch_len = sdrv_test_strip_tp_ext(ch, ch_len, 0);
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(sdrv_last_error(&s) == 0x016d);
}

/* RFC 9000 7.4: a transport parameter id repeated in the ClientHello's
 * quic_transport_parameters extension MUST be rejected with
 * TRANSPORT_PARAMETER_ERROR (0x08). */
static void test_sdrv_recv_client_hello_dup_tp_rejected(void) {
  u8         cli_pub[32], srv_random[32];
  u8         tpbuf[32], ch[512];
  wired_obuf tob = obuf_of(tpbuf, sizeof(tpbuf));
  usz        tp_len;
  usz        ch_len;
  sdrv       s;
  tp_len = tparam_put_int(&tob, TP_MAX_IDLE_TIMEOUT, 30000);
  CHECK(tp_len != 0);
  {
    wired_obuf tail = obuf_of(tpbuf + tp_len, sizeof(tpbuf) - tp_len);
    usz        w    = tparam_put_int(&tail, TP_MAX_IDLE_TIMEOUT, 1000);
    CHECK(w != 0);
    tp_len += w;
  }
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello_tp(
      ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(sdrv_last_error(&s) == ERR_TRANSPORT_PARAMETER_ERROR);
}

/* RFC 9368 4: a well-formed version_information transport parameter (RFC
 * 9368 3 wire format: Chosen Version + Available Versions, each 4 bytes) is
 * accepted like any other unrecognized-but-valid parameter. */
static void test_sdrv_recv_client_hello_version_information_ok(void) {
  u8                  cli_pub[32], srv_random[32];
  u8                  vibuf[16], tpbuf[32], ch[512];
  wired_obuf          tob = obuf_of(tpbuf, sizeof(tpbuf));
  usz                 tp_len, ch_len, vi_len;
  sdrv                s;
  version_information vi = {VERSION_1, 1, {VERSION_1}};
  vi_len                 = verinfo_encode(vibuf, sizeof(vibuf), &vi);
  CHECK(vi_len != 0);
  tp_len = tparam_put_blob(
      &tob, TP_VERSION_INFORMATION, wired_span_of(vibuf, vi_len));
  CHECK(tp_len != 0);
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello_tp(
      ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(sdrv_last_error(&s) == 0);
}

/* RFC 9368 4: a version_information transport parameter whose value bytes
 * fail to parse (here: a length that is not a multiple of 4, so it can never
 * hold a whole Chosen Version + Available Versions list) MUST close the
 * connection with a TRANSPORT_PARAMETER_ERROR (0x08), not be silently
 * ignored like an absent one. */
static void test_sdrv_recv_client_hello_version_information_malformed_rejected(
    void) {
  u8         cli_pub[32], srv_random[32];
  u8         vibuf[3] = {0, 0, 1};
  u8         tpbuf[32], ch[512];
  wired_obuf tob = obuf_of(tpbuf, sizeof(tpbuf));
  usz        tp_len, ch_len;
  sdrv       s;
  tp_len = tparam_put_blob(
      &tob, TP_VERSION_INFORMATION, wired_span_of(vibuf, sizeof(vibuf)));
  CHECK(tp_len != 0);
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello_tp(
      ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(sdrv_last_error(&s) == ERR_TRANSPORT_PARAMETER_ERROR);
}

/* Feed a ClientHello whose version_information value is vi (n bytes) and
 * return the error sdrv_recv_client_hello left (0 when it accepted). */
static u64 sdrv_test_vi_error(const u8* vi, usz n) {
  u8         cli_pub[32], srv_random[32];
  u8         tpbuf[64], ch[512];
  wired_obuf tob = obuf_of(tpbuf, sizeof(tpbuf));
  usz        tp_len, ch_len;
  sdrv       s;
  tp_len = tparam_put_blob(&tob, TP_VERSION_INFORMATION, wired_span_of(vi, n));
  CHECK(tp_len != 0);
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello_tp(
      ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  if (sdrv_recv_client_hello(&s, ch, ch_len)) {
    return 0;
  }
  return sdrv_last_error(&s);
}

/* RFC 9287 3: a client's grease_quic_bit with an empty value is recorded
 * (its packets may then carry a cleared QUIC Bit); a non-empty value is a
 * TRANSPORT_PARAMETER_ERROR; absence leaves greasing off. */
static void test_sdrv_recv_client_hello_grease_quic_bit(void) {
  u8   cli_pub[32], srv_random[32], tpbuf[32], ch[512];
  u8   one = 1;
  usz  i;
  sdrv s;
  for (i = 0; i < 3; i++) {
    wired_obuf tob    = obuf_of(tpbuf, sizeof(tpbuf));
    usz        tp_len = 0, ch_len;
    if (i < 2) {
      tp_len =
          tparam_put_blob(&tob, TP_GREASE_QUIC_BIT, wired_span_of(&one, i));
      CHECK(tp_len != 0);
    } else {
      tp_len = tparam_put_int(&tob, TP_INITIAL_MAX_DATA, 1000);
    }
    sdrv_dgram_test_setup(&s, cli_pub, srv_random);
    ch_len = sdrv_test_client_hello_tp(
        ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
    CHECK(ch_len != 0);
    if (i == 1) {
      CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
      CHECK(sdrv_last_error(&s) == ERR_TRANSPORT_PARAMETER_ERROR);
    } else {
      CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
      CHECK(s.peer_grease_quic_bit == (i == 0));
    }
  }
}

/* draft-ietf-quic-reliable-stream-reset-09 3: an empty reset_stream_at is
 * recorded (RESET_STREAM_AT may then be sent), a non-empty value is a
 * TRANSPORT_PARAMETER_ERROR, absence leaves it off. */
static void test_sdrv_recv_client_hello_reset_stream_at(void) {
  u8   cli_pub[32], srv_random[32], tpbuf[32], ch[512];
  u8   one = 1;
  usz  i;
  sdrv s;
  for (i = 0; i < 3; i++) {
    wired_obuf tob    = obuf_of(tpbuf, sizeof(tpbuf));
    usz        tp_len = 0, ch_len;
    if (i < 2) {
      tp_len =
          tparam_put_blob(&tob, TP_RESET_STREAM_AT, wired_span_of(&one, i));
      CHECK(tp_len != 0);
    } else {
      tp_len = tparam_put_int(&tob, TP_INITIAL_MAX_DATA, 1000);
    }
    sdrv_dgram_test_setup(&s, cli_pub, srv_random);
    ch_len = sdrv_test_client_hello_tp(
        ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
    CHECK(ch_len != 0);
    if (i == 1) {
      CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
      CHECK(sdrv_last_error(&s) == ERR_TRANSPORT_PARAMETER_ERROR);
    } else {
      CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
      CHECK(s.peer_reset_stream_at == (i == 0));
    }
  }
}

/* RFC 9368 4: a zero Chosen Version, a zero Available Version, or a Chosen
 * Version missing from Available Versions is a parsing failure --
 * TRANSPORT_PARAMETER_ERROR in QUIC v1, never VERSION_NEGOTIATION_ERROR. */
static void test_sdrv_recv_client_hello_version_information_invalid_entries(
    void) {
  static const u8 zero_chosen[8] = {0, 0, 0, 0, 0, 0, 0, 1};
  static const u8 zero_avail[12] = {0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0};
  static const u8 not_listed[8]  = {0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf};
  static const u8 chosen_only[4] = {0, 0, 0, 1};
  static const u8 well_formed[8] = {0, 0, 0, 1, 0, 0, 0, 1};
  CHECK(sdrv_test_vi_error(zero_chosen, 8) == ERR_TRANSPORT_PARAMETER_ERROR);
  CHECK(sdrv_test_vi_error(zero_avail, 12) == ERR_TRANSPORT_PARAMETER_ERROR);
  CHECK(sdrv_test_vi_error(not_listed, 8) == ERR_TRANSPORT_PARAMETER_ERROR);
  CHECK(sdrv_test_vi_error(chosen_only, 4) == ERR_TRANSPORT_PARAMETER_ERROR);
  CHECK(sdrv_test_vi_error(well_formed, 8) == 0);
}

/* RFC 9368 4: a well-formed Chosen Version (v2, listed) that differs from
 * the first flight's version (v1) closes with VERSION_NEGOTIATION_ERROR. */
static void test_sdrv_recv_client_hello_chosen_mismatch_vn_error(void) {
  static const u8 v2_chosen[8] = {0x6b, 0x33, 0x43, 0xcf,
                                  0x6b, 0x33, 0x43, 0xcf};
  CHECK(sdrv_test_vi_error(v2_chosen, 8) == EC_VERSION_NEGOTIATION_ERROR);
}

/* A driver initialized with an arbitrary-but-fixed key set, enough to drive
 * sdrv_recv_client_hello in the malformed-input tests below (they never
 * reach build_server_flight, so the exact key values don't matter). */
static void sdrv_test_init_any(sdrv* s) {
  u8 srv_priv[32], srv_pub[32], cert_priv[32];
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  {
    sdrv_init_in din = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(s, &din);
  }
}

/* Copy n bytes into a heap buffer allocated at EXACTLY n bytes (no slack) so
 * any out-of-bounds read past it is a real heap-buffer-overflow that
 * AddressSanitizer (or, on glibc, malloc's own guard pages under enough
 * pressure) catches deterministically -- unlike a stack/VLA buffer, whose
 * surrounding frame may contain readable padding that lets an overrun read
 * silently succeed instead of crashing. */
static u8* sdrv_test_malloc_exact(const u8* src, usz n) {
  u8* p = malloc(n);
  for (usz i = 0; i < n; i++) {
    p[i] = src[i];
  }
  return p;
}

/* Overwrite a 2-byte big-endian extension_type field at ch[off] with a value
 * that never matches a real registered type used in these ClientHellos, so
 * the walk being tested cannot short-circuit by finding its target extension
 * before reaching the corrupted tail -- it must keep scanning, which is what
 * turns the overclaimed extensions-length into a genuine out-of-bounds read
 * instead of a walk that happens to succeed first. */
static void sdrv_test_blot_ext_type(u8* ch, usz off) {
  ch[off]     = 0xba;
  ch[off + 1] = 0xad;
}

/* supported_versions, supported_groups, and sig_algs extension_type fields
 * within a ClientHello built by sdrv_test_client_hello (see
 * SDRV_TEST_KEYSHARE_TYPE_OFF's doc for the running-offset derivation: 45 is
 * the extensions-length field, so 45+2=47 is supported_versions's own
 * header; its TLV is 7 bytes (tls_ext_supported_versions), so 47+7=54
 * is supported_groups's header; its TLV is 8 bytes
 * (tls_ext_supported_groups), so 54+8=62 is sig_algs's header; its TLV
 * is 12 bytes (tls_ext_sig_algs), so 62+12=74 matches
 * SDRV_TEST_KEYSHARE_TYPE_OFF exactly). */
#define SDRV_TEST_VERSIONS_TYPE_OFF 47
#define SDRV_TEST_GROUPS_TYPE_OFF 54
#define SDRV_TEST_SIG_ALGS_TYPE_OFF 62

/* RFC 9846 4.2.2/4.3.1 / 8446-029: the offered protocol version is decided
 * solely from supported_versions; blotting its extension_type out (so the
 * server sees no supported_versions at all) must be rejected, never fall
 * back to legacy_version's 0x0303 wire value. */
static void test_sdrv_recv_client_hello_no_supported_versions_rejected(void) {
  u8   cli_pub[32], srv_random[32];
  u8   ch[512];
  usz  ch_len;
  sdrv s;
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  sdrv_test_blot_ext_type(ch, SDRV_TEST_VERSIONS_TYPE_OFF);
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(sdrv_last_error(&s) == 0x0146); /* protocol_version, alert 70 */
}

/* RFC 9846 4.3.1: an offered version list naming only versions other than
 * TLS 1.3 (unknown values ignored, never treated as a match) must be
 * rejected the same way as an absent extension. */
static void test_sdrv_recv_client_hello_non_tls13_version_rejected(void) {
  u8   cli_pub[32], srv_random[32];
  u8   ch[512];
  usz  ch_len;
  sdrv s;
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  /* The single listed version sits right after type(2)+ext_len(2)+
   * list_len(1) = offset+5; overwrite 0x0304 (TLS 1.3) with 0x0303
   * (TLS 1.2, RFC 9846's own registry -- an unknown/older value). */
  ch[SDRV_TEST_VERSIONS_TYPE_OFF + 5] = 0x03;
  ch[SDRV_TEST_VERSIONS_TYPE_OFF + 6] = 0x03;
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(sdrv_last_error(&s) == 0x0146);
}

/* RFC 9846 9.2 / 8446-030 / 8446-104: a ClientHello with no
 * signature_algorithms extension at all must be rejected with
 * missing_extension (alert 109), matching the existing quic_transport_
 * parameters requirement's error code. */
static void test_sdrv_recv_client_hello_no_sig_algs_rejected(void) {
  u8   cli_pub[32], srv_random[32];
  u8   ch[512];
  usz  ch_len;
  sdrv s;
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  sdrv_test_blot_ext_type(ch, SDRV_TEST_SIG_ALGS_TYPE_OFF);
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(sdrv_last_error(&s) == 0x016d); /* missing_extension */
}

/* RFC 9846 9.2 / 8446-104: a ClientHello with no supported_groups extension
 * must likewise be rejected with missing_extension. */
static void test_sdrv_recv_client_hello_no_supported_groups_rejected(void) {
  u8   cli_pub[32], srv_random[32];
  u8   ch[512];
  usz  ch_len;
  sdrv s;
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  sdrv_test_blot_ext_type(ch, SDRV_TEST_GROUPS_TYPE_OFF);
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(sdrv_last_error(&s) == 0x016d);
}

/* RFC 9846 4.5.2 / 8446-031: the server's only CertificateVerify scheme
 * (ecdsa_secp256r1_sha256) must be one the client actually offered; a
 * ClientHello whose signature_algorithms excludes it is rejected with
 * handshake_failure (alert 40), never silently signed anyway. */
static void test_sdrv_recv_client_hello_scheme_not_offered_rejected(void) {
  u8   cli_pub[32], srv_random[32];
  u8   ch[512];
  usz  ch_len;
  sdrv s;
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  /* Overwrite the first (ecdsa_secp256r1_sha256) entry with rsa_pkcs1_sha256
   * (0x0401, RFC 9846's own registry) -- still a real registered scheme, so
   * this exercises "offered but not this one", not a malformed list. */
  ch[SDRV_TEST_SIG_ALGS_FIRST_SCHEME_OFF]     = 0x04;
  ch[SDRV_TEST_SIG_ALGS_FIRST_SCHEME_OFF + 1] = 0x01;
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(sdrv_last_error(&s) == 0x0128); /* handshake_failure, alert 40 */
}

/* RFC 9846 4.3: a ClientHello carrying two supported_groups extensions (same
 * extension_type twice) must be rejected with illegal_parameter (alert 47).
 */
static void test_sdrv_recv_client_hello_dup_ext_rejected(void) {
  u8   cli_pub[32], srv_random[32];
  u8   ch[600];
  usz  ch_len, exts_len;
  sdrv s;
  u8   dup[8];
  usz  dup_len;
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  dup_len = tls_ext_supported_groups(dup, sizeof(dup));
  CHECK(dup_len != 0);
  exts_len =
      (usz)ch[SDRV_TEST_EXTS_LEN_OFF] << 8 | ch[SDRV_TEST_EXTS_LEN_OFF + 1];
  for (usz i = 0; i < dup_len; i++) {
    ch[ch_len + i] = dup[i];
  }
  be_put_be16(ch + SDRV_TEST_EXTS_LEN_OFF, (u16)(exts_len + dup_len));
  hs_finish(ch, ch_len + dup_len);
  ch_len += dup_len;
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(sdrv_last_error(&s) == 0x012f); /* illegal_parameter */
}

/* RFC 9846 4.3 / 8446-027: a known extension_type that RFC 9846 does not
 * specify for ClientHello (oid_filters, 48 -- CertificateRequest only) must
 * be rejected with illegal_parameter (alert 47) if it appears in one. */
static void test_sdrv_recv_client_hello_oid_filters_rejected(void) {
  u8   cli_pub[32], srv_random[32];
  u8   ch[600];
  usz  ch_len, exts_len;
  sdrv s;
  u8   oid_filters_ext[6] = {0x00, 0x30, 0x00, 0x02, 0xab, 0xcd};
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  exts_len =
      (usz)ch[SDRV_TEST_EXTS_LEN_OFF] << 8 | ch[SDRV_TEST_EXTS_LEN_OFF + 1];
  for (usz i = 0; i < sizeof(oid_filters_ext); i++) {
    ch[ch_len + i] = oid_filters_ext[i];
  }
  be_put_be16(
      ch + SDRV_TEST_EXTS_LEN_OFF, (u16)(exts_len + sizeof(oid_filters_ext)));
  hs_finish(ch, ch_len + sizeof(oid_filters_ext));
  ch_len += sizeof(oid_filters_ext);
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(sdrv_last_error(&s) == 0x012f); /* illegal_parameter */
}

/* A ClientHello whose self-reported extensions length claims far more bytes
 * than actually remain in the real (exactly-sized) buffer must not walk past
 * it while scanning for key_share -- it is a malformed ClientHello and must
 * be rejected (0), not read out of bounds. The key_share extension's own
 * type field is blotted out so the walk cannot return early on a match
 * before reaching the real end of the buffer, forcing it to actually run
 * into the overclaimed (out-of-bounds) tail. */
static void test_sdrv_keyshare_walk_rejects_overclaimed_exts_len(void) {
  u8   cli_priv[32], cli_pub[32], srv_random[32], scratch[512], *ch;
  usz  ch_len;
  sdrv s;
  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  ch_len =
      sdrv_test_client_hello(scratch, sizeof(scratch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  ch                             = sdrv_test_malloc_exact(scratch, ch_len);
  ch[SDRV_TEST_EXTS_LEN_OFF]     = 0xff;
  ch[SDRV_TEST_EXTS_LEN_OFF + 1] = 0xff;
  sdrv_test_blot_ext_type(ch, SDRV_TEST_KEYSHARE_TYPE_OFF);
  sdrv_test_init_any(&s);
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  free(ch);
}

/* Same corruption, targeting the transport-parameters walk specifically: a
 * ClientHello carrying a real transport_parameters extension, but whose
 * outer extensions-length claims far more than the real buffer holds, must
 * not let sdrv_find_client_tp_ext walk out of bounds either. The key_share
 * extension is left intact (so the earlier key_share walk in
 * sdrv_recv_client_hello still succeeds normally and control reaches
 * the transport-parameters walk); the TP extension's own type field is
 * blotted out so THAT walk cannot return early either. */
static void test_sdrv_tp_walk_rejects_overclaimed_exts_len(void) {
  u8  cli_priv[32], cli_pub[32], srv_random[32], scratch[512], tpbuf[16], *ch;
  usz ch_len, tp_len;
  wired_obuf tob = obuf_of(tpbuf, sizeof(tpbuf));
  sdrv       s;
  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  tp_len = tparam_put_int(&tob, TP_MAX_DATAGRAM_FRAME_SIZE, 65535);
  CHECK(tp_len != 0);
  ch_len = sdrv_test_client_hello_tp(
      scratch, sizeof(scratch), cli_pub, srv_random,
      wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  ch                             = sdrv_test_malloc_exact(scratch, ch_len);
  ch[SDRV_TEST_EXTS_LEN_OFF]     = 0xff;
  ch[SDRV_TEST_EXTS_LEN_OFF + 1] = 0xff;
  sdrv_test_blot_ext_type(ch, SDRV_TEST_TP_TYPE_OFF);
  sdrv_test_init_any(&s);
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  free(ch);
}

/* A single extension whose OWN length field claims more bytes than remain
 * in an otherwise validly-clamped extensions list must also be rejected,
 * not just an overclaimed outer extensions-length. The first extension after
 * the extensions-length field is supported_versions; its own 2-byte
 * ext_data length sits right after its 2-byte type. */
static void test_sdrv_keyshare_walk_rejects_overclaimed_ext_payload_len(void) {
  u8   cli_priv[32], cli_pub[32], srv_random[32], scratch[512], *ch;
  usz  ch_len, first_ext_len_off;
  sdrv s;
  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  ch_len =
      sdrv_test_client_hello(scratch, sizeof(scratch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  ch                        = sdrv_test_malloc_exact(scratch, ch_len);
  first_ext_len_off         = SDRV_TEST_EXTS_LEN_OFF + 2 + 2;
  ch[first_ext_len_off]     = 0xff;
  ch[first_ext_len_off + 1] = 0xff;
  sdrv_test_init_any(&s);
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  free(ch);
}

/* Boundary: the extensions-length field exactly equal to the real remaining
 * bytes (no corruption at all -- this is simply a genuine, well-formed
 * ClientHello built at its exact real size) must still parse successfully.
 * Proves the fix does not reject valid input off-by-one. */
static void test_sdrv_keyshare_walk_accepts_exact_exts_len(void) {
  u8   cli_priv[32], cli_pub[32], srv_random[32], scratch[512], *ch;
  usz  ch_len;
  sdrv s;
  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  ch_len =
      sdrv_test_client_hello(scratch, sizeof(scratch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  ch = sdrv_test_malloc_exact(scratch, ch_len);
  sdrv_test_init_any(&s);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  free(ch);
}

/* The message-level offset of the single cipher_suites entry that
 * sdrv_test_client_hello builds (RFC 9846 4.2.2: legacy_version(2)
 * random(32) session_id_len(1)=0 cipher_suites_len(2)=2 cipher_suites(2)),
 * right after the 4-byte handshake header put_prefix begins writing at
 * (hs_begin returns 4): 4 + 2 + 32 + 1 + 2 = 41. */
#define SDRV_TEST_CIPHER_SUITE_OFF 41

/* The message-level offset of the ServerHello.cipher_suite field that
 * shb_prefix writes (RFC 9846 4.2.3): legacy_version(2) random(32)
 * session_id_len(1)=0 (no length-prefixed cipher_suites vector here, unlike
 * the ClientHello -- ServerHello.cipher_suite is a single bare value), right
 * after the 4-byte handshake header: 4 + 2 + 32 + 1 = 39 (sdrv_test_
 * client_hello's ClientHello always has an empty legacy_session_id, so sdrv
 * always echoes an empty session_id_echo here too). */
#define SDRV_TEST_SH_CIPHER_SUITE_OFF 39

/* Overwrite the single cipher_suites entry sdrv_test_client_hello built with
 * suite (big-endian). */
static void sdrv_test_set_suite(u8* ch, u16 suite) {
  ch[SDRV_TEST_CIPHER_SUITE_OFF]     = (u8)(suite >> 8);
  ch[SDRV_TEST_CIPHER_SUITE_OFF + 1] = (u8)suite;
}

/* Splice a second cipher_suites entry (prepended before the existing single
 * entry) into a ClientHello built by sdrv_test_client_hello, bumping the
 * cipher_suites length field from 2 to 4 and patching the 3-byte handshake
 * length. Returns the new total length. Mirrors ch_with_sid's session_id
 * splice above. */
static usz sdrv_test_prepend_suite(
    u8* out, const u8* ch, usz ch_len, u16 suite) {
  usz tail = ch_len - SDRV_TEST_CIPHER_SUITE_OFF;
  for (usz i = 0; i < SDRV_TEST_CIPHER_SUITE_OFF; i++) {
    out[i] = ch[i];
  }
  out[SDRV_TEST_CIPHER_SUITE_OFF]     = (u8)(suite >> 8);
  out[SDRV_TEST_CIPHER_SUITE_OFF + 1] = (u8)suite;
  for (usz i = 0; i < tail; i++) {
    out[SDRV_TEST_CIPHER_SUITE_OFF + 2 + i] =
        ch[SDRV_TEST_CIPHER_SUITE_OFF + i];
  }
  /* cipher_suites length field is 2 bytes before the first entry. */
  out[SDRV_TEST_CIPHER_SUITE_OFF - 2] = 0;
  out[SDRV_TEST_CIPHER_SUITE_OFF - 1] = 4;
  hs_finish(out, ch_len + 2);
  return ch_len + 2;
}

/* Build a well-formed ClientHello and drive it to a built server flight;
 * CHECKs recv_client_hello and build_server_flight both succeed. Returns the
 * negotiated cipher_suite the caller can inspect on s, and the ServerHello
 * bytes in sh (sh_len). */
static void sdrv_test_negotiate(
    sdrv* s, const u8* ch, usz ch_len, u8* sh, usz sh_cap, usz* sh_len) {
  u8           srv_priv[32], srv_pub[32], cert_priv[32], srv_random[32];
  u8           flight[2048];
  usz          hs_len;
  sdrv_init_in in;
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]   = (u8)(0x40 + i);
    cert_priv[i]  = (u8)(0x80 + i);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  in = (sdrv_init_in){srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
  sdrv_test_drive(
      s, &in, ch, ch_len, srv_random, sh, sh_cap, sh_len, flight,
      sizeof(flight), &hs_len);
}

/* A single AES_128_GCM_SHA256 offer negotiates AES_128_GCM_SHA256, echoed in
 * the ServerHello.cipher_suite field. */
static void test_sdrv_suite_aes_only(void) {
  u8   cli_priv[32], cli_pub[32], srv_random[32], ch[512], sh[256];
  usz  ch_len, sh_len;
  sdrv s;
  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  sdrv_test_set_suite(ch, TLS_AES_128_GCM_SHA256);

  sdrv_test_negotiate(&s, ch, ch_len, sh, sizeof(sh), &sh_len);
  CHECK(s.cipher_suite == TLS_AES_128_GCM_SHA256);
  CHECK(
      (u16)(sh[SDRV_TEST_SH_CIPHER_SUITE_OFF] << 8 |
            sh[SDRV_TEST_SH_CIPHER_SUITE_OFF + 1]) == TLS_AES_128_GCM_SHA256);
}

/* A single CHACHA20_POLY1305_SHA256 offer negotiates CHACHA20_POLY1305_
 * SHA256 (the only overlap), echoed in the ServerHello. This is the exact
 * shape quic-go sends when configured chacha20-only for interop. */
static void test_sdrv_suite_chacha_only(void) {
  u8   cli_priv[32], cli_pub[32], srv_random[32], ch[512], sh[256];
  usz  ch_len, sh_len;
  sdrv s;
  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  sdrv_test_set_suite(ch, TLS_CHACHA20_POLY1305_SHA256);

  sdrv_test_negotiate(&s, ch, ch_len, sh, sizeof(sh), &sh_len);
  CHECK(s.cipher_suite == TLS_CHACHA20_POLY1305_SHA256);
  CHECK(
      (u16)(sh[SDRV_TEST_SH_CIPHER_SUITE_OFF] << 8 |
            sh[SDRV_TEST_SH_CIPHER_SUITE_OFF + 1]) ==
      TLS_CHACHA20_POLY1305_SHA256);
}

/* Offering both CHACHA20_POLY1305_SHA256 and AES_128_GCM_SHA256 (in that
 * wire order) still negotiates AES_128_GCM_SHA256: RFC 9846 B.4 priority is
 * the server's choice, independent of the client's offer order. */
static void test_sdrv_suite_prefers_aes(void) {
  u8   cli_priv[32], cli_pub[32], srv_random[32];
  u8   ch[512], ch2[700], sh[256];
  usz  ch_len, ch2_len, sh_len;
  sdrv s;
  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  sdrv_test_set_suite(ch, TLS_CHACHA20_POLY1305_SHA256);
  ch2_len =
      sdrv_test_prepend_suite(ch2, ch, ch_len, TLS_CHACHA20_POLY1305_SHA256);
  /* now offers [CHACHA20_POLY1305_SHA256, CHACHA20_POLY1305_SHA256]; patch
   * the second (originally-single) entry back to AES so the offer is
   * [CHACHA, AES] -- CHACHA first, AES second, AES must still win. */
  sdrv_test_set_suite(
      ch2 + 2, TLS_AES_128_GCM_SHA256); /* shifted by the +2 splice */

  sdrv_test_negotiate(&s, ch2, ch2_len, sh, sizeof(sh), &sh_len);
  CHECK(s.cipher_suite == TLS_AES_128_GCM_SHA256);
}

/* A suite this SDK implements no AEAD for (TLS_AES_128_CCM_SHA256, 0x1304)
 * has no overlap with [AES_128, AES_256, CHACHA20] -- the handshake must
 * fail rather than fall back to an unconfigured suite (the
 * bug this whole feature fixes: silently keying with a suite the peer never
 * agreed to). */
static void test_sdrv_suite_no_overlap_fails(void) {
  u8   cli_priv[32], cli_pub[32], srv_random[32], srv_priv[32], srv_pub[32];
  u8   cert_priv[32], ch[512];
  usz  ch_len;
  sdrv s;
  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_priv[i]   = (u8)(0x40 + i);
    cert_priv[i]  = (u8)(0x80 + i);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  wired_x25519_base(srv_pub, srv_priv);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  sdrv_test_set_suite(ch, 0x1304);

  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(&s, &in);
  }
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
}

/* A cipher_suites vector whose declared byte length is odd (not a whole
 * number of 2-byte suites) is rejected outright rather than truncated or
 * read past its real end -- built at its exact real size (sdrv_test_
 * malloc_exact) so any overread is a real heap-buffer-overflow under
 * AddressSanitizer, not a silently-succeeding read into stack padding. */
static void test_sdrv_suite_malformed_vec(void) {
  u8   cli_priv[32], cli_pub[32], srv_random[32], scratch[512], *ch;
  usz  ch_len;
  sdrv s;
  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  ch_len =
      sdrv_test_client_hello(scratch, sizeof(scratch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  /* cipher_suites length field (2 bytes before the entry) claims 3 bytes: odd,
   * not a whole number of suites. */
  scratch[SDRV_TEST_CIPHER_SUITE_OFF - 1] = 3;
  ch = sdrv_test_malloc_exact(scratch, ch_len);
  sdrv_test_init_any(&s);
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  free(ch);
}

/* A cipher_suites vector whose declared byte length overruns the real
 * ClientHello body must also be rejected, not read past the buffer -- same
 * exact-size-allocation technique as the odd-length case above. */
static void test_sdrv_suite_vec_overruns_body(void) {
  u8   cli_priv[32], cli_pub[32], srv_random[32], scratch[512], *ch;
  usz  ch_len;
  sdrv s;
  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  ch_len =
      sdrv_test_client_hello(scratch, sizeof(scratch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  /* cipher_suites length field claims 0xfffe bytes -- wildly past the real
   * ClientHello body. */
  scratch[SDRV_TEST_CIPHER_SUITE_OFF - 2] = 0xff;
  scratch[SDRV_TEST_CIPHER_SUITE_OFF - 1] = 0xfe;
  ch = sdrv_test_malloc_exact(scratch, ch_len);
  sdrv_test_init_any(&s);
  CHECK(!sdrv_recv_client_hello(&s, ch, ch_len));
  free(ch);
}

/* RFC 9000 7.3 / RFC 9001 5.2, post-Retry accept: original_destination_
 * connection_id in the EncryptedExtensions transport parameters must carry
 * the true first Initial's DCID (token-recovered), NOT the Initial-key
 * derivation input (the Retry's own SCID) -- sdrv_set_cids_retried
 * keeps the two separate (sdrv.h), and emit_ee must advertise the former
 * (s->tp_odcid) while s->odcid stays the latter for key derivation. */
static void test_sdrv_retry_advertises_true_odcid_not_key_derivation_dcid(
    void) {
  static const u8 retry_scid[]  = {0x11, 0x22, 0x33, 0x44};
  static const u8 server_scid[] = {0xaa, 0xbb, 0xcc};
  static const u8 true_odcid[]  = {0x83, 0x94, 0xc8, 0xf0,
                                   0x3e, 0x51, 0x57, 0x08};
  u8              cli_pub[32], srv_random[32], ch[512], sh[256], flight[2048];
  usz             ch_len, hs_len, p = 0;
  const u8*       ee;
  usz             eel;
  wired_span      tp, cid;
  stp_out         cido = {0, &cid};
  sdrv            s;

  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  CHECK(sdrv_set_cids_retried(
      &s, wired_span_of(retry_scid, sizeof(retry_scid)),
      wired_span_of(server_scid, sizeof(server_scid)),
      wired_span_of(true_odcid, sizeof(true_odcid))));

  /* odcid (key derivation) is the Retry's SCID; tp_odcid (TP advert) is the
   * true original -- the two must not collapse into one field. */
  CHECK(s.odcid_len == sizeof(retry_scid));
  CHECK(tparam_cid_match(
      wired_span_of(s.odcid, s.odcid_len),
      wired_span_of(retry_scid, sizeof(retry_scid))));
  CHECK(s.tp_odcid_len == sizeof(true_odcid));
  CHECK(tparam_cid_match(
      wired_span_of(s.tp_odcid, s.tp_odcid_len),
      wired_span_of(true_odcid, sizeof(true_odcid))));

  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(ch_len != 0);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  {
    wired_obuf      sh_ob = obuf_of(sh, sizeof(sh));
    wired_obuf      fl_ob = obuf_of(flight, sizeof(flight));
    sdrv_flight_out fo    = {&sh_ob, &fl_ob};
    CHECK(sdrv_build_server_flight(&s, srv_random, &fo));
    hs_len = fl_ob.len;
  }
  CHECK(next_hs(flight, hs_len, &p, &ee, &eel));
  CHECK(tpext_decode(wired_span_of(ee + 15, eel - 15), &tp) != 0);

  /* the wire TP is the true ODCID, never the Retry SCID used for keys. */
  CHECK(stp_parse(tp, TP_ORIGINAL_DESTINATION_CONNECTION_ID, &cido) == 1);
  CHECK(
      cid.n == sizeof(true_odcid) &&
      tparam_cid_match(cid, wired_span_of(true_odcid, sizeof(true_odcid))));
  CHECK(!tparam_cid_match(cid, wired_span_of(retry_scid, sizeof(retry_scid))));
}

/* RFC 9846 4.3.11: append a pre_shared_key extension (single identity, single
 * binder) to the tail of a ClientHello previously built by
 * sdrv_test_client_hello (which has a fixed extensions layout: no session_id,
 * one cipher suite -- see put_prefix), and patch both the extensions-length
 * field and the handshake-message length. RFC 9846 4.3.9: pre_shared_key
 * requires a qualifying psk_key_exchange_modes, so that extension is written
 * first, immediately followed by pre_shared_key so pre_shared_key stays the
 * last extension (4.3.11) -- a pure append, no splice. Returns the new total
 * length, or 0 if out is too small. Also sets *psk_ext_off to the
 * pre_shared_key TLV's own offset within out (header included) -- tests need
 * this to independently recompute the binder truncation point. */
static usz sdrv_test_append_psk_with_modes(
    u8*                  out,
    usz                  out_cap,
    const u8*            ch,
    usz                  ch_len,
    const u8*            modes,
    usz                  modes_len,
    const tlsext_psk_in* psk,
    usz*                 psk_ext_off) {
  /* Extensions-length field sits right after the fixed prefix: header(4) +
   * legacy_version+random(34) + session_id_len(1)=0 + cipher_suites(2+2) +
   * compression_methods(1+1) = 45, matching put_prefix's `off + 41` (body
   * offset 41) plus the 4-byte handshake header. */
  usz        exts_len_off = 45;
  usz        old_exts_len;
  u8         scratch[320];
  wired_obuf eob = obuf_of(scratch, sizeof(scratch));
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

static usz sdrv_test_append_psk(
    u8*                  out,
    usz                  out_cap,
    const u8*            ch,
    usz                  ch_len,
    const tlsext_psk_in* psk,
    usz*                 psk_ext_off) {
  u8  modes[8];
  usz modes_len;
  if (!tlsext_psk_modes(modes, sizeof(modes), &modes_len)) {
    return 0;
  }
  return sdrv_test_append_psk_with_modes(
      out, out_cap, ch, ch_len, modes, modes_len, psk, psk_ext_off);
}

/* RFC 9846 4.3.10/4.3.11: append the empty early_data extension (0x002a) and
 * psk_key_exchange_modes (4.3.9, required by pre_shared_key) followed by a
 * pre_shared_key extension (single identity, single binder) -- pre_shared_key
 * MUST stay the last extension (4.3.11), so the other two go first. Same
 * offset accounting as sdrv_test_append_psk; *psk_ext_off is set to the
 * pre_shared_key TLV's own offset (after early_data+modes), matching what
 * sdrv_test_psk_truncate_len expects. */
static usz sdrv_test_append_early_data_then_psk(
    u8*                  out,
    usz                  out_cap,
    const u8*            ch,
    usz                  ch_len,
    const tlsext_psk_in* psk,
    usz*                 psk_ext_off) {
  usz        exts_len_off = 45;
  usz        old_exts_len;
  u8         ed[4], modes[8];
  usz        ed_len, modes_len;
  u8         scratch[320];
  wired_obuf eob  = obuf_of(scratch, sizeof(scratch));
  usz        head = ch_len;
  if (!tlsext_early_data_ch(ed, sizeof(ed), &ed_len)) {
    return 0;
  }
  if (!tlsext_psk_modes(modes, sizeof(modes), &modes_len)) {
    return 0;
  }
  if (!tlsext_pre_shared_key(psk, &eob)) {
    return 0;
  }
  if (ch_len + ed_len + modes_len + eob.len > out_cap) {
    return 0;
  }
  for (usz i = 0; i < ch_len; i++) {
    out[i] = ch[i];
  }
  old_exts_len = (usz)out[exts_len_off] << 8 | out[exts_len_off + 1];
  for (usz i = 0; i < ed_len; i++) {
    out[head + i] = ed[i];
  }
  head += ed_len;
  for (usz i = 0; i < modes_len; i++) {
    out[head + i] = modes[i];
  }
  head += modes_len;
  *psk_ext_off = head;
  for (usz i = 0; i < eob.len; i++) {
    out[head + i] = scratch[i];
  }
  be_put_be16(
      out + exts_len_off, (u16)(old_exts_len + ed_len + modes_len + eob.len));
  hs_finish(out, head + eob.len);
  return head + eob.len;
}

/* RFC 9846 4.3.11.2: the truncation point (right before the binders_len
 * field), independently derived from the wire layout for tests -- see
 * sdrv_psk_truncate's doc in sdrv.c for the byte accounting. */
static usz sdrv_test_psk_truncate_len(usz psk_ext_off, usz id_len) {
  return psk_ext_off + 12 + id_len;
}

/* RFC 9846 4.7.1: the PSK a ticket actually offers is derived from the
 * resumption_secret this SDK stores in ticket.secret --
 * HKDF-Expand-Label(res_master_secret, "resumption", ticket_nonce, 32),
 * the fixtures' ticket_nonce being the single byte 0x00 (zero-initialized,
 * as in RFC 8448 4). Test-side mirror so fixtures compute a binder over the
 * same PSK sdrv.c will derive when it opens the ticket. */
static void sdrv_test_psk_from_res_master(
    const u8 res_master_secret[TICKET_SECRET_LEN], u8 psk_out[32]) {
  static const u8 nonce[1] = {0};
  hkdf_label      l        = {"resumption", 10, {nonce, 1}};
  hkdf_expand_label(res_master_secret, &l, wired_mspan_of(psk_out, 32));
}

/* A resumption PSK setup shared by the accept/fallback/abort tests: an sdrv
 * with a fixed ticket_key, a plain ClientHello, and a sealed ticket whose
 * resumption_secret (secret) and the PSK actually derived from it
 * (psk) are both known to the test. */
typedef struct {
  u8  ticket_key[TICKET_KEY_LEN];
  u8  secret[TICKET_SECRET_LEN]; /* resumption_secret */
  u8  psk[32];                   /* HKDF-Expand-Label(secret, ...) */
  u8  sealed[TICKET_SEALED_LEN];
  u8  ch[600];
  usz ch_len;
  u8  cli_pub[32], srv_random[32];
} sdrv_psk_fixture;

/* RFC 9846 4.7.1: the fixture ticket's original full-handshake time, which
 * an accepted resumption must carry forward (sdrv.psk_origin_at). */
#define SDRV_TEST_ORIGIN_AT 1700000000ULL

static void sdrv_psk_fixture_init(sdrv_psk_fixture* f) {
  u8     cli_priv[32];
  ticket t = {{0},
              0,
              7200,
              0,
              0,
              0,
              TLS_AES_128_GCM_SHA256,
              {0},
              SDRV_TEST_ORIGIN_AT,
              VERSION_1,
              {0}};
  /* RFC 9846 4.3.11.1: issued "now" and the PSK offer's ticket_age claims 0ms
   * elapsed (set where the offer is built) -- freshness holds trivially so
   * these fixtures exercise 0-RTT accept/reject on their own axis, not on
   * ticket age. */
  t.issued_at = wired_clock_epoch_secs();
  for (usz i = 0; i < 32; i++) {
    f->ticket_key[i] = (u8)(0xc0 + i);
    cli_priv[i]      = (u8)(i + 1);
    f->srv_random[i] = (u8)(0xa0 + i);
  }
  for (usz i = 0; i < TICKET_SECRET_LEN; i++) {
    f->secret[i] = (u8)(0x50 + i);
    t.secret[i]  = f->secret[i];
  }
  sdrv_test_psk_from_res_master(f->secret, f->psk);
  wired_x25519_base(f->cli_pub, cli_priv);
  ticket_seal(&t, f->ticket_key, f->sealed);
  f->ch_len =
      sdrv_test_client_hello(f->ch, sizeof(f->ch), f->cli_pub, f->srv_random);
  CHECK(f->ch_len != 0);
}

/* A ClientHello with no pre_shared_key extension is completely
 * unaffected by resumption support being enabled -- same acceptance, same
 * psk_accepted (0), same flight-buildable outcome as with resumption
 * disabled. This is the regression guard: sdrv_ch_take_psk must be a true
 * no-op on this path. */
static void test_sdrv_psk_absent_leaves_full_handshake_unchanged(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               sh[256], flight[2048];
  wired_obuf       sh_ob, fl_ob;
  sdrv_flight_out  fo;
  sdrv_psk_fixture_init(&f);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s, &in);
  }
  CHECK(sdrv_recv_client_hello(&s, f.ch, f.ch_len));
  CHECK(s.psk_accepted == 0);
  CHECK(s.psk_dhe_ke == 0); /* RFC 9846 4.3.9: no psk_key_exchange_modes */
  sh_ob = obuf_of(sh, sizeof(sh));
  fl_ob = obuf_of(flight, sizeof(flight));
  fo    = (sdrv_flight_out){&sh_ob, &fl_ob};
  CHECK(sdrv_build_server_flight(&s, f.srv_random, &fo));
}

/* RFC 9846 4.7.1 pin: PSK = HKDF-Expand-Label(secret 0x50..0x6f,
 * "resumption", ticket_nonce 0x00, 32). HkdfLabel info is 00 20 | 10
 * "tls13 resumption" | 01 00 (the same info RFC 8448 4 shows); the output
 * was computed independently with Python's hmac/hashlib, so the fixture
 * mirror above cannot agree with sdrv.c by sharing one mistake. */
static void test_sdrv_psk_fixture_pinned(void) {
  static const u8  want[32] = {0xfa, 0x3e, 0xbb, 0xe3, 0x6e, 0x73, 0xee, 0x04,
                               0x01, 0xac, 0x25, 0xf1, 0x3a, 0x01, 0x88, 0xe1,
                               0x6f, 0xea, 0x04, 0xd7, 0x06, 0xba, 0xf7, 0x50,
                               0x6b, 0xca, 0x0d, 0x4b, 0xaf, 0x8a, 0x5f, 0x2d};
  sdrv_psk_fixture f;
  sdrv_psk_fixture_init(&f);
  CHECK(ct_diffn(f.psk, want, 32) == 0);
}

/* A valid ticket with a correctly computed binder is accepted --
 * psk_accepted set, psk_secret recorded, and the flight still builds (the
 * PSK-branch key schedule in sdrv_flight.c's sdrv_flight_derive_secret runs end
 * to end).
 */
static void test_sdrv_psk_valid_ticket_and_binder_accepted(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               ch2[800];
  u8               binder[HKDF_PRK];
  usz              ch2_len, psk_ext_off, trunc_len;
  u8               sh[256], flight[2048];
  wired_obuf       sh_ob, fl_ob;
  sdrv_flight_out  fo;
  sdrv_psk_fixture_init(&f);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);

  /* Placeholder binder first, to learn the extension's own offset and the
   * truncation length -- pre_shared_key's wire size does not depend on the
   * binder's content, only its length (fixed at HKDF_PRK here), so the
   * offsets computed from this placeholder pass are exactly the ones the
   * real binder (computed below) will also occupy. */
  {
    u8            zero_binder[HKDF_PRK] = {0};
    tlsext_psk_in psk                   = {
        wired_span_of(f.sealed, sizeof(f.sealed)), 0,
        wired_span_of(zero_binder, sizeof(zero_binder))};
    ch2_len = sdrv_test_append_psk(
        ch2, sizeof(ch2), f.ch, f.ch_len, &psk, &psk_ext_off);
    CHECK(ch2_len != 0);
  }
  trunc_len = sdrv_test_psk_truncate_len(psk_ext_off, sizeof(f.sealed));
  tls_binder_compute(f.psk, wired_span_of(ch2, trunc_len), binder);
  {
    tlsext_psk_in psk = {
        wired_span_of(f.sealed, sizeof(f.sealed)), 0,
        wired_span_of(binder, sizeof(binder))};
    ch2_len = sdrv_test_append_psk(
        ch2, sizeof(ch2), f.ch, f.ch_len, &psk, &psk_ext_off);
    CHECK(ch2_len != 0);
  }

  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s, &in);
    sdrv_set_early_data(&s, 1);
  }
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(s.psk_accepted == 1);
  CHECK(s.early_data_accepted == 0); /* RFC 9846 4.3.10: no early_data ext */
  CHECK(s.psk_dhe_ke == 1);          /* RFC 9846 4.3.9 */
  CHECK(s.psk_origin_at == SDRV_TEST_ORIGIN_AT); /* RFC 9846 4.7.1 */
  for (usz i = 0; i < 32; i++) {
    CHECK(s.psk_secret[i] == f.psk[i]);
  }
  sh_ob = obuf_of(sh, sizeof(sh));
  fl_ob = obuf_of(flight, sizeof(flight));
  fo    = (sdrv_flight_out){&sh_ob, &fl_ob};
  CHECK(sdrv_build_server_flight(&s, f.srv_random, &fo));
}

/* f's ClientHello re-offered with only offer_suite and f's sealed ticket,
 * its binder computed over psk under binder_suite (Hash.length bytes, RFC
 * 9846 4.3.11.2). Returns the ClientHello length. */
static usz sdrv_test_psk_ch_suite(
    sdrv_psk_fixture* f,
    u16               offer_suite,
    u16               binder_suite,
    const u8*         psk,
    u8*               ch2,
    usz               cap) {
  u8            binder[48] = {0};
  usz           off        = 0;
  tlsext_psk_in in         = {
      wired_span_of(f->sealed, sizeof(f->sealed)), 0,
      wired_span_of(binder, tls_hash_of(binder_suite)->len)};
  sdrv_test_set_suite(f->ch, offer_suite);
  CHECK(sdrv_test_append_psk(ch2, cap, f->ch, f->ch_len, &in, &off) != 0);
  tls_binder_compute_suite(
      binder_suite, psk,
      wired_span_of(ch2, sdrv_test_psk_truncate_len(off, sizeof(f->sealed))),
      binder);
  return sdrv_test_append_psk(ch2, cap, f->ch, f->ch_len, &in, &off);
}

static void sdrv_test_psk_init_srv(sdrv* s, const sdrv_psk_fixture* f) {
  u8 srv_priv[32], srv_pub[32], cert_priv[32];
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f->ticket_key};
  sdrv_init(s, &in);
}

/* RFC 9846 4.3.11: the server MUST ensure the selected PSK's hash matches
 * the negotiated suite's. A SHA-256 ticket offered by a client that only
 * speaks TLS_AES_256_GCM_SHA384 is unusable: the PSK is ignored and a full
 * handshake proceeds -- no abort, no SHA-384 schedule over a 32-byte PSK. */
static void test_sdrv_psk_hash_mismatch_falls_back(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800];
  usz              ch2_len;
  sdrv_psk_fixture_init(&f);
  ch2_len = sdrv_test_psk_ch_suite(
      &f, TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256, f.psk, ch2,
      sizeof ch2);
  sdrv_test_psk_init_srv(&s, &f);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 1);
  CHECK(s.cipher_suite == TLS_AES_256_GCM_SHA384);
  CHECK(s.psk_accepted == 0);
}

/* f's ticket re-sealed as issued age_secs before a pinned now (lifetime
 * 7200 s) and offered with f's PSK binder; returns whether the PSK was
 * accepted. */
static int sdrv_test_psk_aged(u64 age_secs) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800];
  usz              ch2_len;
  u64              now = wired_clock_epoch_secs();
  ticket           t   = {{0}, 0, 7200,      0,  0, 0, TLS_AES_128_GCM_SHA256,
                          {0}, 0, VERSION_1, {0}};
  sdrv_psk_fixture_init(&f);
  t.issued_at = now - age_secs;
  bytes_memcpy(t.secret, f.secret, TICKET_SECRET_LEN);
  ticket_seal(&t, f.ticket_key, f.sealed);
  ch2_len = sdrv_test_psk_ch_suite(
      &f, TLS_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256, f.psk, ch2,
      sizeof ch2);
  sdrv_test_psk_init_srv(&s, &f);
  sdrv_set_ticket_now(&s, now);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 1);
  return s.psk_accepted;
}

/* RFC 9846 4.7.1: a ticket is usable only within its ticket_lifetime. An
 * expired one is ignored like an unknown identity (full handshake, RFC 9846
 * 4.3.11), even for plain 1-RTT resumption without early data. Boundary:
 * age lifetime - 1 resumes, age == lifetime does not. */
static void test_sdrv_psk_expired_ticket_falls_back(void) {
  CHECK(sdrv_test_psk_aged(7200 - 60) == 1);
  CHECK(sdrv_test_psk_aged(7200) == 0);
  CHECK(sdrv_test_psk_aged(7200 * 10) == 0);
}

/* RFC 9846 4.7.1: lifetime counts from issuance, so a ticket sealed with
 * an issued_at later than now (the server's clock stepped back) is ignored
 * like an unknown identity, as newtoken's within_lifetime does. Boundary:
 * issued == now resumes, issued == now + 1 does not. */
static void test_sdrv_psk_future_ticket_falls_back(void) {
  CHECK(sdrv_test_psk_aged(0) == 1);
  CHECK(sdrv_test_psk_aged((u64)0 - 1) == 0);
}

/* A ticket issued under TLS_AES_256_GCM_SHA384 resumes under it: PSK =
 * HKDF-Expand-Label(resumption_secret, "resumption", 0x00, 48) over
 * SHA-384 (RFC 9846 4.7.1, raw hkdf_expand_label_384 here), its 48-byte
 * binder verifies, and the PSK flight builds. */
static void test_sdrv_psk_sha384_ticket_accepted(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800], psk[48], sh[256], flight[2048];
  usz              ch2_len;
  ticket           t = {{0}, 0, 7200,      0,  0, 0, TLS_AES_256_GCM_SHA384,
                        {0}, 0, VERSION_1, {0}};
  static const u8  nonce[1] = {0};
  hkdf_label       l        = {"resumption", 10, {nonce, 1}};
  wired_obuf       sh_ob    = obuf_of(sh, sizeof sh);
  wired_obuf       fl_ob    = obuf_of(flight, sizeof flight);
  sdrv_flight_out  fo       = {&sh_ob, &fl_ob};
  sdrv_psk_fixture_init(&f);
  t.issued_at = wired_clock_epoch_secs();
  for (usz i = 0; i < TICKET_SECRET_LEN; i++) {
    t.secret[i] = (u8)(0x50 + i);
  }
  ticket_seal(&t, f.ticket_key, f.sealed);
  CHECK(hkdf_expand_label_384(t.secret, &l, wired_mspan_of(psk, 48)) == 1);
  ch2_len = sdrv_test_psk_ch_suite(
      &f, TLS_AES_256_GCM_SHA384, TLS_AES_256_GCM_SHA384, psk, ch2, sizeof ch2);
  sdrv_test_psk_init_srv(&s, &f);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 1);
  CHECK(s.psk_accepted == 1);
  CHECK(ct_diffn(s.psk_secret, psk, 48) == 0);
  CHECK(sdrv_build_server_flight(&s, f.srv_random, &fo));
}

/* RFC 9846 4.3.9/4.3.11 / 8446-040: pre_shared_key offered WITHOUT a
 * psk_key_exchange_modes extension must be rejected with missing_extension
 * (alert 109) -- append pre_shared_key directly (bypassing
 * sdrv_test_append_psk's psk_key_exchange_modes prefix) to build exactly
 * that ClientHello. */
static usz sdrv_test_append_psk_no_modes(
    u8* out, usz out_cap, const u8* ch, usz ch_len, const tlsext_psk_in* psk) {
  usz        exts_len_off = SDRV_TEST_EXTS_LEN_OFF;
  usz        old_exts_len;
  u8         scratch[320];
  wired_obuf eob = obuf_of(scratch, sizeof(scratch));
  if (!tlsext_pre_shared_key(psk, &eob)) {
    return 0;
  }
  if (ch_len + eob.len > out_cap) {
    return 0;
  }
  for (usz i = 0; i < ch_len; i++) {
    out[i] = ch[i];
  }
  old_exts_len = (usz)out[exts_len_off] << 8 | out[exts_len_off + 1];
  for (usz i = 0; i < eob.len; i++) {
    out[ch_len + i] = scratch[i];
  }
  be_put_be16(out + exts_len_off, (u16)(old_exts_len + eob.len));
  hs_finish(out, ch_len + eob.len);
  return ch_len + eob.len;
}

static void test_sdrv_psk_without_modes_rejected(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               ch2[800];
  u8               binder[HKDF_PRK] = {0};
  usz              ch2_len;
  tlsext_psk_in    psk;
  sdrv_psk_fixture_init(&f);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  psk = (tlsext_psk_in){
      wired_span_of(f.sealed, sizeof(f.sealed)), 0,
      wired_span_of(binder, sizeof(binder))};
  ch2_len =
      sdrv_test_append_psk_no_modes(ch2, sizeof(ch2), f.ch, f.ch_len, &psk);
  CHECK(ch2_len != 0);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s, &in);
  }
  CHECK(!sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(sdrv_last_error(&s) == 0x016d); /* missing_extension */
}

/* RFC 9846 4.3.9: a modes list carrying psk_ke AND psk_dhe_ke still
 * resumes -- psk_dhe_ke anywhere in the list qualifies the offer. */
static void test_sdrv_psk_ke_and_dhe_ke_still_resumes(void) {
  /* type 45, len 3, list_len 2, psk_ke(0), psk_dhe_ke(1) */
  static const u8  both[7] = {0x00, 0x2d, 0x00, 0x03, 0x02, 0x00, 0x01};
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800], binder[HKDF_PRK];
  usz              ch2_len, psk_ext_off, trunc_len;
  sdrv_psk_fixture_init(&f);
  {
    u8            zero_binder[HKDF_PRK] = {0};
    tlsext_psk_in psk                   = {
        wired_span_of(f.sealed, sizeof(f.sealed)), 0,
        wired_span_of(zero_binder, sizeof(zero_binder))};
    ch2_len = sdrv_test_append_psk_with_modes(
        ch2, sizeof(ch2), f.ch, f.ch_len, both, sizeof(both), &psk,
        &psk_ext_off);
    CHECK(ch2_len != 0);
  }
  trunc_len = sdrv_test_psk_truncate_len(psk_ext_off, sizeof(f.sealed));
  tls_binder_compute(f.psk, wired_span_of(ch2, trunc_len), binder);
  {
    tlsext_psk_in psk = {
        wired_span_of(f.sealed, sizeof(f.sealed)), 0,
        wired_span_of(binder, sizeof(binder))};
    ch2_len = sdrv_test_append_psk_with_modes(
        ch2, sizeof(ch2), f.ch, f.ch_len, both, sizeof(both), &psk,
        &psk_ext_off);
    CHECK(ch2_len != 0);
  }
  sdrv_test_psk_init_srv(&s, &f);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 1);
  CHECK(s.psk_accepted == 1);
}

/* RFC 9846 9.2: signature_algorithms is mandatory only for a
 * certificate-authenticated handshake. A resumption ClientHello whose PSK
 * is accepted omits it legally and still resumes (the PSK flight carries no
 * CertificateVerify). */
static void test_sdrv_psk_without_sig_algs_resumes(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800], sh[256], flight[2048];
  usz              ch2_len;
  wired_obuf       sh_ob, fl_ob;
  sdrv_flight_out  fo;
  sdrv_psk_fixture_init(&f);
  sdrv_test_blot_ext_type(f.ch, SDRV_TEST_SIG_ALGS_TYPE_OFF);
  ch2_len = sdrv_test_psk_ch_suite(
      &f, TLS_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256, f.psk, ch2,
      sizeof ch2);
  sdrv_test_psk_init_srv(&s, &f);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 1);
  CHECK(s.psk_accepted == 1);
  sh_ob = obuf_of(sh, sizeof(sh));
  fl_ob = obuf_of(flight, sizeof(flight));
  fo    = (sdrv_flight_out){&sh_ob, &fl_ob};
  CHECK(sdrv_build_server_flight(&s, f.srv_random, &fo));
}

/* RFC 9846 9.2: when the PSK is declined (here: an identity that does not
 * open, a plain full-handshake fallback) the handshake authenticates with a
 * certificate, so a missing signature_algorithms now aborts with
 * missing_extension (alert 109). */
static void test_sdrv_psk_rejected_without_sig_algs_missing_extension(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800];
  usz              ch2_len;
  sdrv_psk_fixture_init(&f);
  sdrv_test_blot_ext_type(f.ch, SDRV_TEST_SIG_ALGS_TYPE_OFF);
  f.sealed[0] ^= 0x01; /* the ticket no longer opens: PSK declined */
  ch2_len = sdrv_test_psk_ch_suite(
      &f, TLS_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256, f.psk, ch2,
      sizeof ch2);
  sdrv_test_psk_init_srv(&s, &f);
  CHECK(!sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(sdrv_last_error(&s) == 0x016d); /* missing_extension */
}

/* RFC 9846 9.2: with a pre_shared_key offer the mutual key_share/
 * supported_groups requirement still holds (sdrv_ch_require_ks_with_groups,
 * 8446-126) -- a PSK ClientHello carrying key_share but no supported_groups
 * is rejected with missing_extension (alert 109). */
static void test_sdrv_psk_key_share_without_groups_rejected(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800];
  usz              ch2_len;
  sdrv_psk_fixture_init(&f);
  sdrv_test_blot_ext_type(f.ch, SDRV_TEST_GROUPS_TYPE_OFF);
  ch2_len = sdrv_test_psk_ch_suite(
      &f, TLS_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256, f.psk, ch2,
      sizeof ch2);
  sdrv_test_psk_init_srv(&s, &f);
  CHECK(!sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(sdrv_last_error(&s) == 0x016d); /* missing_extension */
}

/* RFC 9846 9.2 / 4.2.1: {pre_shared_key, psk_key_exchange_modes=[psk_ke],
 * no supported_groups, no key_share, no signature_algorithms} is a
 * 9.2-conformant ClientHello (both extensions are mandatory only without a
 * PSK, and the ks/groups mutual gate passes with both absent). The server
 * cannot negotiate it -- psk_ke is unsupported and there is no share, nor a
 * group to retry with -- so it fails the normal way: handshake_failure
 * (alert 40), not missing_extension. */
static void test_sdrv_psk_ke_only_no_groups_no_share_handshake_failure(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800];
  usz              ch2_len;
  sdrv_psk_fixture_init(&f);
  /* Blot each to a DISTINCT unknown type -- three blots to the same value
   * would trip the duplicate-extension gate (alert 47) instead. */
  sdrv_test_blot_ext_type(f.ch, SDRV_TEST_SIG_ALGS_TYPE_OFF);
  f.ch[SDRV_TEST_GROUPS_TYPE_OFF]       = 0xba;
  f.ch[SDRV_TEST_GROUPS_TYPE_OFF + 1]   = 0xae;
  f.ch[SDRV_TEST_KEYSHARE_TYPE_OFF]     = 0xba;
  f.ch[SDRV_TEST_KEYSHARE_TYPE_OFF + 1] = 0xaf;
  ch2_len                               = sdrv_test_psk_ch_suite(
      &f, TLS_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256, f.psk, ch2,
      sizeof ch2);
  ch2[f.ch_len + 5] = 0x00; /* the modes TLV's single mode -> psk_ke */
  sdrv_test_psk_init_srv(&s, &f);
  CHECK(!sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(sdrv_last_error(&s) == 0x0128); /* handshake_failure, alert 40 */
}

/* RFC 9846 4.3.11 / 8446-052: pre_shared_key MUST be the last extension --
 * a ClientHello with a real extension (ALPN, re-appended) AFTER
 * pre_shared_key must be rejected with illegal_parameter (alert 47), even
 * though the offer itself (binder, psk_key_exchange_modes) is otherwise
 * well-formed. */
static void test_sdrv_psk_not_last_rejected(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               ch2[800];
  u8               binder[HKDF_PRK];
  usz              ch2_len, psk_ext_off, trunc_len;
  u8               trailer[16];
  usz              trailer_len;
  usz              exts_len;
  sdrv_psk_fixture_init(&f);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  {
    u8            zero_binder[HKDF_PRK] = {0};
    tlsext_psk_in psk                   = {
        wired_span_of(f.sealed, sizeof(f.sealed)), 0,
        wired_span_of(zero_binder, sizeof(zero_binder))};
    ch2_len = sdrv_test_append_psk(
        ch2, sizeof(ch2), f.ch, f.ch_len, &psk, &psk_ext_off);
    CHECK(ch2_len != 0);
  }
  trunc_len = sdrv_test_psk_truncate_len(psk_ext_off, sizeof(f.sealed));
  tls_binder_compute(f.psk, wired_span_of(ch2, trunc_len), binder);
  {
    tlsext_psk_in psk = {
        wired_span_of(f.sealed, sizeof(f.sealed)), 0,
        wired_span_of(binder, sizeof(binder))};
    ch2_len = sdrv_test_append_psk(
        ch2, sizeof(ch2), f.ch, f.ch_len, &psk, &psk_ext_off);
    CHECK(ch2_len != 0);
  }
  /* Append a second, real cookie-shaped extension (RFC 9846 4.3.2, type 44)
   * after pre_shared_key -- any real TLV after it violates 4.3.11. It must be
   * well-formed, or the shape gate answers decode_error (50) first. */
  trailer[0]  = 0x00;
  trailer[1]  = 0x2c; /* extension_type: cookie */
  trailer[2]  = 0x00;
  trailer[3]  = 0x03; /* ext_data length */
  trailer[4]  = 0x00; /* cookie<1..2^16-1> length */
  trailer[5]  = 0x01;
  trailer[6]  = 0xab;
  trailer_len = 7;
  exts_len =
      (usz)ch2[SDRV_TEST_EXTS_LEN_OFF] << 8 | ch2[SDRV_TEST_EXTS_LEN_OFF + 1];
  for (usz i = 0; i < trailer_len; i++) {
    ch2[ch2_len + i] = trailer[i];
  }
  be_put_be16(ch2 + SDRV_TEST_EXTS_LEN_OFF, (u16)(exts_len + trailer_len));
  hs_finish(ch2, ch2_len + trailer_len);
  ch2_len += trailer_len;

  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s, &in);
  }
  CHECK(!sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(sdrv_last_error(&s) == 0x012f); /* illegal_parameter */
}

/* Build a ClientHello carrying early_data + pre_shared_key (a real binder
 * over the correct truncation), returning the accepted-PSK setup shared by
 * the 0-RTT accept/replay tests below. */
static usz sdrv_test_0rtt_ch(
    sdrv_psk_fixture* f, u8* ch2, usz ch2_cap, usz* psk_ext_off) {
  usz ch2_len;
  u8  binder[HKDF_PRK];
  usz trunc_len;
  {
    u8            zero_binder[HKDF_PRK] = {0};
    tlsext_psk_in psk                   = {
        wired_span_of(f->sealed, sizeof(f->sealed)), 0,
        wired_span_of(zero_binder, sizeof(zero_binder))};
    ch2_len = sdrv_test_append_early_data_then_psk(
        ch2, ch2_cap, f->ch, f->ch_len, &psk, psk_ext_off);
    if (ch2_len == 0) {
      return 0;
    }
  }
  trunc_len = sdrv_test_psk_truncate_len(*psk_ext_off, sizeof(f->sealed));
  tls_binder_compute(f->psk, wired_span_of(ch2, trunc_len), binder);
  {
    tlsext_psk_in psk = {
        wired_span_of(f->sealed, sizeof(f->sealed)), 0,
        wired_span_of(binder, sizeof(binder))};
    ch2_len = sdrv_test_append_early_data_then_psk(
        ch2, ch2_cap, f->ch, f->ch_len, &psk, psk_ext_off);
  }
  return ch2_len;
}

/* RFC 9846 4.3.10: 0-RTT rides only on an accepted PSK. A psk_ke-only
 * offer falls back to a full handshake, so its early_data must be refused
 * and no 0-RTT keys derived. */
static void test_sdrv_psk_ke_only_fallback_rejects_early_data(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800];
  usz              ch2_len, psk_ext_off;
  initial_keys     got;
  sdrv_psk_fixture_init(&f);
  ch2_len = sdrv_test_0rtt_ch(&f, ch2, sizeof(ch2), &psk_ext_off);
  CHECK(ch2_len != 0);
  /* The modes TLV ends right where pre_shared_key begins; its single mode
   * byte (the TLV's last) becomes psk_ke (0). */
  ch2[psk_ext_off - 1] = 0x00;
  sdrv_test_psk_init_srv(&s, &f);
  sdrv_set_early_data(&s, 1);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 1);
  CHECK(s.psk_accepted == 0);
  CHECK(s.early_data_accepted == 0);
  CHECK(sdrv_early_keys(&s, &got) == 0);
}

/* RFC 9846 9.2: a PSK declined for its modes (psk_ke only) falls back to a
 * certificate handshake, so a missing signature_algorithms is
 * missing_extension (alert 109). */
static void test_sdrv_psk_ke_only_without_sig_algs_rejected(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800];
  usz              ch2_len;
  sdrv_psk_fixture_init(&f);
  sdrv_test_blot_ext_type(f.ch, SDRV_TEST_SIG_ALGS_TYPE_OFF);
  ch2_len = sdrv_test_psk_ch_suite(
      &f, TLS_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256, f.psk, ch2,
      sizeof ch2);
  ch2[f.ch_len + 5] = 0x00; /* the modes TLV's single mode -> psk_ke */
  sdrv_test_psk_init_srv(&s, &f);
  CHECK(!sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(sdrv_last_error(&s) == 0x016d); /* missing_extension */
}

/* A server with no ticket_key never selects a PSK (resumption disabled),
 * so without signature_algorithms the fallback certificate handshake is
 * missing_extension (alert 109). */
static void test_sdrv_psk_no_ticket_key_without_sig_algs_rejected(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               ch2[800];
  usz              ch2_len;
  sdrv_psk_fixture_init(&f);
  sdrv_test_blot_ext_type(f.ch, SDRV_TEST_SIG_ALGS_TYPE_OFF);
  ch2_len = sdrv_test_psk_ch_suite(
      &f, TLS_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256, f.psk, ch2,
      sizeof ch2);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(&s, &in);
  }
  CHECK(!sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(sdrv_last_error(&s) == 0x016d); /* missing_extension */
}

/* RFC 9846 4.5: under client authentication every PSK is ignored
 * (test_sdrv_cauth_ignores_psk), so without signature_algorithms the
 * certificate handshake it falls back to is missing_extension (alert 109).
 */
static void test_sdrv_cauth_psk_without_sig_algs_rejected(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800];
  usz              ch2_len;
  castore          ca;
  castore_entry    roots[1];
  sdrv_psk_fixture_init(&f);
  sdrv_test_blot_ext_type(f.ch, SDRV_TEST_SIG_ALGS_TYPE_OFF);
  ch2_len = sdrv_test_psk_ch_suite(
      &f, TLS_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256, f.psk, ch2,
      sizeof ch2);
  sdrv_test_psk_init_srv(&s, &f);
  castore_init(&ca, roots, 1);
  CHECK(sdrv_set_client_auth(&s, WIRED_CLIENT_AUTH_REQUIRED, &ca) == 1);
  CHECK(!sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(sdrv_last_error(&s) == 0x016d); /* missing_extension */
}

/* RFC 9846 4.3.11.2: a recognized identity whose binder fails stays the
 * hard decrypt_error (alert 51) -- it is decided in sdrv_ch_take_psk,
 * before the post-decision signature_algorithms check can report 109. */
static void test_sdrv_psk_bad_binder_without_sig_algs_decrypt_error(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800];
  u8               zero_binder[HKDF_PRK] = {0};
  usz              ch2_len, off = 0;
  sdrv_psk_fixture_init(&f);
  sdrv_test_blot_ext_type(f.ch, SDRV_TEST_SIG_ALGS_TYPE_OFF);
  {
    tlsext_psk_in psk = {
        wired_span_of(f.sealed, sizeof(f.sealed)), 0,
        wired_span_of(zero_binder, sizeof(zero_binder))};
    ch2_len =
        sdrv_test_append_psk(ch2, sizeof(ch2), f.ch, f.ch_len, &psk, &off);
    CHECK(ch2_len != 0);
  }
  sdrv_test_psk_init_srv(&s, &f);
  CHECK(!sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(sdrv_last_error(&s) == err_crypto(51)); /* decrypt_error */
}

/* The handshake message types of a server Handshake flight, in order. */
static usz sdrv_test_flight_types(const u8* fl, usz len, u8* types, usz cap) {
  usz off = 0, n = 0;
  while (off + 4 <= len && n < cap) {
    types[n++] = fl[off];
    off += 4 + ((usz)fl[off + 1] << 16 | (usz)fl[off + 2] << 8 | fl[off + 3]);
  }
  return n;
}

/* The extension_data of the first type-want extension in e, or a 0-length
 * span at 0 if absent. */
static wired_span sdrv_test_ext_data(wired_span e, unsigned want) {
  usz off = 0;
  while (off + 4 <= e.n) {
    usz dlen = (usz)e.p[off + 2] << 8 | e.p[off + 3];
    if (((unsigned)e.p[off] << 8 | e.p[off + 1]) == want) {
      return wired_span_of(e.p + off + 4, dlen);
    }
    off += 4 + dlen;
  }
  return wired_span_of(0, 0);
}

/* 1 if the extension block p[0..n) carries extension_type want. */
static int sdrv_test_exts_have(const u8* p, usz n, unsigned want) {
  return sdrv_test_ext_data(wired_span_of(p, n), want).p != 0;
}

/* The ServerHello's extension block: header(4) + version(2) + random(32) +
 * session_id(1+len) + cipher_suite(2) + compression(1) + exts_len(2). */
static wired_span sdrv_test_sh_exts(const u8* sh) {
  usz off = 4 + 2 + 32;
  off += 1 + sh[off];
  off += 2 + 1;
  return wired_span_of(sh + off + 2, (usz)sh[off] << 8 | sh[off + 1]);
}

/* The body of the first type-want handshake message in the flight, or a
 * 0-length span if absent. */
static wired_span sdrv_test_flight_msg(const u8* fl, usz len, u8 want) {
  usz off = 0;
  while (off + 4 <= len) {
    usz blen = (usz)fl[off + 1] << 16 | (usz)fl[off + 2] << 8 | fl[off + 3];
    if (fl[off] == want) {
      return wired_span_of(fl + off + 4, blen);
    }
    off += 4 + blen;
  }
  return wired_span_of(0, 0);
}

/* RFC 9846 4.3.9: a psk_key_exchange_modes listing ONLY psk_ke (a mode this
 * server never supports) is not an abort -- the server simply does not
 * select the PSK and continues with a full certificate handshake: the
 * ServerHello carries no pre_shared_key, the flight authenticates with
 * Certificate/CertificateVerify, and EncryptedExtensions carries no
 * early_data. Only the extension's complete absence aborts
 * (test_sdrv_psk_without_modes_rejected). The binder is left stale after
 * the patch: a non-selected PSK's binder is never checked. */
static void test_sdrv_psk_ke_only_falls_back_full_handshake(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800], sh[256], flight[2048];
  usz              ch2_len;
  wired_obuf       sh_ob, fl_ob;
  sdrv_flight_out  fo;
  sdrv_psk_fixture_init(&f);
  ch2_len = sdrv_test_psk_ch_suite(
      &f, TLS_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256, f.psk, ch2,
      sizeof ch2);
  /* The appended modes TLV sits at ch2[f.ch_len..f.ch_len+6); its single
   * mode byte (index 5) becomes psk_ke (0). */
  ch2[f.ch_len + 5] = 0x00;
  sdrv_test_psk_init_srv(&s, &f);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 1);
  CHECK(s.psk_accepted == 0);
  CHECK(sdrv_last_error(&s) == 0);
  sh_ob = obuf_of(sh, sizeof(sh));
  fl_ob = obuf_of(flight, sizeof(flight));
  fo    = (sdrv_flight_out){&sh_ob, &fl_ob};
  CHECK(sdrv_build_server_flight(&s, f.srv_random, &fo));
  {
    wired_span she = sdrv_test_sh_exts(sh);
    CHECK(!sdrv_test_exts_have(she.p, she.n, 0x0029)); /* no pre_shared_key */
  }
  {
    u8  types[8];
    usz tn       = sdrv_test_flight_types(flight, fl_ob.len, types, 8);
    int has_cert = 0, has_cv = 0;
    for (usz i = 0; i < tn; i++) {
      has_cert |= types[i] == 11; /* Certificate */
      has_cv |= types[i] == 15;   /* CertificateVerify */
    }
    CHECK(has_cert && has_cv);
  }
  {
    wired_span ee = sdrv_test_flight_msg(flight, fl_ob.len, HS_ENCRYPTED_EXT);
    CHECK(ee.n >= 2);
    CHECK(!sdrv_test_exts_have(
        ee.p + 2, (usz)ee.p[0] << 8 | ee.p[1], 0x002a)); /* no early_data */
  }
}

/* Run the 0-RTT ClientHello (valid ticket + early_data) against a server in
 * the given client auth mode; flight message types into types. */
static usz sdrv_test_psk_under_cauth(int mode, sdrv* s, u8* types) {
  sdrv_psk_fixture f;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               ch2[800], sh[256], flight[2048];
  usz              ch2_len, psk_ext_off;
  castore          ca;
  castore_entry    roots[1];
  wired_obuf       sh_ob = obuf_of(sh, sizeof sh);
  wired_obuf       fl_ob = obuf_of(flight, sizeof flight);
  sdrv_flight_out  fo    = {&sh_ob, &fl_ob};
  sdrv_psk_fixture_init(&f);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  ch2_len = sdrv_test_0rtt_ch(&f, ch2, sizeof(ch2), &psk_ext_off);
  castore_init(&ca, roots, 1);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(s, &in);
    sdrv_set_early_data(s, 1);
    CHECK(sdrv_set_client_auth(s, mode, &ca) == 1);
  }
  CHECK(sdrv_recv_client_hello(s, ch2, ch2_len));
  CHECK(sdrv_build_server_flight(s, f.srv_random, &fo));
  return sdrv_test_flight_types(flight, fl_ob.len, types, 8);
}

/* RFC 9846 4.4.2 / 4.5: off resumes with the PSK and 0-RTT (EE, Finished);
 * optional and required ignore the PSK and 0-RTT and run a full handshake
 * with a CertificateRequest. */
static void test_sdrv_cauth_ignores_psk(void) {
  static const u8 resumed[] = {8, 20};
  static const u8 full[]    = {8, 13, 11, 15, 20};
  sdrv            s;
  u8              t[8];
  usz             n = sdrv_test_psk_under_cauth(WIRED_CLIENT_AUTH_OFF, &s, t);
  CHECK(s.psk_accepted == 1 && s.early_data_accepted == 1);
  CHECK(n == sizeof resumed && t[0] == resumed[0] && t[1] == resumed[1]);
  for (int mode = 1; mode <= 2; mode++) {
    n = sdrv_test_psk_under_cauth(mode, &s, t);
    CHECK(s.psk_accepted == 0);
    CHECK(s.early_data_accepted == 0);
    CHECK(n == sizeof full);
    for (usz i = 0; i < n && i < sizeof full; i++) {
      CHECK(t[i] == full[i]);
    }
  }
}

/* A ClientHello offering both pre_shared_key (accepted, first use) and
 * early_data derives 0-RTT keys matching an independent tls_early_keys
 * computation over the same PSK/ClientHello bytes -- the exact material a
 * peer's own 0-RTT sender would derive (RFC 9846 4.3.10 / RFC 9001 4.6.1). */
static void test_sdrv_early_data_accepted_derives_keys(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               ch2[800];
  usz              ch2_len, psk_ext_off;
  initial_keys     want, got;
  sdrv_psk_fixture_init(&f);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  ch2_len = sdrv_test_0rtt_ch(&f, ch2, sizeof(ch2), &psk_ext_off);
  CHECK(ch2_len != 0);

  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s, &in);
    sdrv_set_early_data(&s, 1);
  }
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(s.psk_accepted == 1);
  CHECK(s.early_data_accepted == 1);
  tls_early_keys(f.psk, ch2, ch2_len, &want);
  CHECK(sdrv_early_keys(&s, &got) == 1);
  for (usz i = 0; i < INITIAL_KEY; i++) {
    CHECK(got.key[i] == want.key[i]);
  }
  for (usz i = 0; i < INITIAL_IV; i++) {
    CHECK(got.iv[i] == want.iv[i]);
  }
  for (usz i = 0; i < INITIAL_HP; i++) {
    CHECK(got.hp[i] == want.hp[i]);
  }
}

/* Ticket-key rotation: a ticket sealed under the previous key still opens
 * when the server's current key has moved on (sdrv_set_ticket_key_prev). */
static void test_sdrv_psk_previous_ticket_key_opens(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               ch2[800], newer[TICKET_KEY_LEN];
  usz              ch2_len, psk_ext_off;
  sdrv_psk_fixture_init(&f);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
    newer[i]     = (u8)(0x5a ^ i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  ch2_len = sdrv_test_0rtt_ch(&f, ch2, sizeof(ch2), &psk_ext_off);
  CHECK(ch2_len != 0);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, newer};
    sdrv_init(&s, &in);
    sdrv_set_ticket_key_prev(&s, f.ticket_key);
  }
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(s.psk_accepted == 1);
}

/* pre_shared_key accepted but no early_data extension -- ordinary PSK
 * resumption without 0-RTT, early_data_accepted stays 0 and no keys are
 * available. */
static void test_sdrv_psk_without_early_data_no_0rtt(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               ch2[800];
  u8               binder[HKDF_PRK];
  usz              ch2_len, psk_ext_off, trunc_len;
  initial_keys     got;
  sdrv_psk_fixture_init(&f);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  {
    u8            zero_binder[HKDF_PRK] = {0};
    tlsext_psk_in psk                   = {
        wired_span_of(f.sealed, sizeof(f.sealed)), 0,
        wired_span_of(zero_binder, sizeof(zero_binder))};
    ch2_len = sdrv_test_append_psk(
        ch2, sizeof(ch2), f.ch, f.ch_len, &psk, &psk_ext_off);
    CHECK(ch2_len != 0);
  }
  trunc_len = sdrv_test_psk_truncate_len(psk_ext_off, sizeof(f.sealed));
  tls_binder_compute(f.psk, wired_span_of(ch2, trunc_len), binder);
  {
    tlsext_psk_in psk = {
        wired_span_of(f.sealed, sizeof(f.sealed)), 0,
        wired_span_of(binder, sizeof(binder))};
    ch2_len = sdrv_test_append_psk(
        ch2, sizeof(ch2), f.ch, f.ch_len, &psk, &psk_ext_off);
    CHECK(ch2_len != 0);
  }
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s, &in);
  }
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(s.psk_accepted == 1);
  CHECK(s.early_data_accepted == 0);
  CHECK(sdrv_early_keys(&s, &got) == 0);
}

/* RFC 9846 (0-RTT recommended mitigation) / RFC 9001 9.2: an operator who
 * never configures a ticket_key has 0-RTT structurally disabled -- offering
 * pre_shared_key+early_data against a server with no ticket_key at all
 * cannot derive 0-RTT keys, because sdrv_find_psk_offer's !has_ticket_key
 * gate closes the PSK path before the early_data extension is even looked
 * at. */
static void test_sdrv_no_ticket_key_disables_0rtt(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               ch2[800];
  usz              ch2_len, psk_ext_off;
  initial_keys     got;
  sdrv_psk_fixture_init(&f);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  ch2_len = sdrv_test_0rtt_ch(&f, ch2, sizeof(ch2), &psk_ext_off);
  CHECK(ch2_len != 0);

  {
    /* ticket_key (last field) is 0: no resumption key configured at all. */
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(&s, &in);
  }
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(s.psk_accepted == 0);
  CHECK(s.early_data_accepted == 0);
  CHECK(sdrv_early_keys(&s, &got) == 0);
}

/* Presenting the SAME ticket's pre_shared_key+early_data a second time
 * (a replayed 0-RTT ClientHello, e.g. a retransmission-turned-duplicate
 * attempt) is refused for 0-RTT on its second use even though the PSK/binder
 * are still valid -- RFC 9846 8.1 single-use ticket enforcement. PSK-only
 * (non-0-RTT) resumption still proceeds; only early_data is rejected. */
/* One fresh 0-RTT ClientHello (new sealed ticket, issued at t0 or a tick
 * later) through sdrv with the 0-RTT recording window opened at
 * t0 + start_off; returns early_data_accepted (the PSK itself must be
 * accepted either way). */
static int sdrv_test_0rtt_with_start(u64 start_off) {
  u64              t0 = wired_clock_epoch_secs();
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               ch2[700];
  usz              ch2_len, psk_ext_off;
  sdrv_psk_fixture_init(&f);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  ch2_len = sdrv_test_0rtt_ch(&f, ch2, sizeof(ch2), &psk_ext_off);
  CHECK(ch2_len != 0);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s, &in);
    sdrv_set_early_data(&s, 1);
  }
  sdrv_zerortt_set_started(t0 + start_off);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(s.psk_accepted == 1);
  return s.early_data_accepted;
}

/* RFC 9846 8.2: while the recording window overlaps start-up, 0-RTT on a
 * ticket issued before the window opened (an earlier instance's) is
 * refused and the PSK handshake proceeds; a ticket issued at or after the
 * window start (this instance's own) keeps 0-RTT. */
static void test_sdrv_0rtt_refused_during_startup(void) {
  CHECK(sdrv_test_0rtt_with_start(2) == 0); /* ticket predates window */
  CHECK(sdrv_test_0rtt_with_start(0) == 1); /* own ticket */
  sdrv_zerortt_set_started(1);              /* back to "started long ago" */
}

static void test_sdrv_early_data_replay_rejected(void) {
  sdrv_psk_fixture f;
  sdrv             s1, s2;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               ch2[800];
  usz              ch2_len, psk_ext_off;
  sdrv_psk_fixture_init(&f);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  ch2_len = sdrv_test_0rtt_ch(&f, ch2, sizeof(ch2), &psk_ext_off);
  CHECK(ch2_len != 0);

  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s1, &in);
    sdrv_set_early_data(&s1, 1);
  }
  CHECK(sdrv_recv_client_hello(&s1, ch2, ch2_len));
  CHECK(s1.psk_accepted == 1);
  CHECK(s1.early_data_accepted == 1);

  /* The identical ClientHello bytes (same sealed ticket identity) presented
   * again on a fresh driver instance -- the tracker is process-wide, not
   * per-connection, so this simulates a second connection attempt replaying
   * the same 0-RTT flight. */
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s2, &in);
    sdrv_set_early_data(&s2, 1);
  }
  CHECK(sdrv_recv_client_hello(&s2, ch2, ch2_len));
  CHECK(s2.psk_accepted == 1);        /* PSK/1-RTT resumption still allowed */
  CHECK(s2.early_data_accepted == 0); /* 0-RTT itself is refused */
}

/* RFC 9846 4.3.11: a garbage/wrong-key identity that fails to open as a
 * ticket is ignored -- the handshake continues as a full handshake (no PSK
 * accepted, no alert). A recognized identity with a wrong binder still
 * aborts (test_sdrv_psk_binder_mismatch_aborts). */
static void test_sdrv_psk_unknown_identity_falls_back(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               ch2[800];
  u8               garbage[TICKET_SEALED_LEN];
  u8               binder[HKDF_PRK] = {0};
  usz              ch2_len, psk_ext_off;
  sdrv_psk_fixture_init(&f);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  for (usz i = 0; i < sizeof(garbage); i++) {
    garbage[i] = (u8)(0xee ^ i);
  }

  {
    tlsext_psk_in psk = {
        wired_span_of(garbage, sizeof(garbage)), 0,
        wired_span_of(binder, sizeof(binder))};
    ch2_len = sdrv_test_append_psk(
        ch2, sizeof(ch2), f.ch, f.ch_len, &psk, &psk_ext_off);
    CHECK(ch2_len != 0);
  }
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s, &in);
  }
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(s.psk_accepted == 0);
  CHECK(s.early_data_accepted == 0);
}

/* RFC 9846 4.3.11.2: a ticket that opens but whose binder does not match MUST
 * abort the handshake -- sdrv_recv_client_hello must return 0, not fall
 * back to a full handshake as if nothing had been offered. */
static void test_sdrv_psk_binder_mismatch_aborts(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               ch2[800];
  u8               wrong_binder[HKDF_PRK];
  usz              ch2_len, psk_ext_off;
  sdrv_psk_fixture_init(&f);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  for (usz i = 0; i < sizeof(wrong_binder); i++) {
    wrong_binder[i] = (u8)(0x11 + i);
  }

  {
    tlsext_psk_in psk = {
        wired_span_of(f.sealed, sizeof(f.sealed)), 0,
        wired_span_of(wrong_binder, sizeof(wrong_binder))};
    ch2_len = sdrv_test_append_psk(
        ch2, sizeof(ch2), f.ch, f.ch_len, &psk, &psk_ext_off);
    CHECK(ch2_len != 0);
  }
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s, &in);
  }
  CHECK(!sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(s.psk_accepted == 0);
  CHECK(sdrv_last_error(&s) == err_crypto(51));
}

/* RFC 9846 4.3.11.2: a correctly computed binder, but the transcript is
 * tampered (one byte of ClientHello.random flipped) between binder computation
 * and verification -- this exercises binder.c's own tamper detection through
 * the real wire-parsing path (sdrv_psk_truncate's slice), not just binder.c's
 * isolated unit tests. Must abort exactly like an outright wrong binder. */
static void test_sdrv_psk_tampered_transcript_aborts(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               ch2[800];
  u8               binder[HKDF_PRK];
  usz              ch2_len, psk_ext_off, trunc_len;
  sdrv_psk_fixture_init(&f);
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);

  {
    u8            zero_binder[HKDF_PRK] = {0};
    tlsext_psk_in psk                   = {
        wired_span_of(f.sealed, sizeof(f.sealed)), 0,
        wired_span_of(zero_binder, sizeof(zero_binder))};
    ch2_len = sdrv_test_append_psk(
        ch2, sizeof(ch2), f.ch, f.ch_len, &psk, &psk_ext_off);
    CHECK(ch2_len != 0);
  }
  trunc_len = sdrv_test_psk_truncate_len(psk_ext_off, sizeof(f.sealed));
  tls_binder_compute(f.psk, wired_span_of(ch2, trunc_len), binder);
  {
    tlsext_psk_in psk = {
        wired_span_of(f.sealed, sizeof(f.sealed)), 0,
        wired_span_of(binder, sizeof(binder))};
    ch2_len = sdrv_test_append_psk(
        ch2, sizeof(ch2), f.ch, f.ch_len, &psk, &psk_ext_off);
    CHECK(ch2_len != 0);
  }
  /* Flip a byte inside ClientHello.random (offset 4+2), well before the
   * pre_shared_key extension, after the binder was already computed over
   * the untampered bytes. */
  ch2[6] ^= 0x01;

  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s, &in);
  }
  CHECK(!sdrv_recv_client_hello(&s, ch2, ch2_len));
}

/* RFC 6066 3: sdrv_recv_client_hello checks a ClientHello's server_name
 * against the driver's own certificate. In self-signed mode the generated
 * certificate's dNSName SAN is "localhost" (p256cert_tbs). */
static void sdrv_test_sni_outcome(wired_span sni, salpn_sni_outcome want) {
  u8   cli_priv[32], cli_pub[32], srv_priv[32], srv_pub[32], cert_priv[32];
  u8   ch[512], srv_random[32];
  usz  ch_len;
  sdrv s;
  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_priv[i]   = (u8)(0x40 + i);
    cert_priv[i]  = (u8)(0x80 + i);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  wired_x25519_base(srv_pub, srv_priv);
  ch_len = tls_client_hello(
      &(clienthello_in){srv_random, cli_pub, sni, wired_span_of(0, 0)},
      &(wired_obuf){ch, sizeof(ch), 0});
  CHECK(ch_len != 0);
  {
    sdrv_init_in din = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(&s, &din);
  }
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(sdrv_sni_outcome(&s) == want);
}

/* No server_name offered -> ABSENT. */
static void test_sdrv_sni_absent(void) {
  sdrv_test_sni_outcome(wired_span_of(0, 0), SALPN_SNI_ABSENT);
}

/* server_name matches the self-signed certificate's "localhost" SAN. */
static void test_sdrv_sni_match(void) {
  const u8 host[] = "localhost";
  sdrv_test_sni_outcome(wired_span_of(host, sizeof(host) - 1), SALPN_SNI_MATCH);
}

/* server_name names a host the certificate does not cover. RFC 6066 3: this
 * SDK's policy is to continue the handshake regardless (recv_client_hello
 * still succeeds); the mismatch is only recorded for the caller to act on. */
static void test_sdrv_sni_mismatch(void) {
  const u8 host[] = "unrelated.example";
  sdrv_test_sni_outcome(
      wired_span_of(host, sizeof(host) - 1), SALPN_SNI_MISMATCH);
}

/* RFC 6066 3: sdrv_enforce_sni is the opt-in a caller uses to turn a
 * SALPN_SNI_MISMATCH into an actual rejection (recv_client_hello itself
 * never fails on a mismatch, see sdrv_check_sni's doc). */
static void sdrv_test_enforce_sni(
    wired_span sni, salpn_sni_outcome outcome, int want_ok) {
  u8   cli_priv[32], cli_pub[32], srv_priv[32], srv_pub[32], cert_priv[32];
  u8   ch[512], srv_random[32];
  usz  ch_len;
  sdrv s;
  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_priv[i]   = (u8)(0x40 + i);
    cert_priv[i]  = (u8)(0x80 + i);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  wired_x25519_base(srv_pub, srv_priv);
  ch_len = tls_client_hello(
      &(clienthello_in){srv_random, cli_pub, sni, wired_span_of(0, 0)},
      &(wired_obuf){ch, sizeof(ch), 0});
  CHECK(ch_len != 0);
  {
    sdrv_init_in din = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(&s, &din);
  }
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(sdrv_sni_outcome(&s) == outcome);
  CHECK(sdrv_enforce_sni(&s) == want_ok);
  if (!want_ok) {
    CHECK(sdrv_last_error(&s) == err_crypto(TLS_ALERT_UNRECOGNIZED_NAME));
  }
}

/* A mismatch fails enforce_sni and records unrecognized_name. */
static void test_sdrv_enforce_sni_mismatch_rejects(void) {
  const u8 host[] = "unrelated.example";
  sdrv_test_enforce_sni(
      wired_span_of(host, sizeof(host) - 1), SALPN_SNI_MISMATCH, 0);
}

/* A match is a no-op: enforce_sni succeeds, last_error stays 0. */
static void test_sdrv_enforce_sni_match_ok(void) {
  const u8 host[] = "localhost";
  sdrv_test_enforce_sni(
      wired_span_of(host, sizeof(host) - 1), SALPN_SNI_MATCH, 1);
}

/* RFC 6066 3: no server_name offered is not a mismatch -- enforce_sni is a
 * no-op. */
static void test_sdrv_enforce_sni_absent_ok(void) {
  sdrv_test_enforce_sni(wired_span_of(0, 0), SALPN_SNI_ABSENT, 1);
}

/* RFC 9000 9.6/18.2: an armed preferred_address lands in the flight's
 * transport parameters with the fixed wire layout -- v4 addr+port, v6
 * addr+port, CID length+CID (the migration CID, sequence 1), then the
 * 16-byte stateless reset token; unarmed appends nothing. */
static void test_sdrv_pref_addr_tp(void) {
  static sdrv s;      /* BSS-zeroed; only the pref fields matter */
  s.pref_cid_len = 0; /* re-entrant: the arm below persists across calls */
  u8             v4[4] = {193, 167, 100, 100};
  u8             v6[16], cid[6], tok[16], tpbuf[128];
  wired_obuf     tob = obuf_of(tpbuf, sizeof tpbuf);
  wired_span     val = {0, 0};
  stp_out        out = {0, &val};
  sdrv_pref_addr p;
  for (usz i = 0; i < 16; i++) {
    v6[i] = (u8)(0x60 + i);
  }
  for (usz i = 0; i < 6; i++) {
    cid[i] = (u8)(0xc0 + i);
  }
  for (usz i = 0; i < 16; i++) {
    tok[i] = (u8)(0x30 + i);
  }
  /* unarmed: nothing appended */
  CHECK(sdrv_flight_emit_ee_pref_addr(&s, &tob) == 1);
  CHECK(tob.len == 0);
  p = (sdrv_pref_addr){v4, 443, v6, 443, cid, 6, tok};
  sdrv_set_preferred_address(&s, &p);
  CHECK(sdrv_flight_emit_ee_pref_addr(&s, &tob) == 1);
  CHECK(stp_parse(wired_span_of(tpbuf, tob.len), TP_PREFERRED_ADDRESS, &out));
  CHECK(val.n == 4 + 2 + 16 + 2 + 1 + 6 + 16);
  for (usz i = 0; i < 4; i++) {
    CHECK(val.p[i] == v4[i]);
  }
  CHECK(val.p[4] == 0x01 && val.p[5] == 0xbb); /* port 443 big-endian */
  for (usz i = 0; i < 16; i++) {
    CHECK(val.p[6 + i] == v6[i]);
  }
  CHECK(val.p[22] == 0x01 && val.p[23] == 0xbb);
  CHECK(val.p[24] == 6);
  for (usz i = 0; i < 6; i++) {
    CHECK(val.p[25 + i] == cid[i]);
  }
  for (usz i = 0; i < 16; i++) {
    CHECK(val.p[31 + i] == tok[i]);
  }
}

/* RFC 9000 7.4: with every optional parameter armed at once (ODCID, Retry
 * SCID, stateless reset token, DATAGRAM, version_information, preferred
 * address), the EncryptedExtensions transport parameters still name each
 * parameter at most once. */
static void test_sdrv_ee_tp_no_duplicates(void) {
  static sdrv    s;
  u8             v4[4] = {10, 0, 0, 1}, v6[16] = {0}, cid[6] = {1, 2, 3, 4};
  u8             tok[16]           = {0}, tpbuf[512];
  wired_obuf     tob               = obuf_of(tpbuf, sizeof tpbuf);
  sdrv_pref_addr p                 = {v4, 443, v6, 443, cid, 6, tok};
  s.tp_odcid_len                   = 8;
  s.iscid_len                      = 8;
  s.rscid_len                      = 8;
  s.sreset_token_set               = 1;
  s.limits.max_datagram_frame_size = 1200;
  sdrv_set_preferred_address(&s, &p);
  CHECK(emit_ee_tp(&s, &tob) == 1);
  CHECK(stp_parse(
      wired_span_of(tpbuf, tob.len), TP_PREFERRED_ADDRESS,
      &(stp_out){0, &(wired_span){0, 0}}));
  CHECK(tparam_no_duplicates(wired_span_of(tpbuf, tob.len)) == 1);
  s.pref_cid_len = 0;
}

/* Raw-QUIC MoQT ALPN through the driver (RFC 7301 3.1/3.2):
 * rewrite the ClientHello's only ALPN entry, "h3", to the same-length raw
 * id "m9" in place (the length fields stay valid). */
static void sdrv_test_alpn_to_m9(u8* ch, usz ch_len) {
  wired_span ext = {0, 0};
  CHECK(salpn_find_extension(wired_span_of(ch, ch_len), SALPN_EXT_TYPE, &ext));
  ch[(usz)(ext.p - ch) + 3] = 'm';
  ch[(usz)(ext.p - ch) + 4] = '9';
}

/* Re-seal f's ticket recording alpn (a salpn_choice) as its issuing
 * connection's ALPN (RFC 9846 4.3.10). */
static void sdrv_psk_fixture_reseal(sdrv_psk_fixture* f, u8 alpn) {
  ticket t    = {{0}, 0, 7200,      0,  alpn, 0, TLS_AES_128_GCM_SHA256,
                 {0}, 0, VERSION_1, {0}};
  t.issued_at = wired_clock_epoch_secs();
  for (usz i = 0; i < TICKET_SECRET_LEN; i++) {
    t.secret[i] = f->secret[i];
  }
  ticket_seal(&t, f->ticket_key, f->sealed);
}

static void sdrv_test_srv_keys(u8* srv_priv, u8* srv_pub, u8* cert_priv) {
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
}

/* Boot a connection the way every accept does (srvboot_init) with seed as
 * wired_srvboot_id.ticket_key and the given client auth settings; *d is
 * its sdrv, which has not seen a ClientHello yet. One static server: each
 * call is a fresh connection. Returns srvboot_init's result. */
static int sdrv_test_boot(
    const u8* seed, int auth, const castore* ca, sdrv** d) {
  static wired_server  s;
  static wired_srvloop l;
  static const u8      scid[6] = {1, 2, 3, 4, 5, 6};
  u8                   priv[32], pub[32], cert[32];
  wired_srvboot_conn   conn = {&s, &l};
  wired_srvboot_id     id   = {0};
  wired_header         h    = {0};
  sdrv_test_srv_keys(priv, pub, cert);
  id.cert_seed   = cert;
  id.scid        = scid;
  id.scid_len    = sizeof scid;
  id.ticket_key  = seed;
  id.client_auth = auth;
  id.client_ca   = ca;
  h.dcid_len     = 8;
  h.scid_len     = 6;
  *d             = &s.sdrv;
  return srvboot_init(&conn, &id, &h);
}

static sdrv* sdrv_test_srvboot(const u8* seed) {
  sdrv* d;
  CHECK(sdrv_test_boot(seed, WIRED_CLIENT_AUTH_OFF, 0, &d) == 1);
  d->peer_scid_set = 0; /* the fixture ClientHello carries no QUIC TPs */
  return d;
}

/* RFC 9846 4.5.1.3 fail closed through srvboot: an id asking for client
 * authentication without a trust store fails the connection's init; with
 * one, the mode reaches the connection's sdrv. */
static void test_sdrv_srvboot_client_auth(void) {
  castore ca;
  sdrv*   d;
  castore_init(&ca, 0, 0);
  CHECK(sdrv_test_boot(0, WIRED_CLIENT_AUTH_OPTIONAL, 0, &d) == 0);
  CHECK(sdrv_test_boot(0, WIRED_CLIENT_AUTH_REQUIRED, 0, &d) == 0);
  CHECK(sdrv_test_boot(0, WIRED_CLIENT_AUTH_REQUIRED, &ca, &d) == 1);
  CHECK(d->client_auth == WIRED_CLIENT_AUTH_REQUIRED);
  CHECK(d->client_ca == &ca);
}

/* 1 if a srvboot connection under seed resumes f's ticket. */
static int sdrv_test_srvboot_resumes(sdrv_psk_fixture* f, const u8* seed) {
  u8  ch2[800];
  usz len = sdrv_test_psk_ch_suite(
      f, TLS_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256, f->psk, ch2,
      sizeof ch2);
  sdrv* s = sdrv_test_srvboot(seed);
  CHECK(sdrv_recv_client_hello(s, ch2, len));
  return s->psk_accepted;
}

/* RFC 9846 4.7.1 through srvboot: connection 1 seals a ticket under the
 * key its wired_srvboot_id.ticket_key seed gave it (the key srvloop's
 * NewSessionTicket seals with, s->sdrv.ticket_key); connection 2, booted
 * from the same seed (a restart, or a sibling server), resumes it -- also
 * when the ticket was sealed one key epoch ago (keyring.h). A server with
 * another seed falls back to a full handshake. */
static void test_sdrv_psk_srvboot_seed_resumes(void) {
  sdrv_psk_fixture f;
  u8               seed[TICKET_KEY_LEN], other[TICKET_KEY_LEN];
  for (usz i = 0; i < TICKET_KEY_LEN; i++) {
    seed[i]  = (u8)(0x91 + i);
    other[i] = (u8)(0x11 + i);
  }
  sdrv_psk_fixture_init(&f);
  bytes_memcpy(
      f.ticket_key, sdrv_test_srvboot(seed)->ticket_key, TICKET_KEY_LEN);
  sdrv_psk_fixture_reseal(&f, 0);
  CHECK(sdrv_test_srvboot_resumes(&f, seed) == 1);
  CHECK(sdrv_test_srvboot_resumes(&f, other) == 0);
  keyring_key(seed, wired_clock_epoch_secs(), 1, f.ticket_key);
  sdrv_psk_fixture_reseal(&f, 0);
  CHECK(sdrv_test_srvboot_resumes(&f, seed) == 1);
}

/* A configured raw id the client offers is selected, its token is a view
 * into the configured list, and the EncryptedExtensions echo it (RFC 7301
 * 3.1: ext 0x0010, ext len 5, list len 3, name len 2, "m9"). */
static void test_sdrv_raw_alpn_selected(void) {
  static const char list[]  = "moqt-19 m9";
  static const u8   want[9] = {0x00, 0x10, 0x00, 0x05, 0x00,
                               0x03, 0x02, 0x6d, 0x39};
  sdrv_psk_fixture  f;
  sdrv              s;
  u8                srv_priv[32], srv_pub[32], cert_priv[32];
  u8                sh[256], flight[2048];
  wired_obuf        sh_ob = obuf_of(sh, sizeof(sh));
  wired_obuf        fl_ob = obuf_of(flight, sizeof(flight));
  sdrv_flight_out   fo    = {&sh_ob, &fl_ob};
  sdrv_psk_fixture_init(&f);
  sdrv_test_alpn_to_m9(f.ch, f.ch_len);
  sdrv_test_srv_keys(srv_priv, srv_pub, cert_priv);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(&s, &in);
    sdrv_set_raw_alpns(&s, list);
  }
  CHECK(sdrv_recv_client_hello(&s, f.ch, f.ch_len));
  CHECK(s.alpn == SALPN_RAW);
  CHECK(s.alpn_tok.p == (const u8*)list + 8 && s.alpn_tok.n == 2);
  CHECK(sdrv_build_server_flight(&s, f.srv_random, &fo));
  for (usz i = 0; i < sizeof want; i++) {
    CHECK(flight[4 + 2 + i] == want[i]);
  }
}

/* RFC 7301 3.2 / RFC 9001 8.1: nothing the client offers is spoken -- the
 * flight is refused with no_application_protocol (alert 120 -> 0x178). */
static void test_sdrv_no_alpn_match_is_0x178(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               sh[256], flight[2048];
  wired_obuf       sh_ob = obuf_of(sh, sizeof(sh));
  wired_obuf       fl_ob = obuf_of(flight, sizeof(flight));
  sdrv_flight_out  fo    = {&sh_ob, &fl_ob};
  sdrv_psk_fixture_init(&f);
  sdrv_test_alpn_to_m9(f.ch, f.ch_len);
  sdrv_test_srv_keys(srv_priv, srv_pub, cert_priv);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(&s, &in);
  }
  CHECK(sdrv_recv_client_hello(&s, f.ch, f.ch_len));
  CHECK(s.alpn == SALPN_NONE);
  CHECK(!sdrv_build_server_flight(&s, f.srv_random, &fo));
  CHECK(sdrv_last_error(&s) == 0x178);
}

/* A 0-RTT ClientHello (ticket stamped ticket_alpn; ALPN rewritten to the
 * raw "m9" when raw) against a server selecting raw id "m9". The PSK is
 * always accepted; returns whether early data was. */
static int sdrv_test_0rtt_alpn(u8 ticket_alpn, int raw) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32], ch2[800];
  usz              ch2_len, psk_ext_off;
  sdrv_psk_fixture_init(&f);
  sdrv_psk_fixture_reseal(&f, ticket_alpn);
  if (raw) {
    sdrv_test_alpn_to_m9(f.ch, f.ch_len);
  }
  sdrv_test_srv_keys(srv_priv, srv_pub, cert_priv);
  ch2_len = sdrv_test_0rtt_ch(&f, ch2, sizeof(ch2), &psk_ext_off);
  CHECK(ch2_len != 0);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s, &in);
    sdrv_set_raw_alpns(&s, "m9");
    sdrv_set_early_data(&s, 1);
  }
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(s.psk_accepted == 1);
  return s.early_data_accepted;
}

/* REQ-H (draft-ietf-moq-transport-18 3.3.1 / -22 6.3.1: a relay MAY refuse
 * 0-RTT): early data is never accepted on a raw ALPN, while resumption
 * itself still is. RFC 9846 4.3.10: a ticket issued on another ALPN never
 * carries 0-RTT; a matching or unrecorded (0) one keeps it. */
static void test_sdrv_0rtt_alpn_gate(void) {
  CHECK(sdrv_test_0rtt_alpn(SALPN_RAW, 1) == 0);
  CHECK(sdrv_test_0rtt_alpn(SALPN_NONE, 1) == 0);
  CHECK(sdrv_test_0rtt_alpn(SALPN_RAW, 0) == 0);
  CHECK(sdrv_test_0rtt_alpn(SALPN_HQ, 0) == 0);
  CHECK(sdrv_test_0rtt_alpn(SALPN_H3, 0) == 1);
  CHECK(sdrv_test_0rtt_alpn(SALPN_NONE, 0) == 1);
}

/* The EncryptedExtensions' first extension (flight[6..]) is the ALPN echo
 * of the protocol the connection dispatches on (s->alpn, s->alpn_tok):
 * 00 10, ext len, list len, name len, name (RFC 7301 3.1). */
static int sdrv_test_ee_alpn_is(const sdrv* s, const u8* flight) {
  wired_span name = salpn_choice_name(s->alpn, s->alpn_tok);
  u8 head[7] = {0x00,      0x10, 0x00, (u8)(name.n + 3), 0x00, (u8)(name.n + 1),
                (u8)name.n};
  int d      = 0;
  for (usz i = 0; i < sizeof head; i++) {
    d |= flight[6 + i] ^ head[i];
  }
  for (usz i = 0; i < name.n; i++) {
    d |= flight[6 + sizeof head + i] ^ name.p[i];
  }
  return d == 0;
}

/* RFC 7301 3.1: on resumption ALPN is negotiated from the new ClientHello
 * alone. The ticket was issued on an "h3" connection; the resuming
 * ClientHello offers only "m9", so the accepted resumption speaks "m9" and
 * the EncryptedExtensions say so. */
static void test_sdrv_resumption_alpn_from_new_ch(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32], ch2[800];
  u8               sh[256], flight[2048];
  usz              ch2_len, psk_ext_off;
  wired_obuf       sh_ob = obuf_of(sh, sizeof(sh));
  wired_obuf       fl_ob = obuf_of(flight, sizeof(flight));
  sdrv_flight_out  fo    = {&sh_ob, &fl_ob};
  sdrv_psk_fixture_init(&f);
  sdrv_psk_fixture_reseal(&f, SALPN_H3);
  sdrv_test_alpn_to_m9(f.ch, f.ch_len);
  sdrv_test_srv_keys(srv_priv, srv_pub, cert_priv);
  ch2_len = sdrv_test_0rtt_ch(&f, ch2, sizeof(ch2), &psk_ext_off);
  CHECK(ch2_len != 0);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s, &in);
    sdrv_set_raw_alpns(&s, "m9");
  }
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(s.psk_accepted == 1);
  CHECK(s.alpn == SALPN_RAW);
  CHECK(s.alpn_tok.n == 2 && s.alpn_tok.p[0] == 'm' && s.alpn_tok.p[1] == '9');
  CHECK(sdrv_build_server_flight(&s, f.srv_random, &fo));
  CHECK(sdrv_test_ee_alpn_is(&s, flight));
}

/* RFC 7301 3.2: the protocol the EncryptedExtensions name is the one the
 * connection keeps -- after the flight is built s->alpn (what srvrun and
 * srvloop dispatch on) is still "h3" and matches the echo byte for byte. */
static void test_sdrv_ee_alpn_fixed_for_connection(void) {
  static const u8  want[9] = {0x00, 0x10, 0x00, 0x05, 0x00,
                              0x03, 0x02, 'h',  '3'};
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32];
  u8               sh[256], flight[2048];
  wired_obuf       sh_ob = obuf_of(sh, sizeof(sh));
  wired_obuf       fl_ob = obuf_of(flight, sizeof(flight));
  sdrv_flight_out  fo    = {&sh_ob, &fl_ob};
  sdrv_psk_fixture_init(&f);
  sdrv_test_srv_keys(srv_priv, srv_pub, cert_priv);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(&s, &in);
  }
  CHECK(sdrv_recv_client_hello(&s, f.ch, f.ch_len));
  CHECK(s.alpn == SALPN_H3);
  CHECK(sdrv_build_server_flight(&s, f.srv_random, &fo));
  CHECK(s.alpn == SALPN_H3);
  for (usz i = 0; i < sizeof want; i++) {
    CHECK(flight[6 + i] == want[i]);
  }
  CHECK(sdrv_test_ee_alpn_is(&s, flight));
}

/* A 0-RTT offer of a ticket issued on `version` with t.tp = issued (the
 * limits its connection advertised), to a server on `current` whose limits
 * are lim. Returns psk_accepted; *early receives early_data_accepted. */
static int sdrv_test_0rtt_cfg(
    u32               version,
    const u64         issued[STP_REMEMBERED_N],
    u32               current,
    const stp_limits* lim,
    int*              early) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32], ch2[800];
  usz              ch2_len, off;
  ticket           t = {{0}, 0, 7200,    0,  0, 0, TLS_AES_128_GCM_SHA256,
                        {0}, 0, version, {0}};
  sdrv_psk_fixture_init(&f);
  t.issued_at = wired_clock_epoch_secs();
  bytes_memcpy(t.secret, f.secret, TICKET_SECRET_LEN);
  bytes_memcpy(t.tp, issued, sizeof t.tp);
  ticket_seal(&t, f.ticket_key, f.sealed);
  ch2_len = sdrv_test_0rtt_ch(&f, ch2, sizeof(ch2), &off);
  CHECK(ch2_len != 0);
  sdrv_test_srv_keys(srv_priv, srv_pub, cert_priv);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(&s, &in);
    sdrv_set_early_data(&s, 1);
    sdrv_set_client_version(&s, current);
    s.limits = *lim;
  }
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len));
  *early = s.early_data_accepted;
  return s.psk_accepted;
}

/* RFC 9369 5: a ticket from another QUIC version is not accepted -- full
 * handshake, no 0-RTT -- even though v1 and v2 are compatible. */
static void test_sdrv_ticket_version_bound(void) {
  u64        issued[STP_REMEMBERED_N];
  stp_limits lim = {0};
  int        early;
  stp_remembered(&lim, issued);
  CHECK(sdrv_test_0rtt_cfg(VERSION_1, issued, VERSION_1, &lim, &early) == 1);
  CHECK(early == 1);
  CHECK(sdrv_test_0rtt_cfg(VERSION_1, issued, VERSION_2, &lim, &early) == 0);
  CHECK(early == 0);
  CHECK(sdrv_test_0rtt_cfg(VERSION_2, issued, VERSION_1, &lim, &early) == 0);
  CHECK(early == 0);
}

/* RFC 9000 7.4.1 / RFC 9001 4.6.3: a limit lowered since the ticket was
 * issued declines 0-RTT (the PSK still resumes); an equal or raised one
 * keeps it. */
static void test_sdrv_0rtt_limits_not_reduced(void) {
  u64        issued[STP_REMEMBERED_N];
  stp_limits lim = {0};
  int        early;
  stp_remembered(&lim, issued);
  lim.max_data = issued[0] - 1;
  CHECK(sdrv_test_0rtt_cfg(VERSION_1, issued, VERSION_1, &lim, &early) == 1);
  CHECK(early == 0);
  lim.max_data = issued[0] + 1;
  CHECK(sdrv_test_0rtt_cfg(VERSION_1, issued, VERSION_1, &lim, &early) == 1);
  CHECK(early == 1);
  lim                  = (stp_limits){0};
  lim.max_streams_bidi = issued[4] - 1;
  CHECK(sdrv_test_0rtt_cfg(VERSION_1, issued, VERSION_1, &lim, &early) == 1);
  CHECK(early == 0);
  issued[1] += 1; /* stream-data window advertised larger than now */
  lim = (stp_limits){0};
  CHECK(sdrv_test_0rtt_cfg(VERSION_1, issued, VERSION_1, &lim, &early) == 1);
  CHECK(early == 0);
}

/* RFC 9221 3: accepting 0-RTT needs max_datagram_frame_size >= the value
 * sent on the ticket's connection. */
static void test_sdrv_0rtt_datagram_not_shrunk(void) {
  u64        issued[STP_REMEMBERED_N];
  stp_limits lim = {0};
  int        early;
  lim.max_datagram_frame_size = 1200;
  stp_remembered(&lim, issued);
  lim.max_datagram_frame_size = 1199;
  CHECK(sdrv_test_0rtt_cfg(VERSION_1, issued, VERSION_1, &lim, &early) == 1);
  CHECK(early == 0);
  lim.max_datagram_frame_size = 0;
  CHECK(sdrv_test_0rtt_cfg(VERSION_1, issued, VERSION_1, &lim, &early) == 1);
  CHECK(early == 0);
  lim.max_datagram_frame_size = 1200;
  CHECK(sdrv_test_0rtt_cfg(VERSION_1, issued, VERSION_1, &lim, &early) == 1);
  CHECK(early == 1);
}

/* f's ticket sealed bound to ticket_sni (n 0: no server_name) and offered
 * (PSK + early_data) by a ClientHello carrying sni. Returns psk_accepted;
 * *ee_sni is whether EncryptedExtensions echoed server_name; *s is the
 * driver after its flight. */
static int sdrv_test_psk_sni(
    wired_span ticket_sni, wired_span sni, int* ee_sni, sdrv* s) {
  sdrv_psk_fixture f;
  u8               srv_priv[32], srv_pub[32], cert_priv[32], ch2[900];
  u8               sh[256], flight[2048];
  wired_obuf       sh_ob = obuf_of(sh, sizeof(sh));
  wired_obuf       fl_ob = obuf_of(flight, sizeof(flight));
  sdrv_flight_out  fo    = {&sh_ob, &fl_ob};
  wired_span       d;
  usz              ch2_len, off;
  ticket           t = {{0}, 0, 7200,      0,  0, 0, TLS_AES_128_GCM_SHA256,
                        {0}, 0, VERSION_1, {0}};
  sdrv_psk_fixture_init(&f);
  t.issued_at = wired_clock_epoch_secs();
  bytes_memcpy(t.secret, f.secret, TICKET_SECRET_LEN);
  salpn_sni_digest(ticket_sni, t.sni);
  ticket_seal(&t, f.ticket_key, f.sealed);
  f.ch_len = tls_client_hello(
      &(clienthello_in){f.srv_random, f.cli_pub, sni, wired_span_of(0, 0)},
      &(wired_obuf){f.ch, sizeof(f.ch), 0});
  ch2_len = sdrv_test_0rtt_ch(&f, ch2, sizeof(ch2), &off);
  CHECK(ch2_len != 0);
  sdrv_test_srv_keys(srv_priv, srv_pub, cert_priv);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, f.ticket_key};
    sdrv_init(s, &in);
  }
  CHECK(sdrv_recv_client_hello(s, ch2, ch2_len));
  CHECK(sdrv_build_server_flight(s, f.srv_random, &fo));
  *ee_sni = ee_find(flight, 0x0000, &d);
  return s->psk_accepted;
}

/* RFC 6066 3: a ticket resumes only under the server_name it was issued
 * under (compared case-insensitively); another name, or a name on only one
 * side, falls back to a full handshake -- which, its name matching the
 * certificate, echoes server_name, while a resumption never does
 * (6066-014). */
static void test_sdrv_psk_bound_to_sni(void) {
  wired_span lh    = wired_span_of((const u8*)"localhost", 9);
  wired_span lh_uc = wired_span_of((const u8*)"LocalHost", 9);
  wired_span other = wired_span_of((const u8*)"other.example", 13);
  wired_span none  = wired_span_of(0, 0);
  int        ee    = -1;
  sdrv       s;
  CHECK(sdrv_test_psk_sni(lh, lh, &ee, &s) == 1);
  CHECK(ee == 0);
  CHECK(sdrv_test_psk_sni(lh_uc, lh, &ee, &s) == 1);
  CHECK(sdrv_test_psk_sni(none, none, &ee, &s) == 1);
  CHECK(sdrv_test_psk_sni(other, lh, &ee, &s) == 0);
  CHECK(ee == 1);
  CHECK(sdrv_test_psk_sni(none, lh, &ee, &s) == 0);
  CHECK(sdrv_test_psk_sni(lh, none, &ee, &s) == 0);
  CHECK(ee == 0);
}

/* f's plain ClientHello with one extension (ext, header included) appended
 * at the end, the extensions and handshake lengths patched. */
static usz sdrv_test_append_ext(
    const sdrv_psk_fixture* f, wired_span ext, u8* out, usz cap) {
  usz off = SDRV_TEST_EXTS_LEN_OFF;
  usz old = (usz)f->ch[off] << 8 | f->ch[off + 1];
  CHECK(f->ch_len + ext.n <= cap);
  bytes_memcpy(out, f->ch, f->ch_len);
  bytes_memcpy(out + f->ch_len, ext.p, ext.n);
  be_put_be16(out + off, (u16)(old + ext.n));
  hs_finish(out, f->ch_len + ext.n);
  return f->ch_len + ext.n;
}

/* The chain-signature verdict for f's ClientHello plus ext (n 0: none). */
static int sdrv_test_cert_sigs(wired_span ext) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32], ch[700];
  usz              n;
  sdrv_psk_fixture_init(&f);
  n = sdrv_test_append_ext(&f, ext, ch, sizeof ch);
  sdrv_test_srv_keys(srv_priv, srv_pub, cert_priv);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(&s, &in);
  }
  CHECK(sdrv_recv_client_hello(&s, ch, n)); /* sent anyway, 4.5.1.2 */
  return s.cert_sigs_offered;
}

/* RFC 9846 4.3.3: signature_algorithms_cert (50), when present, judges the
 * chain's signatures instead of signature_algorithms. The self-signed leaf
 * is ecdsa_secp256r1_sha256 (0x0403): offered by signature_algorithms
 * alone, not by a cert list of rsa_pss_rsae_sha256 (0x0804) only, and
 * again once 0x0403 is in the cert list. */
static void test_sdrv_signature_algorithms_cert(void) {
  static const u8 pss[]  = {0x00, 0x32, 0x00, 0x04, 0x00, 0x02, 0x08, 0x04};
  static const u8 both[] = {0x00, 0x32, 0x00, 0x06, 0x00,
                            0x04, 0x08, 0x04, 0x04, 0x03};
  CHECK(sdrv_test_cert_sigs(wired_span_of(0, 0)) == 1);
  CHECK(sdrv_test_cert_sigs(wired_span_of(pss, sizeof pss)) == 0);
  CHECK(sdrv_test_cert_sigs(wired_span_of(both, sizeof both)) == 1);
}

/* The verdict on f's ClientHello plus ext: 1 when it ends in decode_error.
 * With drop_alpn the fixture's own ALPN is renamed to the GREASE type 0x0a0a
 * (RFC 8701), so ext is the only ALPN extension. */
/* Receive the PSK fixture's ClientHello with ext appended (and its own ALPN
 * blotted when drop_alpn); *err gets sdrv_last_error. Returns whether
 * sdrv_recv_client_hello accepted it. */
static int sdrv_test_ext_recv(wired_span ext, int drop_alpn, u64* err) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               srv_priv[32], srv_pub[32], cert_priv[32], ch[700];
  wired_span       alpn = {0, 0};
  usz              n;
  sdrv_psk_fixture_init(&f);
  n = sdrv_test_append_ext(&f, ext, ch, sizeof ch);
  CHECK(salpn_find_extension(wired_span_of(ch, n), SALPN_EXT_TYPE, &alpn));
  if (drop_alpn) {
    be_put_be16(ch + (alpn.p - ch) - 4, 0x0a0a);
  }
  sdrv_test_srv_keys(srv_priv, srv_pub, cert_priv);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(&s, &in);
  }
  {
    int ok = sdrv_recv_client_hello(&s, ch, n);
    *err   = sdrv_last_error(&s);
    return ok;
  }
}

/* The ClientHello with ext is refused with decode_error. */
static int sdrv_test_ext_decode_error(wired_span ext, int drop_alpn) {
  u64 err;
  return !sdrv_test_ext_recv(ext, drop_alpn, &err) && err == err_crypto(50);
}

/* The ClientHello with ext is accepted, no error recorded. */
static int sdrv_test_ext_accepted(wired_span ext, int drop_alpn) {
  u64 err = 1;
  return sdrv_test_ext_recv(ext, drop_alpn, &err) && err == 0;
}

/* RFC 9846 4.3: ALPN data left over after the ProtocolNameList, or an empty
 * ProtocolName (RFC 7301 3.1: names are at least 1 byte), is decode_error. */
static void test_sdrv_ch_alpn_trailing_is_decode_error(void) {
  static const u8 trail[] = {0x00, 0x10, 0x00, 0x06, 0x00,
                             0x03, 0x02, 'h',  '3',  0x00};
  static const u8 empty[] = {0x00, 0x10, 0x00, 0x03, 0x00, 0x01, 0x00};
  static const u8 ok[] = {0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '3'};
  CHECK(sdrv_test_ext_decode_error(wired_span_of(trail, sizeof trail), 1));
  CHECK(sdrv_test_ext_decode_error(wired_span_of(empty, sizeof empty), 1));
  CHECK(sdrv_test_ext_accepted(wired_span_of(ok, sizeof ok), 1));
}

/* RFC 9846 4.3: a ClientHello early_data extension carries an empty
 * structure, so any byte in it is decode_error. */
static void test_sdrv_ch_early_data_nonempty_is_decode_error(void) {
  static const u8 one[]   = {0x00, 0x2a, 0x00, 0x01, 0x00};
  static const u8 empty[] = {0x00, 0x2a, 0x00, 0x00};
  CHECK(sdrv_test_ext_decode_error(wired_span_of(one, sizeof one), 0));
  CHECK(sdrv_test_ext_accepted(wired_span_of(empty, sizeof empty), 0));
}

/* RFC 9846 8.1 across forked workers (srvworkers): once the replay tracker
 * is moved to shared memory before fork, a ticket a child accepted 0-RTT
 * for is a replay in the parent and every sibling too. */
static void test_sdrv_zerortt_shared_across_fork(void) {
  const u8 id[6]  = {0x5f, 0x0f, 0x4b, 0x01, 0x02, 0x03};
  i64      status = 0, pid;
  CHECK(sdrv_zerortt_share() == 1);
  CHECK(sdrv_zerortt_share() == 1); /* idempotent */
  pid = wired_arch_fork();
  if (pid == 0) {
    zerortt_seen_check(sdrv_zerortt_seen(), wired_span_of(id, sizeof id));
    wired_arch_exit_group(0);
  }
  CHECK(pid > 0);
  wired_arch_wait4(pid, &status, 0, 0);
  CHECK(
      zerortt_seen_check(sdrv_zerortt_seen(), wired_span_of(id, sizeof id)) ==
      0);
}

/* RFC 9846 4.2.4: ClientHello1 = f's ClientHello relabelled so its only
 * key_share is a (non-decodable) secp256r1 entry -- no usable share, so the
 * server arms a HelloRetryRequest. Builds that HRR into hrr (length in
 * hrr_len). */
static void sdrv_test_hrr_round1(
    sdrv* s, sdrv_psk_fixture* f, u8* ch1, u8* hrr, usz* hrr_len) {
  wired_obuf hob = obuf_of(hrr, 256);
  for (usz i = 0; i < f->ch_len; i++) {
    ch1[i] = f->ch[i];
  }
  be_put_be16(ch1 + SDRV_TEST_KEYSHARE_TYPE_OFF + 6, GROUP_SECP256R1);
  sdrv_test_psk_init_srv(s, f);
  CHECK(sdrv_recv_client_hello(s, ch1, f->ch_len) == 1);
  CHECK(sdrv_hrr_pending(s) == 1);
  CHECK(sdrv_build_hrr(s, &hob) == 1);
  *hrr_len = hob.len;
}

/* RFC 9846 4.3.2: f's ClientHello echoing the HRR's cookie (its last 16
 * bytes -- hrr_build appends the cookie last) into base (600 bytes, the
 * fixture's own size); returns its length. */
static usz sdrv_test_hrr_echo(
    const sdrv_psk_fixture* f, const u8* hrr, usz hrr_len, u8* base) {
  usz n;
  bytes_memcpy(base, f->ch, f->ch_len);
  n = test_ch_add_cookie(base, f->ch_len, 600, hrr + hrr_len - 16);
  CHECK(n != 0);
  return n;
}

/* RFC 9846 4.3.11.2 / 4.1, recomputed test-side from the raw bytes (not
 * the server's transcript object): SHA-256(message_hash || HRR ||
 * Truncate(ClientHello2)), message_hash = 0xfe 00 00 20 || SHA-256(CH1). */
static void sdrv_test_hrr_binder_hash(
    const u8*  ch1,
    usz        ch1_len,
    const u8*  hrr,
    usz        hrr_len,
    wired_span trunc,
    u8         out[32]) {
  u8         mh[4 + 32];
  sha256_ctx h;
  mh[0] = 0xfe;
  mh[1] = 0;
  mh[2] = 0;
  mh[3] = 32;
  wired_sha256(ch1, ch1_len, mh + 4);
  sha256_init(&h);
  sha256_update(&h, mh, sizeof mh);
  sha256_update(&h, hrr, hrr_len);
  sha256_update(&h, trunc.p, trunc.n);
  sha256_final(&h, out);
}

/* ClientHello2 (x25519 share, optionally early_data) offering f's ticket
 * with its binder over the post-HRR transcript. Returns its length. */
static usz sdrv_test_hrr_ch2(
    sdrv_psk_fixture* f,
    const u8*         ch1,
    const u8*         hrr,
    usz               hrr_len,
    int               early,
    u8*               ch2,
    usz               cap) {
  u8            binder[HKDF_PRK] = {0}, th[32];
  usz           off              = 0, n;
  tlsext_psk_in in               = {
      wired_span_of(f->sealed, sizeof(f->sealed)), 0,
      wired_span_of(binder, sizeof binder)};
  usz (*append)(u8*, usz, const u8*, usz, const tlsext_psk_in*, usz*) =
      early ? sdrv_test_append_early_data_then_psk : sdrv_test_append_psk;
  u8  base[600];
  usz bn = sdrv_test_hrr_echo(f, hrr, hrr_len, base);
  CHECK(append(ch2, cap, base, bn, &in, &off) != 0);
  sdrv_test_hrr_binder_hash(
      ch1, f->ch_len, hrr, hrr_len,
      wired_span_of(ch2, sdrv_test_psk_truncate_len(off, sizeof(f->sealed))),
      th);
  tls_binder_compute_hash(TLS_AES_128_GCM_SHA256, f->psk, th, binder);
  n = append(ch2, cap, base, bn, &in, &off);
  CHECK(n != 0);
  return n;
}

/* RFC 9846 4.3.11.2 (#3): resumption after a HelloRetryRequest -- the
 * ClientHello2 binder covers message_hash(CH1) || HRR || Truncate(CH2), and
 * a binder computed that way is accepted (it used to fail as decrypt_error,
 * the server hashing Truncate(CH2) alone). */
static void test_sdrv_psk_binder_after_hrr_accepted(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch1[600], hrr[256], ch2[800];
  usz              hrr_len, ch2_len;
  sdrv_psk_fixture_init(&f);
  sdrv_test_hrr_round1(&s, &f, ch1, hrr, &hrr_len);
  ch2_len = sdrv_test_hrr_ch2(&f, ch1, hrr, hrr_len, 0, ch2, sizeof ch2);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 1);
  CHECK(s.psk_accepted == 1);
}

/* The flip side: after an HRR, a binder over Truncate(CH2) alone (the
 * no-HRR transcript) is a mismatch -- decrypt_error, never a fallback. */
static void test_sdrv_psk_binder_after_hrr_needs_transcript(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch1[600], hrr[256], ch2[800], binder[HKDF_PRK] = {0};
  usz              hrr_len, ch2_len, off = 0;
  tlsext_psk_in    in = {
      wired_span_of(f.sealed, sizeof(f.sealed)), 0,
      wired_span_of(binder, sizeof binder)};
  u8  base[600];
  usz bn;
  sdrv_psk_fixture_init(&f);
  sdrv_test_hrr_round1(&s, &f, ch1, hrr, &hrr_len);
  bn = sdrv_test_hrr_echo(&f, hrr, hrr_len, base);
  CHECK(sdrv_test_append_psk(ch2, sizeof ch2, base, bn, &in, &off));
  tls_binder_compute(
      f.psk,
      wired_span_of(ch2, sdrv_test_psk_truncate_len(off, sizeof(f.sealed))),
      binder);
  ch2_len = sdrv_test_append_psk(ch2, sizeof ch2, base, bn, &in, &off);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 0);
  CHECK(sdrv_last_error(&s) == err_crypto(51));
}

/* RFC 9846 4.2.2 / 4.3.10 (#75): "Early data is not permitted after a
 * HelloRetryRequest." A ClientHello2 that keeps early_data still resumes
 * (valid post-HRR binder) but gets no 0-RTT keys. */
static void test_sdrv_no_early_data_after_hrr(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch1[600], hrr[256], ch2[800];
  usz              hrr_len, ch2_len;
  initial_keys     got;
  sdrv_psk_fixture_init(&f);
  sdrv_test_hrr_round1(&s, &f, ch1, hrr, &hrr_len);
  sdrv_set_early_data(&s, 1); /* only the HRR forbids it here */
  ch2_len = sdrv_test_hrr_ch2(&f, ch1, hrr, hrr_len, 1, ch2, sizeof ch2);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 1);
  CHECK(s.psk_accepted == 1);
  CHECK(s.early_data_accepted == 0);
  CHECK(sdrv_early_keys(&s, &got) == 0);
}

/* ClientHello1 for the sig_algs-after-HRR tests: f's ClientHello (sig_algs
 * already blotted by the caller) with its only share relabelled secp256r1
 * (no usable offer, RFC 9846 4.2.4) and the PSK appended -- the binder is
 * never read on the HRR round, so a zero binder suffices. Runs it, asserts
 * the HRR is armed, and builds the HRR. Returns CH1's length. */
static usz sdrv_test_hrr_psk_round1(
    sdrv* s, sdrv_psk_fixture* f, u8* ch1, u8* hrr, usz* hrr_len) {
  u8            tmp[600], zero_binder[HKDF_PRK] = {0};
  usz           ch1_len, off                    = 0;
  wired_obuf    hob = obuf_of(hrr, 256);
  tlsext_psk_in psk = {
      wired_span_of(f->sealed, sizeof(f->sealed)), 0,
      wired_span_of(zero_binder, sizeof(zero_binder))};
  for (usz i = 0; i < f->ch_len; i++) {
    tmp[i] = f->ch[i];
  }
  be_put_be16(tmp + SDRV_TEST_KEYSHARE_TYPE_OFF + 6, GROUP_SECP256R1);
  ch1_len = sdrv_test_append_psk(ch1, 800, tmp, f->ch_len, &psk, &off);
  CHECK(ch1_len != 0);
  sdrv_test_psk_init_srv(s, f);
  CHECK(sdrv_recv_client_hello(s, ch1, ch1_len) == 1);
  CHECK(sdrv_hrr_pending(s) == 1);
  CHECK(sdrv_build_hrr(s, &hob) == 1);
  *hrr_len = hob.len;
  return ch1_len;
}

/* ClientHello2 (x25519 share, no sig_algs) offering f's ticket with its
 * binder over the post-HRR transcript mh(CH1) || HRR || Truncate(CH2). */
static usz sdrv_test_hrr_psk_ch2(
    sdrv_psk_fixture* f,
    const u8*         ch1,
    usz               ch1_len,
    const u8*         hrr,
    usz               hrr_len,
    u8*               ch2,
    usz               cap) {
  u8            binder[HKDF_PRK] = {0}, th[32], base[600];
  usz           off              = 0, n;
  tlsext_psk_in in               = {
      wired_span_of(f->sealed, sizeof(f->sealed)), 0,
      wired_span_of(binder, sizeof binder)};
  usz bn = sdrv_test_hrr_echo(f, hrr, hrr_len, base);
  CHECK(sdrv_test_append_psk(ch2, cap, base, bn, &in, &off) != 0);
  sdrv_test_hrr_binder_hash(
      ch1, ch1_len, hrr, hrr_len,
      wired_span_of(ch2, sdrv_test_psk_truncate_len(off, sizeof(f->sealed))),
      th);
  tls_binder_compute_hash(TLS_AES_128_GCM_SHA256, f->psk, th, binder);
  n = sdrv_test_append_psk(ch2, cap, base, bn, &in, &off);
  CHECK(n != 0);
  return n;
}

/* RFC 9846 4.2.4 / 9.2: the signature_algorithms decision holds on
 * ClientHello2 after a HelloRetryRequest too -- CH1 (PSK offered, no
 * sig_algs, no usable share) arms the HRR without an alert, and CH2 with a
 * valid post-HRR binder resumes without signature_algorithms. */
static void test_sdrv_psk_hrr_without_sig_algs_resumes(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch1[800], hrr[256], ch2[800];
  usz              ch1_len, hrr_len, ch2_len;
  sdrv_psk_fixture_init(&f);
  sdrv_test_blot_ext_type(f.ch, SDRV_TEST_SIG_ALGS_TYPE_OFF);
  ch1_len = sdrv_test_hrr_psk_round1(&s, &f, ch1, hrr, &hrr_len);
  ch2_len =
      sdrv_test_hrr_psk_ch2(&f, ch1, ch1_len, hrr, hrr_len, ch2, sizeof ch2);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 1);
  CHECK(s.psk_accepted == 1);
}

/* The flip side on CH2: the ticket no longer opens (unknown identity), so
 * the PSK is declined and the certificate fallback without
 * signature_algorithms is missing_extension (alert 109) -- on the
 * post-HRR round as well. */
static void test_sdrv_psk_hrr_declined_without_sig_algs_rejected(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch1[800], hrr[256], ch2[800];
  usz              ch1_len, hrr_len, ch2_len;
  sdrv_psk_fixture_init(&f);
  sdrv_test_blot_ext_type(f.ch, SDRV_TEST_SIG_ALGS_TYPE_OFF);
  ch1_len = sdrv_test_hrr_psk_round1(&s, &f, ch1, hrr, &hrr_len);
  f.sealed[0] ^= 0x01; /* CH2's identity no longer opens: PSK declined */
  ch2_len =
      sdrv_test_hrr_psk_ch2(&f, ch1, ch1_len, hrr, hrr_len, ch2, sizeof ch2);
  CHECK(!sdrv_recv_client_hello(&s, ch2, ch2_len));
  CHECK(sdrv_last_error(&s) == 0x016d); /* missing_extension */
}

/* --- ClientHello validation (RFC 9846 4.2.2 / 4.3 / 6 / 9.2) ----------- */

/* A fresh server and a well-formed ClientHello from sdrv_test_client_hello;
 * returns its length. */
static usz sdrv_test_ch_setup(sdrv* s, u8* ch, usz cap) {
  u8  cli_pub[32], srv_random[32];
  usz n;
  sdrv_dgram_test_setup(s, cli_pub, srv_random);
  n = sdrv_test_client_hello(ch, cap, cli_pub, srv_random);
  CHECK(n != 0);
  return n;
}

/* Append one raw extension TLV to ch (ch_len bytes), patching the
 * extensions-length and handshake-length fields. Returns the new length. */
static usz sdrv_test_append_raw_ext(u8* ch, usz ch_len, const u8* ext, usz n) {
  usz exts_len =
      (usz)ch[SDRV_TEST_EXTS_LEN_OFF] << 8 | ch[SDRV_TEST_EXTS_LEN_OFF + 1];
  for (usz i = 0; i < n; i++) {
    ch[ch_len + i] = ext[i];
  }
  be_put_be16(ch + SDRV_TEST_EXTS_LEN_OFF, (u16)(exts_len + n));
  hs_finish(ch, ch_len + n);
  return ch_len + n;
}

/* The CRYPTO_ERROR a refused ClientHello recorded (0 if it was accepted). */
static u64 sdrv_test_ch_error(sdrv* s, const u8* ch, usz n) {
  if (sdrv_recv_client_hello(s, ch, n)) {
    return 0;
  }
  return sdrv_last_error(s);
}

/* RFC 9846 4.2.2 (#73): legacy_compression_methods other than the single
 * null method is illegal_parameter. Its one method byte is at ch offset 44
 * (header 4 + version/random 34 + empty session_id 1 + cipher_suites 2+2 +
 * methods length 1). */
static void test_sdrv_ch_compression_not_null_rejected(void) {
  sdrv s;
  u8   ch[600];
  usz  n = sdrv_test_ch_setup(&s, ch, sizeof ch);
  CHECK(ch[43] == 1 && ch[44] == 0);
  ch[44] = 1;
  CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(47));
}

/* RFC 9846 6.2 (#74): structural breakage is decode_error -- a byte past
 * the extensions block, an odd cipher_suites length, a 33-byte
 * legacy_session_id, an extension whose length overruns the block. */
static void test_sdrv_ch_malformed_is_decode_error(void) {
  static const usz offs[] = {40, 38, SDRV_TEST_GROUPS_TYPE_OFF + 3};
  static const u8  vals[] = {3, 33, 0xff};
  sdrv             s;
  u8               ch[600], junk = 0;
  usz              n = sdrv_test_ch_setup(&s, ch, sizeof ch);
  n                  = sdrv_test_append_raw_ext(ch, n, &junk, 1);
  CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(50));
  for (usz i = 0; i < sizeof offs / sizeof *offs; i++) {
    n           = sdrv_test_ch_setup(&s, ch, sizeof ch);
    ch[offs[i]] = vals[i];
    CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(50));
  }
}

/* RFC 9846 6.2: an extension body that does not decode -- a
 * supported_groups list length past its body, a KeyShareEntry whose key
 * runs past client_shares -- is decode_error, not "absent" (which used to
 * arm a HelloRetryRequest). */
static void test_sdrv_ch_bad_ext_body_is_decode_error(void) {
  static const usz offs[] = {
      SDRV_TEST_GROUPS_TYPE_OFF + 5, SDRV_TEST_KEYSHARE_TYPE_OFF + 9};
  sdrv s;
  u8   ch[600];
  for (usz i = 0; i < sizeof offs / sizeof *offs; i++) {
    usz n = sdrv_test_ch_setup(&s, ch, sizeof ch);
    ch[offs[i]]++;
    CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(50));
  }
}

/* RFC 9846 4: a handshake message other than ClientHello where one is
 * expected is unexpected_message. */
static void test_sdrv_ch_wrong_type_is_unexpected_message(void) {
  sdrv s;
  u8   ch[600];
  usz  n = sdrv_test_ch_setup(&s, ch, sizeof ch);
  ch[0]  = HS_SERVER_HELLO;
  CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(10));
}

/* RFC 9846 4.3.11 (#74, 8446-113): a pre_shared_key with no binder aborts
 * with decode_error instead of falling back to a full handshake. */
static void test_sdrv_psk_no_binder_aborts(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800];
  usz              off, n;
  tlsext_psk_in    in;
  sdrv_psk_fixture_init(&f);
  in = (tlsext_psk_in){
      wired_span_of(f.sealed, sizeof(f.sealed)), 0, wired_span_of(0, 0)};
  n = sdrv_test_append_psk(ch2, sizeof ch2, f.ch, f.ch_len, &in, &off);
  CHECK(n != 0);
  sdrv_test_psk_init_srv(&s, &f);
  CHECK(sdrv_test_ch_error(&s, ch2, n) == err_crypto(50));
}

/* RFC 9846 4.3.11: a well-formed offer of two identities is not malformed;
 * this server only resumes a single-identity offer, so it falls back to a
 * full handshake, never aborts. */
static void test_sdrv_psk_two_identities_falls_back(void) {
  u8   psk[4 + 2 + 2 * 10 + 2 + 2 * 33] = {0x00, 0x29, 0x00, 0x5a, 0x00, 0x14};
  u8   modes[8], ch[700];
  usz  modes_len, p = 6, n;
  sdrv s;
  for (usz i = 0; i < 2; i++, p += 10) {
    psk[p + 1] = 4; /* identity<4>, age 0 */
  }
  psk[p + 1] = 2 * 33;
  for (usz i = 0, q = p + 2; i < 2; i++, q += 33) {
    psk[q] = 32;
  }
  n = sdrv_test_ch_setup(&s, ch, sizeof ch);
  CHECK(tlsext_psk_modes(modes, sizeof modes, &modes_len));
  n = sdrv_test_append_raw_ext(ch, n, modes, modes_len);
  n = sdrv_test_append_raw_ext(ch, n, psk, sizeof psk);
  CHECK(sdrv_test_ch_error(&s, ch, n) == 0);
  CHECK(s.psk_accepted == 0);
}

/* RFC 9846 4.3.3 / 9.2: signature_algorithms_cert is recognized
 * -- a well-formed list is accepted (the single chain is sent regardless,
 * as 4.5.1.2 allows), a malformed one is decode_error. */
static void test_sdrv_ch_sig_algs_cert(void) {
  static const u8 good[] = {0x00, 0x32, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03};
  static const u8 bad[]  = {0x00, 0x32, 0x00, 0x03, 0x00, 0x01, 0x04};
  sdrv            s;
  u8              ch[700];
  usz             n = sdrv_test_ch_setup(&s, ch, sizeof ch);
  n                 = sdrv_test_append_raw_ext(ch, n, good, sizeof good);
  CHECK(sdrv_test_ch_error(&s, ch, n) == 0);
  n = sdrv_test_ch_setup(&s, ch, sizeof ch);
  n = sdrv_test_append_raw_ext(ch, n, bad, sizeof bad);
  CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(50));
}

/* RFC 9846 4.3.1: unknown versions listed alongside 0x0304
 * (a GREASE value first) are ignored and TLS 1.3 is selected. The original
 * single-version extension is blotted to an unknown type. */
static void test_sdrv_ch_versions_unknown_ignored(void) {
  static const u8 vers[] = {0x00, 0x2b, 0x00, 0x05, 0x04,
                            0x7a, 0x7a, 0x03, 0x04};
  sdrv            s;
  u8              ch[700];
  usz             n = sdrv_test_ch_setup(&s, ch, sizeof ch);
  sdrv_test_blot_ext_type(ch, SDRV_TEST_VERSIONS_TYPE_OFF);
  n = sdrv_test_append_raw_ext(ch, n, vers, sizeof vers);
  CHECK(sdrv_test_ch_error(&s, ch, n) == 0);
}

/* RFC 9846 9.2 (#76, 8446-126): supported_groups without key_share is
 * missing_extension (it used to arm a HelloRetryRequest). The reverse is
 * test_sdrv_recv_client_hello_no_supported_groups_rejected. */
static void test_sdrv_ch_groups_without_key_share_rejected(void) {
  sdrv s;
  u8   ch[600];
  usz  n = sdrv_test_ch_setup(&s, ch, sizeof ch);
  sdrv_test_blot_ext_type(ch, SDRV_TEST_KEYSHARE_TYPE_OFF);
  CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(109));
  CHECK(sdrv_hrr_pending(&s) == 0);
}

/* Duplicate the first k-byte list entry of the vector-valued extension
 * whose type sits at ch offset t (type(2) len(2) list-len(2) entries) in
 * place right after it, patching the list, extension, extensions-block and
 * handshake lengths. Returns the new length. */
static usz sdrv_test_dup_first_entry(u8* ch, usz n, usz t, usz k) {
  static const usz lens[] = {2, 4};
  usz              at     = t + 6 + k;
  for (usz i = n; i-- > at;) {
    ch[i + k] = ch[i];
  }
  bytes_memcpy(ch + at, ch + t + 6, k);
  for (usz i = 0; i < 2; i++) {
    be_put_be16(ch + t + lens[i], (u16)(be_get_be16(ch + t + lens[i]) + k));
  }
  be_put_be16(
      ch + SDRV_TEST_EXTS_LEN_OFF,
      (u16)(be_get_be16(ch + SDRV_TEST_EXTS_LEN_OFF) + k));
  hs_finish(ch, n + k);
  return n + k;
}

/* RFC 9846 4.3.7 / 4.3.8: a supported_groups list naming x25519 twice, or
 * client_shares carrying two x25519 KeyShareEntry values (4+32 bytes
 * each), is illegal_parameter. */
static void test_sdrv_ch_dup_group_rejected(void) {
  static const usz offs[] = {
      SDRV_TEST_GROUPS_TYPE_OFF, SDRV_TEST_KEYSHARE_TYPE_OFF};
  static const usz ks[] = {2, 36};
  sdrv             s;
  u8               ch[600];
  for (usz i = 0; i < 2; i++) {
    usz n = sdrv_test_ch_setup(&s, ch, sizeof ch);
    n     = sdrv_test_dup_first_entry(ch, n, offs[i], ks[i]);
    CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(47));
  }
}

/* The selected_group of the HelloRetryRequest sdrv_build_hrr writes:
 * header 4 + version 2 + random 32 + session_id 1 + suite 2 + compression
 * 1 + extensions length 2 + supported_versions 6 puts key_share's type at
 * 50 and its selected_group at 54. */
static u16 sdrv_test_hrr_group(sdrv* s) {
  u8         hrr[256];
  wired_obuf hob = obuf_of(hrr, sizeof hrr);
  CHECK(sdrv_build_hrr(s, &hob) == 1);
  CHECK(be_get_be16(hrr + 50) == EXT_KEY_SHARE);
  return be_get_be16(hrr + 54);
}

/* RFC 9846 4.3.8 (#76, 8446-109): an x25519 share whose group the client's
 * supported_groups does not list (relabelled to secp256r1 at its single
 * entry, offset +6) is illegal_parameter -- the server never answers in an
 * unlisted group. */
static void test_sdrv_ch_share_outside_groups_rejected(void) {
  sdrv s;
  u8   ch[600];
  usz  n = sdrv_test_ch_setup(&s, ch, sizeof ch);
  be_put_be16(ch + SDRV_TEST_GROUPS_TYPE_OFF + 6, GROUP_SECP256R1);
  CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(47));
}

/* RFC 9846 4.3.8: supported_groups [secp256r1, x25519] with only an x25519
 * share -- the client's first group has no share, so the server answers
 * with a HelloRetryRequest for secp256r1 instead of taking the x25519 one. */
static void test_sdrv_ch_group_preference_hrr(void) {
  sdrv s;
  u8   ch[600];
  usz  n = sdrv_test_ch_setup(&s, ch, sizeof ch);
  n      = test_ch_two_groups(ch, n, GROUP_SECP256R1, GROUP_X25519);
  CHECK(sdrv_test_ch_error(&s, ch, n) == 0);
  CHECK(sdrv_hrr_pending(&s) == 1);
  CHECK(sdrv_test_hrr_group(&s) == GROUP_SECP256R1);
  /* a group with no taker is refused, never handed to another taker */
  CHECK(sdrv_ch_take_group(&s, 0x0018, ch, n) == 0);
}

/* A ClientHello whose single group and key_share are secp256r1, with key a
 * fresh valid SEC1 uncompressed point; returns its length. */
static usz sdrv_test_p256_ch(u8* ch, usz cap) {
  u8         priv[32], pub[65], rnd[32] = {0};
  wired_obuf ob = obuf_of(ch, cap);
  CHECK(p256_keygen(priv));
  CHECK(p256_pubkey_encode(pub, priv));
  CHECK(tls_client_hello_group(
      &(clienthello_group_in){
          rnd, pub, wired_span_of(0, 0), wired_span_of(0, 0), GROUP_SECP256R1,
          65},
      &ob));
  return ob.len;
}

/* RFC 9846 4.3.8: supported_groups [x25519, secp256r1] with only a valid
 * secp256r1 share -- the server used to take that share in one round trip;
 * it now asks for x25519, the client's first choice. */
static void test_sdrv_ch_group_preference_x25519_first(void) {
  sdrv s;
  u8   ch[600];
  usz  n = sdrv_test_p256_ch(ch, sizeof ch);
  n      = test_ch_two_groups(ch, n, GROUP_X25519, GROUP_SECP256R1);
  sdrv_test_init_any(&s);
  CHECK(sdrv_test_ch_error(&s, ch, n) == 0);
  CHECK(sdrv_hrr_pending(&s) == 1);
  CHECK(sdrv_test_hrr_group(&s) == GROUP_X25519);
}

/* RFC 9846 4.3.8.2: a secp256r1 share whose first byte is 0x05, not the
 * SEC1 uncompressed-point form 0x04, is illegal_parameter -- no HRR. The
 * key starts after key_share's type 2, len 2, list len 2, group 2, key len
 * 2. */
static void test_sdrv_ch_invalid_share_illegal_parameter(void) {
  sdrv s;
  u8   ch[600];
  usz  n = sdrv_test_p256_ch(ch, sizeof ch);
  CHECK(ch[SDRV_TEST_KEYSHARE_TYPE_OFF + 10] == 0x04);
  ch[SDRV_TEST_KEYSHARE_TYPE_OFF + 10] = 0x05;
  sdrv_test_init_any(&s);
  CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(47));
  CHECK(sdrv_hrr_pending(&s) == 0);
}

/* RFC 9846 4.3.8.2: the selected group's share has the wrong length for
 * it -- the default ClientHello with both its single group and its 32-byte
 * share relabelled secp256r1 (65 bytes expected) is illegal_parameter, not
 * an HRR. */
static void test_sdrv_ch_wrong_length_share_illegal_parameter(void) {
  sdrv s;
  u8   ch[600];
  usz  n = sdrv_test_ch_setup(&s, ch, sizeof ch);
  be_put_be16(ch + SDRV_TEST_GROUPS_TYPE_OFF + 6, GROUP_SECP256R1);
  be_put_be16(ch + SDRV_TEST_KEYSHARE_TYPE_OFF + 6, GROUP_SECP256R1);
  CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(47));
  CHECK(sdrv_hrr_pending(&s) == 0);
}

/* Append a valid secp256r1 KeyShareEntry (group 2, length 2, 65-byte SEC1
 * point = 69 bytes) after the default ClientHello's single x25519 entry
 * (type at KEYSHARE_TYPE_OFF, entry 4+32 from +6), patching the
 * extension, client_shares, extensions-block and handshake lengths. */
static usz sdrv_test_ks_append_p256(u8* ch, usz n) {
  static const usz lens[] = {2, 4};
  usz              t = SDRV_TEST_KEYSHARE_TYPE_OFF, at = t + 6 + 36;
  u8               priv[32];
  for (usz i = n; i-- > at;) {
    ch[i + 69] = ch[i];
  }
  be_put_be16(ch + at, GROUP_SECP256R1);
  be_put_be16(ch + at + 2, 65);
  CHECK(p256_keygen(priv));
  CHECK(p256_pubkey_encode(ch + at + 4, priv));
  for (usz i = 0; i < 2; i++) {
    be_put_be16(ch + t + lens[i], (u16)(be_get_be16(ch + t + lens[i]) + 69));
  }
  be_put_be16(
      ch + SDRV_TEST_EXTS_LEN_OFF,
      (u16)(be_get_be16(ch + SDRV_TEST_EXTS_LEN_OFF) + 69));
  hs_finish(ch, n + 69);
  return n + 69;
}

/* RFC 9846 4.3.8 (8446-109): a listed x25519 share next to a usable
 * secp256r1 share that supported_groups ([x25519]) does not list is
 * illegal_parameter, though the x25519 share alone would be taken. */
static void test_sdrv_ch_unlisted_usable_share_rejected(void) {
  sdrv s;
  u8   ch[600];
  usz  n = sdrv_test_ch_setup(&s, ch, sizeof ch);
  n      = sdrv_test_ks_append_p256(ch, n);
  CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(47));
  CHECK(sdrv_hrr_pending(&s) == 0);
}

/* RFC 9846 4.3.8: both shares sent, supported_groups [g0, g1]: the
 * server takes g0's share in one round trip. The x25519 key sits at +10
 * from key_share's type, the appended secp256r1 point at +46; widening the
 * groups moves both 2 bytes on. */
static void sdrv_test_both_shares(u16 g0, u16 g1, usz key_at, usz key_len) {
  sdrv s;
  u8   ch[700];
  usz  n = sdrv_test_ch_setup(&s, ch, sizeof ch);
  n      = sdrv_test_ks_append_p256(ch, n);
  n      = test_ch_two_groups(ch, n, g0, g1);
  CHECK(sdrv_test_ch_error(&s, ch, n) == 0);
  CHECK(sdrv_hrr_pending(&s) == 0);
  CHECK(s.group == g0);
  CHECK(
      ct_diffn(
          s.client_pub, ch + SDRV_TEST_KEYSHARE_TYPE_OFF + 2 + key_at,
          key_len) == 0);
}

static void test_sdrv_ch_both_shares_first_group_taken(void) {
  sdrv_test_both_shares(GROUP_SECP256R1, GROUP_X25519, 46, 65);
  sdrv_test_both_shares(GROUP_X25519, GROUP_SECP256R1, 10, 32);
}

/* RFC 9846 4.3.8.2 mirror of the test above: a single group and share,
 * both relabelled x25519, over a 65-byte key -- x25519 is selected and its
 * share has the wrong length: illegal_parameter, no HRR. */
static void test_sdrv_ch_x25519_wrong_length_share(void) {
  sdrv s;
  u8   ch[600];
  usz  n = sdrv_test_p256_ch(ch, sizeof ch);
  be_put_be16(ch + SDRV_TEST_GROUPS_TYPE_OFF + 6, GROUP_X25519);
  be_put_be16(ch + SDRV_TEST_KEYSHARE_TYPE_OFF + 6, GROUP_X25519);
  sdrv_test_init_any(&s);
  CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(47));
  CHECK(sdrv_hrr_pending(&s) == 0);
}

/* RFC 9846 Appendix F.5 (#77): 0-RTT stays off until the application
 * enables it -- the same eligible early_data offer resumes as 1-RTT, with
 * no 0-RTT keys, under the sdrv_init default. */
static void test_sdrv_0rtt_needs_app_opt_in(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800];
  usz              ch2_len, off;
  initial_keys     got;
  sdrv_psk_fixture_init(&f);
  ch2_len = sdrv_test_0rtt_ch(&f, ch2, sizeof ch2, &off);
  CHECK(ch2_len != 0);
  sdrv_test_psk_init_srv(&s, &f);
  CHECK(sdrv_early_allowed(&s) == 0);
  CHECK(sdrv_recv_client_hello(&s, ch2, ch2_len) == 1);
  CHECK(s.psk_accepted == 1);
  CHECK(s.early_data_accepted == 0);
  CHECK(sdrv_early_keys(&s, &got) == 0);
}

/* RFC 9000 18.2: ack_delay_exponent and max_ack_delay are stored as 1 +
 * value (explicit 0 kept apart from absence); absent stays 0 so the reader
 * applies the defaults (3, 25ms). */
static void test_sdrv_recv_client_hello_stores_peer_ack_delay_params(void) {
  u8         cli_pub[32], srv_random[32];
  u8         tpbuf[16], ch[512];
  wired_obuf tob = obuf_of(tpbuf, sizeof(tpbuf));
  usz        tp_len, ch_len;
  sdrv       s;
  tp_len = tparam_put_int(&tob, TP_ACK_DELAY_EXPONENT, 0);
  tob    = obuf_of(tpbuf + tp_len, sizeof(tpbuf) - tp_len);
  tp_len += tparam_put_int(&tob, TP_MAX_ACK_DELAY, 10);
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello_tp(
      ch, sizeof(ch), cli_pub, srv_random, wired_span_of(tpbuf, tp_len));
  CHECK(ch_len != 0);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(s.peer_ack_delay_exponent_p1 == 1);
  CHECK(s.peer_max_ack_delay_p1 == 11);
  sdrv_dgram_test_setup(&s, cli_pub, srv_random);
  ch_len = sdrv_test_client_hello(ch, sizeof(ch), cli_pub, srv_random);
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  CHECK(s.peer_ack_delay_exponent_p1 == 0);
  CHECK(s.peer_max_ack_delay_p1 == 0);
}

/* RFC 9846 4 / 4.2.2: every ClientHello accessor fails closed on a message
 * that is not a ClientHello, on a ClientHello too short for its extensions
 * block, and on an extension header overrunning its block -- read directly,
 * since sdrv_recv_client_hello's decode gate rejects these first. */
static void test_sdrv_ch_accessors_reject_malformed(void) {
  static const u8 not_ch[4]        = {HS_SERVER_HELLO, 0, 0, 0};
  static const u8 overrun[4]       = {0xba, 0xad, 0, 9};
  u8              short_ch[4 + 35] = {HS_CLIENT_HELLO, 0, 0, 35};
  u8              pub[65];
  u64             v = 7;
  wired_span      ext;
  usz             start, end;
  sdrv            s;
  sdrv_test_init_any(&s);
  CHECK(sdrv_ch_exts_of(not_ch, sizeof not_ch, &start, &end) == 0);
  CHECK(sdrv_ch_exts_of(short_ch, sizeof short_ch, &start, &end) == 0);
  CHECK(sdrv_take_client_keyshare(short_ch, sizeof short_ch, 29, pub) == 0);
  CHECK(sdrv_find_client_ext(not_ch, sizeof not_ch, 0x39, &ext) == 0);
  CHECK(sdrv_ch_find_ext(overrun, 0, 4, 0x39, &ext) == 0);
  CHECK(sdrv_ch_walk(overrun, 0, 4, GROUP_X25519, pub) == 0);
  sdrv_take_peer_tp_int(not_ch, sizeof not_ch, TP_INITIAL_MAX_DATA, &v);
  CHECK(v == 0);
  CHECK(sdrv_peer_tp_plus1(not_ch, sizeof not_ch, TP_MAX_ACK_DELAY) == 0);
  CHECK(sdrv_tp_seq(not_ch, sizeof not_ch).n == 0);
  CHECK(sdrv_take_client_sid(&s, not_ch, sizeof not_ch) == 0);
  CHECK(sdrv_ch_negotiate(&s, not_ch, sizeof not_ch, &start) == 0);
  CHECK(sdrv_ch_negotiate(&s, short_ch, sizeof short_ch, &start) == 0);
  /* RFC 9846 4.3.11: no extensions block, so no pre_shared_key to misplace */
  CHECK(SDRV_CH_GATES[SDRV_CH_GATE_COUNT - 1](&s, not_ch, sizeof not_ch));
}

/* RFC 9846 4.2.2: cipher_suites whose byte length is odd is not a whole
 * number of suites -- the negotiation fails rather than truncating. */
static void test_sdrv_ch_negotiate_odd_suites(void) {
  u8   ch[4 + 38] = {HS_CLIENT_HELLO, 0, 0, 38};
  usz  body;
  sdrv s;
  sdrv_test_init_any(&s);
  ch[4 + 36] = 1; /* sid len 0 at body[34]; suites length 0x0001 */
  CHECK(sdrv_ch_negotiate(&s, ch, sizeof ch, &body) == 0);
  ch[4 + 36] = 2;
  ch[4 + 37] = 0x13;
  CHECK(sdrv_ch_negotiate(&s, ch, sizeof ch, &body) == 0); /* overruns */
}

/* RFC 9846 4.2.2/B.3: a message whose length field disagrees with its
 * bytes is decode_error (alert 50). */
static void test_sdrv_recv_client_hello_bad_length(void) {
  static const u8 msg[4] = {HS_CLIENT_HELLO, 0, 0, 9};
  sdrv            s;
  sdrv_test_init_any(&s);
  CHECK(!sdrv_recv_client_hello(&s, msg, sizeof msg));
  CHECK(sdrv_last_error(&s) == err_crypto(50));
}

/* RFC 7301 3.1: a ClientHello without the ALPN extension negotiates
 * nothing; RFC 9000 7.4: one without transport parameters has no duplicate
 * to reject. */
static void test_sdrv_ch_no_alpn_no_tp(void) {
  u8   cli_pub[32] = {9}, srv_random[32] = {0}, ch[512];
  usz  n;
  sdrv s;
  sdrv_test_init_any(&s);
  n = sdrv_test_client_hello(ch, sizeof ch, cli_pub, srv_random);
  CHECK(n != 0);
  sdrv_test_blot_ext_type(ch, SDRV_TEST_KEYSHARE_TYPE_OFF + 42); /* ALPN */
  s.alpn = SALPN_H3;
  sdrv_negotiate_alpn(&s, ch, n);
  CHECK(s.alpn == SALPN_NONE);
  n = sdrv_test_strip_tp_ext(ch, n, 0);
  CHECK(sdrv_ch_reject_dup_tp(&s, ch, n) == 1);
  CHECK(s.last_error == 0);
}

/* An application-supplied chain whose certificates are not X.509 DER: the
 * server_name check is skipped (RFC 6066 3, nothing to match against) and
 * no certificate signature counts as offered (RFC 9846 4.3.3). */
static void test_sdrv_unparsable_chain(void) {
  static const u8  junk[3]      = {0x30, 0x01, 0x00};
  const wired_span chain[1]     = {{junk, sizeof junk}};
  u8               srv_priv[32] = {1}, srv_pub[32], cert_priv[32] = {2};
  u8               cli_pub[32] = {9}, rnd[32] = {0}, ch[512];
  usz              n;
  sdrv             s;
  wired_x25519_base(srv_pub, srv_priv);
  {
    sdrv_init_in in = {srv_priv, srv_pub, cert_priv, chain, 1, 0, 0, 0};
    sdrv_init(&s, &in);
  }
  n = tls_client_hello(
      &(clienthello_in){
          rnd, cli_pub, wired_span_of((const u8*)"localhost", 9),
          wired_span_of(0, 0)},
      &(wired_obuf){ch, sizeof ch, 0});
  CHECK(n != 0);
  sdrv_check_sni(&s, ch, n);
  CHECK(s.sni_outcome == SALPN_SNI_ABSENT);
  sdrv_ch_note_cert_sigs(&s, ch, n);
  CHECK(s.cert_sigs_offered == 0);
}

/* The server's ServerHello, handshake flight and HelloRetryRequest each fail
 * closed when the caller's buffer is too small; the handshake secret is not
 * readable before it is derived. */
static void test_sdrv_flight_small_buffers(void) {
  u8              cli_pub[32] = {9}, rnd[32] = {0}, ch[512];
  u8              sh[256], fl[2048];
  const u8*       secret;
  usz             n;
  sdrv            s;
  wired_obuf      sh_ob = obuf_of(sh, 10), fl_ob = obuf_of(fl, sizeof fl);
  sdrv_flight_out fo = {&sh_ob, &fl_ob};
  n                  = sdrv_test_client_hello(ch, sizeof ch, cli_pub, rnd);
  sdrv_test_init_any(&s);
  CHECK(sdrv_handshake_secret(&s, &secret) == 0);
  CHECK(sdrv_build_hrr(&s, &sh_ob) == 0);
  CHECK(sdrv_recv_client_hello(&s, ch, n));
  CHECK(sdrv_build_server_flight(&s, rnd, &fo) == 0);
  sdrv_test_init_any(&s);
  CHECK(sdrv_recv_client_hello(&s, ch, n));
  sh_ob = obuf_of(sh, sizeof sh);
  fl_ob = obuf_of(fl, 10);
  CHECK(sdrv_build_server_flight(&s, rnd, &fo) == 0);
}

/* RFC 9000 7.3: retry_source_connection_id is a connection ID, at most 20
 * bytes (RFC 9000 17.2). */
/* RFC 9846 4.3.11 / 6.2: a pre_shared_key too short for its identities
 * length is decode_error. The 1-byte TP extension, last in the
 * ClientHello, is retyped to pre_shared_key (0x0029). */
static void test_sdrv_psk_ext_too_short(void) {
  static const u8 one[1]      = {0};
  u8              cli_pub[32] = {9}, rnd[32] = {0}, ch[512];
  usz             n;
  sdrv            s;
  sdrv_test_init_any(&s);
  n = sdrv_test_client_hello_tp(
      ch, sizeof ch, cli_pub, rnd, wired_span_of(one, 1));
  CHECK(ch[SDRV_TEST_TP_TYPE_OFF + 1] == 0x39);
  ch[SDRV_TEST_TP_TYPE_OFF + 1] = 0x29;
  CHECK(sdrv_ch_require_psk_shape(&s, ch, n) == 0);
  CHECK(s.last_error == err_crypto(50));
}

static void test_sdrv_set_retry_scid(void) {
  static const u8 cid[21] = {1, 2, 3, 4, 5, 6, 7, 8};
  sdrv            s;
  sdrv_test_init_any(&s);
  CHECK(sdrv_set_retry_scid(&s, wired_span_of(cid, 8)) == 1);
  CHECK(s.rscid_len == 8 && s.rscid[7] == 8);
  CHECK(sdrv_set_retry_scid(&s, wired_span_of(cid, 21)) == 0);
  CHECK(s.rscid_len == 8);
}

/* RFC 9846 8.2: the replay store is keyed only from the verified
 * part of the ClientHello. A 0-RTT offer whose binder fails (its last byte
 * flipped: the binder ends the ClientHello, pre_shared_key being the last
 * extension) aborts with decrypt_error and leaves no record, so the same
 * ticket offered with its true binder still gets 0-RTT on first use. */
static void test_sdrv_bad_binder_not_recorded_in_seen(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800];
  usz              n, off;
  sdrv_psk_fixture_init(&f);
  n = sdrv_test_0rtt_ch(&f, ch2, sizeof ch2, &off);
  CHECK(n != 0);
  ch2[n - 1] ^= 0x01;
  sdrv_test_psk_init_srv(&s, &f);
  sdrv_set_early_data(&s, 1);
  CHECK(sdrv_test_ch_error(&s, ch2, n) == err_crypto(51));
  ch2[n - 1] ^= 0x01;
  sdrv_test_psk_init_srv(&s, &f);
  sdrv_set_early_data(&s, 1);
  CHECK(sdrv_test_ch_error(&s, ch2, n) == 0);
  CHECK(s.psk_accepted == 1);
  CHECK(s.early_data_accepted == 1);
}

/* RFC 9846 4.2.1: supported_groups and key_share both
 * name only x448 (0x001e, a group this server does not implement). There is
 * no share to use and no common group to retry in, so the handshake aborts
 * with handshake_failure (alert 40): no HelloRetryRequest is armed and the
 * ClientHello is refused; no flight can be built from the driver either
 * (srv_accept_client_hello already stops on the refusal). The single
 * supported_groups entry sits at GROUPS_TYPE_OFF + 6 (type 2, ext len 2,
 * list len 2) and the KeyShareEntry group at KEYSHARE_TYPE_OFF + 6 (type 2,
 * ext len 2, client_shares len 2). */
static void test_sdrv_ch_no_common_group_handshake_failure(void) {
  static const u8 rnd[32] = {0xa0};
  sdrv            s;
  u8              ch[600], sh[256], fl[2048];
  wired_obuf      sh_ob = obuf_of(sh, sizeof sh);
  wired_obuf      fl_ob = obuf_of(fl, sizeof fl);
  sdrv_flight_out fo    = {&sh_ob, &fl_ob};
  usz             n     = sdrv_test_ch_setup(&s, ch, sizeof ch);
  be_put_be16(ch + SDRV_TEST_GROUPS_TYPE_OFF + 6, 0x001e);
  be_put_be16(ch + SDRV_TEST_KEYSHARE_TYPE_OFF + 6, 0x001e);
  CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(40));
  CHECK(sdrv_hrr_pending(&s) == 0);
  CHECK(!sdrv_build_server_flight(&s, rnd, &fo));
}

/* sdrv_recv_client_hello then sdrv_build_server_flight into sh (256) and fl
 * (2048); returns the flight length. */
static usz sdrv_test_flight_of(sdrv* s, const u8* ch, usz n, u8* sh, u8* fl) {
  static const u8 rnd[32] = {0xa0};
  wired_obuf      sh_ob   = obuf_of(sh, 256);
  wired_obuf      fl_ob   = obuf_of(fl, 2048);
  sdrv_flight_out fo      = {&sh_ob, &fl_ob};
  CHECK(sdrv_test_ch_error(s, ch, n) == 0);
  CHECK(sdrv_build_server_flight(s, rnd, &fo));
  return fl_ob.len;
}

/* RFC 9846 4.2.2: a legacy_version (ch[4..5]) other than 0x0303 aborts
 * with protocol_version (alert 70). The 0x0303 control still negotiates
 * TLS 1.3 from supported_versions (RFC 9846 4.3.1): the ServerHello carries
 * legacy_version 0x0303 and selected_version 0x0304. */
static void test_sdrv_ch_legacy_version_not_0303_rejected(void) {
  static const u16 vers[] = {0x0300, 0x0301, 0x0302, 0x0304, 0xffff};
  sdrv             s;
  u8               ch[600], sh[256], fl[2048];
  usz              n;
  wired_span       sv;
  for (usz i = 0; i < sizeof vers / sizeof *vers; i++) {
    n = sdrv_test_ch_setup(&s, ch, sizeof ch);
    be_put_be16(ch + 4, vers[i]);
    CHECK(sdrv_test_ch_error(&s, ch, n) == err_crypto(70));
  }
  n = sdrv_test_ch_setup(&s, ch, sizeof ch);
  CHECK(ch[4] == 0x03 && ch[5] == 0x03);
  sdrv_test_flight_of(&s, ch, n, sh, fl);
  CHECK(sh[4] == 0x03 && sh[5] == 0x03);
  sv = sdrv_test_ext_data(sdrv_test_sh_exts(sh), 0x002b);
  CHECK(sv.n == 2 && sv.p[0] == 0x03 && sv.p[1] == 0x04);
}

/* RFC 9846 4.2.2: legacy_session_id<0..32>. A ClientHello with a
 * 33-byte one, every length around it consistent (length byte at ch[38],
 * the bytes spliced in after it, handshake length patched), is
 * decode_error; the same splice of 32 bytes passes that gate and meets only
 * the QUIC rule (RFC 9001 8.4: PROTOCOL_VIOLATION), so the 33-byte refusal is
 * the length bound itself. */
static void test_sdrv_ch_session_id_overlong_rejected(void) {
  for (usz len = 32; len <= 33; len++) {
    sdrv s;
    u8   ch[600], ch2[700];
    usz  n = sdrv_test_ch_setup(&s, ch, sizeof ch);
    bytes_memcpy(ch2, ch, 39);
    for (usz i = 0; i < len; i++) {
      ch2[39 + i] = 0x5a;
    }
    bytes_memcpy(ch2 + 39 + len, ch + 39, n - 39);
    ch2[38] = (u8)len;
    hs_finish(ch2, n + len);
    CHECK(
        sdrv_test_ch_error(&s, ch2, n + len) ==
        (len == 32 ? ERR_PROTOCOL_VIOLATION : err_crypto(50)));
  }
}

/* The ClientHello's extension block (after its 2-byte length field). */
static wired_span sdrv_test_ch_exts(const u8* ch) {
  return wired_span_of(
      ch + SDRV_TEST_EXTS_LEN_OFF + 2,
      (usz)ch[SDRV_TEST_EXTS_LEN_OFF] << 8 | ch[SDRV_TEST_EXTS_LEN_OFF + 1]);
}

/* Every extension in got is one offered carries, or extra; the walk ends
 * exactly at got's end. *count is the number of extensions in got. */
static int sdrv_test_exts_within(
    wired_span got, wired_span offered, unsigned extra, usz* count) {
  usz off = 0;
  *count  = 0;
  while (off + 4 <= got.n) {
    unsigned t = (unsigned)got.p[off] << 8 | got.p[off + 1];
    if (t != extra && !sdrv_test_exts_have(offered.p, offered.n, t)) {
      return 0;
    }
    off += 4 + ((usz)got.p[off + 2] << 8 | got.p[off + 3]);
    (*count)++;
  }
  return off == got.n;
}

/* EncryptedExtensions' extension block within the flight. */
static wired_span sdrv_test_ee_exts(const u8* fl, usz len) {
  wired_span ee = sdrv_test_flight_msg(fl, len, HS_ENCRYPTED_EXT);
  CHECK(ee.n >= 2);
  return wired_span_of(ee.p + 2, (usz)ee.p[0] << 8 | ee.p[1]);
}

/* RFC 9846 4.2.3 / 4.3: a full handshake's
 * ServerHello carries exactly supported_versions and key_share, and every
 * EncryptedExtensions extension answers one the ClientHello offered --
 * including the conditional server_name echo, sent here because the
 * ClientHello names "localhost", the self-signed certificate's SAN. */
static void test_sdrv_full_handshake_ext_sets(void) {
  static const u8 host[] = "localhost";
  sdrv            s;
  u8              cli_pub[32], rnd[32], ch[600], sh[256], fl[2048];
  usz             n, fl_len, cnt;
  wired_span      she;
  sdrv_dgram_test_setup(&s, cli_pub, rnd);
  n = tls_client_hello(
      &(clienthello_in){
          rnd, cli_pub, wired_span_of(host, sizeof host - 1),
          wired_span_of(0, 0)},
      &(wired_obuf){ch, sizeof ch, 0});
  CHECK(n != 0);
  fl_len = sdrv_test_flight_of(&s, ch, n, sh, fl);
  she    = sdrv_test_sh_exts(sh);
  CHECK(sdrv_test_exts_within(she, sdrv_test_ch_exts(ch), 0x10000, &cnt));
  CHECK(cnt == 2);
  CHECK(sdrv_test_exts_have(she.p, she.n, 0x002b)); /* supported_versions */
  CHECK(sdrv_test_exts_have(she.p, she.n, 0x0033)); /* key_share */
  CHECK(sdrv_test_ext_data(sdrv_test_ee_exts(fl, fl_len), 0x0000).p != 0);
  CHECK(sdrv_test_exts_within(
      sdrv_test_ee_exts(fl, fl_len), sdrv_test_ch_exts(ch), 0x10000, &cnt));
}

/* RFC 9846 4.2.3 / 4.3 / 4.3.11 / 4.5:
 * an accepted PSK + 0-RTT offer. The ServerHello carries exactly
 * supported_versions, key_share and pre_shared_key, whose
 * extension_data is selected_identity 0 (the one identity offered, 2 bytes
 * 00 00); EncryptedExtensions answers only offered extensions (early_data
 * among them); the flight is EncryptedExtensions then Finished, with no
 * Certificate or CertificateVerify. */
static void test_sdrv_psk_handshake_ext_sets(void) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800], sh[256], fl[2048], types[8];
  usz              n, off, fl_len, cnt;
  wired_span       she, psk, ee;
  sdrv_psk_fixture_init(&f);
  n = sdrv_test_0rtt_ch(&f, ch2, sizeof ch2, &off);
  CHECK(n != 0);
  sdrv_test_psk_init_srv(&s, &f);
  sdrv_set_early_data(&s, 1);
  fl_len = sdrv_test_flight_of(&s, ch2, n, sh, fl);
  CHECK(s.psk_accepted == 1 && s.early_data_accepted == 1);
  she = sdrv_test_sh_exts(sh);
  CHECK(sdrv_test_exts_within(she, sdrv_test_ch_exts(ch2), 0x10000, &cnt));
  CHECK(cnt == 3);
  CHECK(sdrv_test_exts_have(she.p, she.n, 0x002b));
  CHECK(sdrv_test_exts_have(she.p, she.n, 0x0033));
  psk = sdrv_test_ext_data(she, 0x0029);
  CHECK(psk.n == 2 && psk.p[0] == 0 && psk.p[1] == 0);
  ee = sdrv_test_ee_exts(fl, fl_len);
  CHECK(sdrv_test_ext_data(ee, 0x002a).p != 0);
  CHECK(sdrv_test_exts_within(ee, sdrv_test_ch_exts(ch2), 0x10000, &cnt));
  CHECK(sdrv_test_flight_types(fl, fl_len, types, 8) == 2);
  CHECK(types[0] == HS_ENCRYPTED_EXT && types[1] == HS_FINISHED);
}

/* RFC 9846 4.2.4 / 4.3: the HelloRetryRequest for a
 * ClientHello whose only share is relabelled secp256r1 (no usable share,
 * x25519 still in supported_groups) carries only extensions the ClientHello
 * offered, plus the cookie (0x002c) 4.2.4 allows. */
static void test_sdrv_hrr_ext_set(void) {
  sdrv       s;
  u8         ch[600], hrr[256];
  wired_obuf hob = obuf_of(hrr, sizeof hrr);
  usz        n   = sdrv_test_ch_setup(&s, ch, sizeof ch), cnt;
  wired_span he;
  be_put_be16(ch + SDRV_TEST_KEYSHARE_TYPE_OFF + 6, GROUP_SECP256R1);
  CHECK(sdrv_test_ch_error(&s, ch, n) == 0);
  CHECK(sdrv_hrr_pending(&s) == 1);
  CHECK(sdrv_build_hrr(&s, &hob) == 1);
  he = sdrv_test_sh_exts(hrr);
  CHECK(sdrv_test_exts_have(he.p, he.n, 0x002c));
  CHECK(sdrv_test_exts_within(he, sdrv_test_ch_exts(ch), 0x002c, &cnt));
  CHECK(cnt == 3); /* supported_versions, key_share, cookie */
}

/* RFC 9846 4.5.1: Certificate = empty request context,
 * certificate_list<3> of {cert_data<3>, extensions<2>} entries. With a
 * ClientHello that offered no status_request or signed_certificate_timestamp,
 * every entry's extensions block is empty, and the entries fill the list
 * exactly. */
static void test_sdrv_cert_entry_exts_empty(void) {
  sdrv       s;
  u8         ch[600], sh[256], fl[2048];
  usz        n = sdrv_test_ch_setup(&s, ch, sizeof ch), off = 4, entries = 0;
  usz        fl_len = sdrv_test_flight_of(&s, ch, n, sh, fl);
  wired_span cm     = sdrv_test_flight_msg(fl, fl_len, 11); /* Certificate */
  CHECK(cm.n >= 4 && cm.p[0] == 0);
  CHECK(4 + ((usz)cm.p[1] << 16 | (usz)cm.p[2] << 8 | cm.p[3]) == cm.n);
  while (off + 3 <= cm.n) {
    off += 3 + ((usz)cm.p[off] << 16 | (usz)cm.p[off + 1] << 8 | cm.p[off + 2]);
    CHECK(off + 2 <= cm.n);
    CHECK(cm.p[off] == 0 && cm.p[off + 1] == 0);
    off += 2;
    entries++;
  }
  CHECK(off == cm.n && entries >= 1);
}

/* A fresh 0-RTT offer of f's ticket (sealed under TLS_AES_128_GCM_SHA256)
 * from a ClientHello whose only cipher suite is suite. Returns
 * psk_accepted; *early is early_data_accepted. */
static int sdrv_test_0rtt_suite(u16 suite, int* early) {
  sdrv_psk_fixture f;
  sdrv             s;
  u8               ch2[800];
  usz              n, off;
  sdrv_psk_fixture_init(&f);
  sdrv_test_set_suite(f.ch, suite);
  n = sdrv_test_0rtt_ch(&f, ch2, sizeof ch2, &off);
  CHECK(n != 0);
  sdrv_test_psk_init_srv(&s, &f);
  sdrv_set_early_data(&s, 1);
  CHECK(sdrv_test_ch_error(&s, ch2, n) == 0);
  *early = s.early_data_accepted;
  return s.psk_accepted;
}

/* pre_shared_key with two identities (2 + TICKET_SEALED_LEN + 4 bytes each:
 * length, ticket, age 0) and two all-zero 32-byte binders (1 + 32 each); f's
 * real ticket sits at index real_at, the other is junk. Returns its length. */
static usz sdrv_test_psk_two_ids(
    const sdrv_psk_fixture* f, int real_at, u8* out) {
  usz id = 2 + TICKET_SEALED_LEN + 4, p = 6;
  be_put_be16(out, 0x0029);
  be_put_be16(out + 2, (u16)(2 + 2 * id + 2 + 2 * 33));
  be_put_be16(out + 4, (u16)(2 * id));
  for (int i = 0; i < 2; i++, p += id) {
    be_put_be16(out + p, TICKET_SEALED_LEN);
    for (usz j = 0; j < TICKET_SEALED_LEN; j++) {
      out[p + 2 + j] = i == real_at ? f->sealed[j] : (u8)(0xee ^ j);
    }
    be_put_be32(out + p + 2 + TICKET_SEALED_LEN, 0);
  }
  be_put_be16(out + p, 2 * 33);
  p += 2;
  for (int i = 0; i < 2; i++, p += 33) {
    out[p] = 32;
    bytes_memset(out + p + 1, 0, 32);
  }
  return p;
}

/* f's ClientHello + early_data + psk_key_exchange_modes + a two-identity
 * pre_shared_key with the real ticket at real_at, into a fresh server with
 * 0-RTT enabled; returns the recorded error (0: accepted). */
static u64 sdrv_test_two_ids_0rtt(int real_at, sdrv* s) {
  static const u8  ed[4] = {0x00, 0x2a, 0x00, 0x00};
  sdrv_psk_fixture f;
  u8               ch2[1200], psk[600], modes[8];
  usz              n, modes_len;
  sdrv_psk_fixture_init(&f);
  bytes_memcpy(ch2, f.ch, f.ch_len);
  n = sdrv_test_append_raw_ext(ch2, f.ch_len, ed, sizeof ed);
  CHECK(tlsext_psk_modes(modes, sizeof modes, &modes_len));
  n = sdrv_test_append_raw_ext(ch2, n, modes, modes_len);
  n = sdrv_test_append_raw_ext(
      ch2, n, psk, sdrv_test_psk_two_ids(&f, real_at, psk));
  sdrv_test_psk_init_srv(s, &f);
  sdrv_set_early_data(s, 1);
  return sdrv_test_ch_error(s, ch2, n);
}

/* RFC 9846 4.3.10 / 4.3.11: 0-RTT needs the ticket's
 * exact cipher suite and the first (only) identity. An AES-128-GCM ticket
 * offered under TLS_CHACHA20_POLY1305_SHA256 alone (same SHA-256 hash, so
 * the PSK itself resumes) gets no 0-RTT; under its own suite it does. With
 * two identities -- the real ticket first or second, the binders all zero
 * -- no PSK is selected and so no binder is checked (no decrypt_error):
 * neither PSK nor 0-RTT is accepted. */
static void test_sdrv_0rtt_needs_exact_suite_and_first_psk(void) {
  int  early = -1;
  sdrv s;
  CHECK(sdrv_test_0rtt_suite(TLS_CHACHA20_POLY1305_SHA256, &early) == 1);
  CHECK(early == 0);
  CHECK(sdrv_test_0rtt_suite(TLS_AES_128_GCM_SHA256, &early) == 1);
  CHECK(early == 1);
  for (int at = 0; at < 2; at++) {
    CHECK(sdrv_test_two_ids_0rtt(at, &s) == 0);
    CHECK(s.psk_accepted == 0 && s.early_data_accepted == 0);
  }
}

/* RFC 9846 4.7.1 / RFC 6066 3: a resumption still reports the server_name
 * check to the application -- a "localhost" ticket resumed under
 * "LocalHost" reports MATCH and the digest a re-issued ticket is sealed with
 * (respond_ticket.c). The digest is of the lowercased name, so it does not
 * tell the ticket's name from the ClientHello's. */
static void test_sdrv_resumption_reports_sni_match(void) {
  wired_span lh    = wired_span_of((const u8*)"localhost", 9);
  wired_span lh_uc = wired_span_of((const u8*)"LocalHost", 9);
  u8         want[SALPN_SNI_DIGEST];
  int        ee = -1;
  sdrv       s;
  CHECK(sdrv_test_psk_sni(lh, lh_uc, &ee, &s) == 1);
  CHECK(sdrv_sni_outcome(&s) == SALPN_SNI_MATCH);
  salpn_sni_digest(lh_uc, want);
  CHECK(ct_diffn(s.sni_digest, want, SALPN_SNI_DIGEST) == 0);
}

/* FIPS 186-5 6.4.1: a signing key outside [1, n-1] (d = n) builds no
 * self-signed certificate: re-initialising a driver that held one (in-range
 * key, control) drops cert_count to 0, so the flight fails closed. */
static void test_sdrv_bad_sign_priv_no_cert(void) {
  u8          srv_priv[32], srv_pub[32], cert_priv[32], n[32];
  static sdrv s;
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_priv[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  p256_fp_to_be(n, p256_n);
  {
    sdrv_init_in din = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(&s, &din);
  }
  CHECK(s.cert_count == 1);
  {
    sdrv_init_in din = {srv_priv, srv_pub, n, 0, 0, 0, 0, 0};
    sdrv_init(&s, &din); /* same s: the earlier certificate must not linger */
  }
  CHECK(s.cert_count == 0);
}

void test_sdrv(void) {
  /* the 0-RTT tests below run as a server started long ago (RFC 9846 8.2
   * start-up refusal is test_sdrv_0rtt_refused_during_startup's) */
  sdrv_zerortt_set_started(1);
  test_sdrv_bad_sign_priv_no_cert();
  test_sdrv_ch_accessors_reject_malformed();
  test_sdrv_ch_negotiate_odd_suites();
  test_sdrv_recv_client_hello_bad_length();
  test_sdrv_ch_no_alpn_no_tp();
  test_sdrv_unparsable_chain();
  test_sdrv_flight_small_buffers();
  test_sdrv_set_retry_scid();
  test_sdrv_psk_ext_too_short();
  test_sdrv_keyshare_walk_rejects_overclaimed_exts_len();
  test_sdrv_tp_walk_rejects_overclaimed_exts_len();
  test_sdrv_keyshare_walk_rejects_overclaimed_ext_payload_len();
  test_sdrv_keyshare_walk_accepts_exact_exts_len();
  test_sdrv_recv_client_hello_stores_peer_max_datagram_frame_size();
  test_sdrv_recv_client_hello_no_max_datagram_param_stays_zero();
  test_sdrv_recv_client_hello_no_tp_ext_stays_zero();
  test_sdrv_recv_client_hello_stores_peer_ack_delay_params();
  test_sdrv_recv_client_hello_tp_ext_present_ok();
  test_sdrv_recv_client_hello_missing_tp_ext_rejected();
  test_sdrv_recv_client_hello_dup_tp_rejected();
  test_sdrv_recv_client_hello_version_information_ok();
  test_sdrv_recv_client_hello_version_information_malformed_rejected();
  test_sdrv_recv_client_hello_version_information_invalid_entries();
  test_sdrv_recv_client_hello_chosen_mismatch_vn_error();
  test_sdrv_recv_client_hello_grease_quic_bit();
  test_sdrv_recv_client_hello_reset_stream_at();
  test_sdrv_recv_client_hello_no_supported_versions_rejected();
  test_sdrv_recv_client_hello_non_tls13_version_rejected();
  test_sdrv_recv_client_hello_no_sig_algs_rejected();
  test_sdrv_recv_client_hello_no_supported_groups_rejected();
  test_sdrv_recv_client_hello_scheme_not_offered_rejected();
  test_sdrv_recv_client_hello_dup_ext_rejected();
  test_sdrv_recv_client_hello_oid_filters_rejected();
  test_sdrv_recv_client_hello_stores_peer_initial_max_data();
  test_sdrv_recv_client_hello_no_initial_max_data_stays_zero();
  test_sdrv_recv_client_hello_stores_peer_initial_max_stream_data_bidi_local();
  test_sdrv_recv_client_hello_no_initial_max_stream_data_bidi_local_stays_zero();
  test_sdrv_recv_client_hello_stores_peer_initial_max_stream_data_bidi_remote();
  test_sdrv_recv_client_hello_stores_peer_initial_max_stream_data_uni();
  test_sdrv_recv_client_hello_no_server_initiated_stream_credit_stays_zero();
  test_sdrv_session_id_echo();
  test_sdrv_nonempty_session_id_rejected();
  test_sdrv_external_chain();
  test_sdrv_external_chain_wrong_key();
  test_sdrv_chain_overflow();
  test_sdrv_flight_nine_cert_chain();
  test_sdrv_suite_aes_only();
  test_sdrv_suite_chacha_only();
  test_sdrv_suite_prefers_aes();
  test_sdrv_suite_no_overlap_fails();
  test_sdrv_suite_malformed_vec();
  test_sdrv_suite_vec_overruns_body();
  test_sdrv_retry_advertises_true_odcid_not_key_derivation_dcid();
  test_sdrv_psk_absent_leaves_full_handshake_unchanged();
  test_sdrv_psk_fixture_pinned();
  test_sdrv_psk_hash_mismatch_falls_back();
  test_sdrv_psk_sha384_ticket_accepted();
  test_sdrv_psk_expired_ticket_falls_back();
  test_sdrv_psk_future_ticket_falls_back();
  test_sdrv_psk_valid_ticket_and_binder_accepted();
  test_sdrv_psk_without_modes_rejected();
  test_sdrv_psk_ke_only_falls_back_full_handshake();
  test_sdrv_psk_ke_and_dhe_ke_still_resumes();
  test_sdrv_psk_without_sig_algs_resumes();
  test_sdrv_psk_rejected_without_sig_algs_missing_extension();
  test_sdrv_psk_key_share_without_groups_rejected();
  test_sdrv_psk_ke_only_no_groups_no_share_handshake_failure();
  test_sdrv_psk_ke_only_fallback_rejects_early_data();
  test_sdrv_psk_ke_only_without_sig_algs_rejected();
  test_sdrv_psk_no_ticket_key_without_sig_algs_rejected();
  test_sdrv_cauth_psk_without_sig_algs_rejected();
  test_sdrv_psk_bad_binder_without_sig_algs_decrypt_error();
  test_sdrv_psk_hrr_without_sig_algs_resumes();
  test_sdrv_psk_hrr_declined_without_sig_algs_rejected();
  test_sdrv_psk_not_last_rejected();
  test_sdrv_psk_unknown_identity_falls_back();
  test_sdrv_psk_previous_ticket_key_opens();
  test_sdrv_psk_srvboot_seed_resumes();
  test_sdrv_srvboot_client_auth();
  test_sdrv_psk_binder_mismatch_aborts();
  test_sdrv_psk_tampered_transcript_aborts();
  test_sdrv_early_data_accepted_derives_keys();
  test_sdrv_cauth_ignores_psk();
  test_sdrv_psk_without_early_data_no_0rtt();
  test_sdrv_no_ticket_key_disables_0rtt();
  test_sdrv_early_data_replay_rejected();
  test_sdrv_0rtt_refused_during_startup();
  test_sdrv_psk_binder_after_hrr_accepted();
  test_sdrv_psk_binder_after_hrr_needs_transcript();
  test_sdrv_no_early_data_after_hrr();
  test_sdrv_0rtt_needs_app_opt_in();
  test_sdrv_ch_compression_not_null_rejected();
  test_sdrv_ch_malformed_is_decode_error();
  test_sdrv_ch_bad_ext_body_is_decode_error();
  test_sdrv_ch_wrong_type_is_unexpected_message();
  test_sdrv_psk_no_binder_aborts();
  test_sdrv_psk_two_identities_falls_back();
  test_sdrv_ch_sig_algs_cert();
  test_sdrv_ch_versions_unknown_ignored();
  test_sdrv_ch_groups_without_key_share_rejected();
  test_sdrv_ch_share_outside_groups_rejected();
  test_sdrv_ch_group_preference_hrr();
  test_sdrv_ch_group_preference_x25519_first();
  test_sdrv_ch_invalid_share_illegal_parameter();
  test_sdrv_ch_wrong_length_share_illegal_parameter();
  test_sdrv_ch_unlisted_usable_share_rejected();
  test_sdrv_ch_both_shares_first_group_taken();
  test_sdrv_ch_x25519_wrong_length_share();
  test_sdrv_ch_dup_group_rejected();
  test_sdrv_raw_alpn_selected();
  test_sdrv_no_alpn_match_is_0x178();
  test_sdrv_0rtt_alpn_gate();
  test_sdrv_resumption_alpn_from_new_ch();
  test_sdrv_ee_alpn_fixed_for_connection();
  test_sdrv_ticket_version_bound();
  test_sdrv_0rtt_limits_not_reduced();
  test_sdrv_0rtt_datagram_not_shrunk();
  test_sdrv_psk_bound_to_sni();
  test_sdrv_signature_algorithms_cert();
  test_sdrv_ch_alpn_trailing_is_decode_error();
  test_sdrv_ch_early_data_nonempty_is_decode_error();
  test_sdrv_sni_absent();
  test_sdrv_sni_match();
  test_sdrv_sni_mismatch();
  test_sdrv_enforce_sni_mismatch_rejects();
  test_sdrv_enforce_sni_match_ok();
  test_sdrv_enforce_sni_absent_ok();

  u8              cli_priv[32], cli_pub[32], srv_priv[32], srv_pub[32];
  u8              cert_priv[32];
  u8              ch[512], sh[256], flight[2048];
  u8              srv_random[32], shared_cli[32], hs[32], s_traffic[32], th[32];
  u8              sh_pub[32];
  serverhello_out shout;
  usz             ch_len, sh_len, hs_len, p = 0;
  const u8 *      ee, *cm, *cv, *fin, *srv_hs_secret;
  usz             eel, cml, cvl, finl;
  u16             cv_scheme;
  wired_span      cv_sig;
  sdrv            s;

  for (usz i = 0; i < 32; i++) {
    cli_priv[i]   = (u8)(i + 1);
    srv_priv[i]   = (u8)(0x40 + i);
    cert_priv[i]  = (u8)(0x80 + i);
    srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, cli_priv);
  wired_x25519_base(srv_pub, srv_priv);

  /* client: emit a ClientHello carrying its x25519 key_share. */
  ch_len = tls_client_hello(
      &(clienthello_in){
          srv_random, cli_pub, wired_span_of(0, 0), wired_span_of(0, 0)},
      &(wired_obuf){ch, sizeof(ch), 0});
  CHECK(ch_len != 0);

  /* server: drive the flight (the driver builds its own P-256 cert). */
  {
    sdrv_init_in din = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
    sdrv_init(&s, &din);
  }
  CHECK(sdrv_recv_client_hello(&s, ch, ch_len));
  {
    wired_obuf      sh_ob = obuf_of(sh, sizeof(sh));
    wired_obuf      fl_ob = obuf_of(flight, sizeof(flight));
    sdrv_flight_out fo    = {&sh_ob, &fl_ob};
    CHECK(sdrv_build_server_flight(&s, srv_random, &fo));
    sh_len = sh_ob.len;
    hs_len = fl_ob.len;
  }

  /* client: parse ServerHello and reach the same ECDHE shared secret. */
  CHECK(tls_parse_server_hello(wired_span_of(sh, sh_len), sh_pub, &shout));
  CHECK(shout.cipher == 0x1301);
  CHECK(shout.version == 0x0304);
  wired_x25519(shared_cli, cli_priv, sh_pub);

  /* both derive the same handshake secret from the shared ECDHE. */
  tls_handshake_secret(shared_cli, hs);
  CHECK(sdrv_handshake_secret(&s, &srv_hs_secret));
  for (usz i = 0; i < 32; i++) {
    CHECK(hs[i] == srv_hs_secret[i]);
  }

  /* split the flight into its four messages. */
  CHECK(next_hs(flight, hs_len, &p, &ee, &eel));
  CHECK(next_hs(flight, hs_len, &p, &cm, &cml));
  CHECK(next_hs(flight, hs_len, &p, &cv, &cvl));
  CHECK(next_hs(flight, hs_len, &p, &fin, &finl));
  CHECK(ee[0] == 0x08 && cm[0] == 0x0b && cv[0] == 0x0f && fin[0] == 0x14);

  /* RFC 5480 / RFC 5280 4.1.2.7: the end-entity certificate the server put on
   * the wire is structurally an ECDSA P-256 cert (id-ecPublicKey SPKI carrying
   * an uncompressed secp256r1 point), not Ed25519. This is what BoringSSL
   * (curl/quiche) requires; prove it from the Certificate message bytes. */
  {
    x509           crt;
    tls_cert_entry ee_cert;
    wired_span     ctx;
    wired_span     alg_oid, spki_key;
    u8             px[32], py[32];
    CHECK(tls_cert_parse(wired_span_of(cm + 4, cml - 4), &ctx, &ee_cert));
    CHECK(x509_parse(wired_span_of(ee_cert.cert_data, ee_cert.cert_len), &crt));
    CHECK(x509_public_key(crt.tbs, &alg_oid, &spki_key));
    CHECK(x509_is_ec(alg_oid) == 1);
    CHECK(x509_ec_pubkey(spki_key, px, py) == 1);
  }

  /* CertificateVerify verifies against the server's self-built P-256
   * certificate over the transcript through Certificate. */
  {
    transcript tr;
    transcript_init(&tr);
    transcript_add(&tr, ch, ch_len);
    transcript_add(&tr, sh, sh_len);
    transcript_add(&tr, ee, eel);
    transcript_add(&tr, cm, cml);
    transcript_hash(&tr, th);
  }
  CHECK(tls_certverify_parse(
      wired_span_of(cv + 4, cvl - 4), &cv_scheme, &cv_sig));
  CHECK(cv_scheme == 0x0403);
  {
    certverify_in cvin;
    cvin.scheme          = 0x0403;
    cvin.cert            = s.certs[0];
    cvin.sig             = cv_sig;
    cvin.transcript_hash = th;
    CHECK(tls_verify_cert_signature(&cvin));
  }

  /* RFC 9000 7.3: the EncryptedExtensions transport parameters carry the real
   * ODCID (client first Initial DCID) and ISCID (server SCID), not empty cids.
   * EE = header(4) + ext_list_len(2) + ALPN(9), then the 0x39 ext. */
  {
    static const u8 client_dcid[] = {0x83, 0x94, 0xc8, 0xf0,
                                     0x3e, 0x51, 0x57, 0x08};
    static const u8 server_scid[] = {0x11, 0x22, 0x33, 0x44, 0x55};
    u8              ch2[512], sh2[256], flight2[2048];
    usz             hs2_len, q = 0;
    const u8*       ee2;
    usz             ee2l;
    wired_span      tp, cid;
    stp_out         cido = {0, &cid};
    sdrv            s2;

    {
      sdrv_init_in din = {srv_priv, srv_pub, cert_priv, 0, 0, 0, 0, 0};
      sdrv_init(&s2, &din);
    }
    CHECK(sdrv_set_cids(
        &s2, wired_span_of(client_dcid, sizeof(client_dcid)),
        wired_span_of(server_scid, sizeof(server_scid))));
    /* Opting in to DATAGRAM support (RFC 9221 3) makes the real server
     * flight advertise a non-zero max_datagram_frame_size, not just the
     * isolated codec. */
    s2.limits.max_datagram_frame_size = 65535;
    ch_len                            = tls_client_hello(
        &(clienthello_in){
            srv_random, cli_pub, wired_span_of(0, 0), wired_span_of(0, 0)},
        &(wired_obuf){ch2, sizeof(ch2), 0});
    CHECK(sdrv_recv_client_hello(&s2, ch2, ch_len));
    {
      wired_obuf      sh_ob = obuf_of(sh2, sizeof(sh2));
      wired_obuf      fl_ob = obuf_of(flight2, sizeof(flight2));
      sdrv_flight_out fo    = {&sh_ob, &fl_ob};
      CHECK(sdrv_build_server_flight(&s2, srv_random, &fo));
      hs2_len = fl_ob.len;
    }
    CHECK(next_hs(flight2, hs2_len, &q, &ee2, &ee2l));
    CHECK(tpext_decode(wired_span_of(ee2 + 15, ee2l - 15), &tp) != 0);

    CHECK(stp_parse(tp, TP_ORIGINAL_DESTINATION_CONNECTION_ID, &cido) == 1);
    CHECK(
        cid.n == sizeof(client_dcid) &&
        tparam_cid_match(cid, wired_span_of(client_dcid, sizeof(client_dcid))));
    CHECK(stp_parse(tp, TP_INITIAL_SOURCE_CONNECTION_ID, &cido) == 1);
    CHECK(
        cid.n == sizeof(server_scid) &&
        tparam_cid_match(cid, wired_span_of(server_scid, sizeof(server_scid))));

    /* The real flight's transport parameters carry the opted-in
     * max_datagram_frame_size (0x20), not zero/absent. */
    {
      u64     dgram_size = 0;
      stp_out dgo        = {&dgram_size, 0};
      CHECK(stp_parse(tp, TP_MAX_DATAGRAM_FRAME_SIZE, &dgo) == 1);
      CHECK(dgram_size == 65535);
    }
  }

  /* Finished verifies under the server handshake traffic secret (derived
   * over the transcript through ServerHello) at the transcript hash through
   * CertificateVerify. */
  {
    transcript tr;
    u8         fin_th[32];
    transcript_init(&tr);
    transcript_add(&tr, ch, ch_len);
    transcript_add(&tr, sh, sh_len);
    transcript_hash(&tr, fin_th); /* through ServerHello */
    hkdf_label shl = {"s hs traffic", 12, {fin_th, 32}};
    hkdf_expand_label(hs, &shl, wired_mspan_of(s_traffic, 32));
    transcript_add(&tr, ee, eel);
    transcript_add(&tr, cm, cml);
    transcript_add(&tr, cv, cvl);
    transcript_hash(&tr, fin_th); /* through CertificateVerify */
    CHECK(tls_finished_check(s_traffic, fin_th, fin + 4));
  }
  test_sdrv_bad_binder_not_recorded_in_seen();
  test_sdrv_ch_no_common_group_handshake_failure();
  test_sdrv_ch_legacy_version_not_0303_rejected();
  test_sdrv_ch_session_id_overlong_rejected();
  test_sdrv_full_handshake_ext_sets();
  test_sdrv_psk_handshake_ext_sets();
  test_sdrv_hrr_ext_set();
  test_sdrv_cert_entry_exts_empty();
  test_sdrv_0rtt_needs_exact_suite_and_first_psk();
  test_sdrv_resumption_reports_sni_match();
  test_sdrv_pref_addr_tp();
  test_sdrv_ee_tp_no_duplicates();
  test_sdrv_zerortt_shared_across_fork();
}
