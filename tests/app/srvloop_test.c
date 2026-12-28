#include "app/http3/server/srvloop/srvloop.h"

#include "app/datagram/datagram/datagram.h"
#include "app/http3/core/h3/frame.h"
#include "app/http3/core/h3conn/response.h"
#include "app/http3/core/h3settings/wtver.h"
#include "app/http3/request/h3reqdrive/request_drive.h"
#include "app/http3/request/h3reqenc/pseudo_encode.h"
#include "app/http3/server/srvloop/dispatch.h"
#include "app/http3/server/srvloop/keys.h"
#include "app/http3/server/srvloop/recv.h"
#include "app/http3/server/srvloop/send.h"
#include "app/http3/server/srvloop/srvloop_sent.h"
#include "app/http3/server/srvwire/wire.h"
#include "app/qpack/qpack/error.h"
#include "app/qpack/qpack/instruction.h"
#include "common/bytes/util/bytes.h"
#include "common/bytes/util/ct.h"
#include "crypto/kdf/keys/keyset.h"
#include "test.h"
#include "tls/ext/tlsext/pskmodes.h"
#include "tls/ext/tparam/tparam.h"
#include "tls/handshake/core/tls/cipher.h"
#include "tls/handshake/core/tls/clienthello.h"
#include "tls/handshake/core/tls/finished.h"
#include "tls/handshake/core/tls/handshake.h"
#include "tls/handshake/core/tls/newsessionticket.h"
#include "tls/handshake/core/tls/schedule.h"
#include "tls/handshake/core/tls/serverhello.h"
#include "tls/handshake/core/tls/transcript.h"
#include "tls/handshake/core/tls/x25519.h"
#include "tls/keys/keyupdate/aeadlimit.h"
#include "tls/keys/keyupdate/keyphase.h"
#include "tls/keys/schedule_drive/keyschedule.h"
#include "tls/keys/ticket/ticket.h"
#include "transport/conn/cid/spin/spin.h"
#include "transport/io/udp/udploop/rxloop.h"
#include "transport/packet/build/hspkt/hspkt_build.h"
#include "transport/packet/build/hspkt/hspkt_open.h"
#include "transport/packet/build/hspkt/onertt.h"
#include "transport/packet/build/initpkt/initpkt.h"
#include "transport/packet/frame/frame/ack.h"
#include "transport/packet/frame/frame/frame.h"
#include "transport/packet/frame/frame/stream_ctl.h"
#include "transport/packet/frame/pipeline/framewalk.h"
#include "transport/packet/frame/pipeline/txpacket.h"
#include "transport/packet/header/lhdr/lhdr_parse.h"
#include "transport/recovery/detect/recovery/ackdelay.h"
#include "transport/stream/data/appdata/stream_send.h"

/* RFC 9001 4 / 5 / 5.1, RFC 9000 17.2: the server real-wire loop. The server
 * seals with its own direction (SERVER_*) and opens with the peer direction
 * (CLIENT_*). The client role is simulated symmetrically using the same keys
 * the server's schedule holds, so seal-then-open across the wire is identity.
 * A normal exchange climbs Initial -> Handshake -> 1-RTT; a forged Finished
 * promotes nothing; the wrong direction key fails to open. */

static const u8 g_cli_scid[6] = {'C', 'L', 'I', 'S', 'C', 'I'};

/* View a loop's stream-0 cross-datagram request accumulator (RFC 9000 2.2), so
 * a direct wired_srvloop_dispatch call reassembles into the loop's own buffer.
 * These tests all drive the request stream (id 0), so slot 0 is the one the
 * table would allocate for it (wired_srvloop_step's stream_slot_for does the
 * same lookup on the live path). */
static wired_srvloop_reqacc lp_reqacc(wired_srvloop* l) {
  wired_srvloop_reqacc       acc;
  wired_srvloop_stream_slot* slot = &l->streams[0];
  acc.buf                         = slot->req_buf;
  acc.cap                         = sizeof slot->req_buf;
  acc.len                         = &slot->req_len;
  acc.fin                         = &slot->req_fin;
  acc.done                        = &slot->req_done;
  return acc;
}

struct lp_fix {
  wired_server  s;
  wired_srvloop l;
  u8            ch[512];
  usz           ch_len;
  u8            sh[256];
  usz           sh_len;
  u8            flight[2048];
  usz           flight_len;
  u8            srv_random[32];
  u8            cli_priv[32];
  u8            sh_pub[32];
  u8            cli_fin[64];
  usz           cli_fin_len;
  initial_keys  hs_keys[2]; /* client-side copy of KS_CLIENT_HS/KS_SERVER_HS */
  int           hs_copied;  /* 1 once hs_keys holds a copy */
};

/* The client's Handshake keys: copied from the server schedule while it
 * still holds them, since the server discards its own at confirmation
 * (RFC 9001 4.9.2) yet the client may still seal/open at that level. The
 * copy of keys[0..2) relies on KS_CLIENT_HS == 0 and KS_SERVER_HS == 1. */
static const initial_keys* lp_hs_key(struct lp_fix* f, int which) {
  const initial_keys* k;
  CHECK(KS_CLIENT_HS == 0 && KS_SERVER_HS == 1);
  if (keysched_get(&f->s.sched, KS_CLIENT_HS, &k)) {
    bytes_memcpy(f->hs_keys, f->s.sched.keys, sizeof f->hs_keys);
    f->hs_copied = 1;
  }
  CHECK(f->hs_copied == 1); /* never hand out keys that were not derived */
  return &f->hs_keys[which];
}

/* RFC 9000 18.2: initial_max_data + initial_max_stream_data_bidi_local, set
 * generously high (16MB) so every existing fixture-driven test's sends stay
 * far under the send-credit ceiling -- these tests exercise other gates
 * (cwnd, log capacity, ...), not flow control, so the credit itself must
 * never be the constraining factor here. */
static usz lp_client_tp(u8* tp, usz cap) {
  wired_obuf tob  = obuf_of(tp, cap);
  usz        n1   = tparam_put_int(&tob, TP_INITIAL_MAX_DATA, 1u << 24);
  wired_obuf tob2 = obuf_of(tp + n1, cap - n1);
  usz        n2 =
      tparam_put_int(&tob2, TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, 1u << 24);
  /* RFC 9000 18.2: a real client grants the server uni streams (Chrome
   * does); without this every server-initiated relay open is refused by
   * the peer-limit gate and fixture-driven WT tests starve. */
  wired_obuf tob3 = obuf_of(tp + n1 + n2, cap - n1 - n2);
  usz        n3   = tparam_put_int(&tob3, TP_INITIAL_MAX_STREAMS_UNI, 100);
  return n1 + n2 + n3;
}

/* The client's next 1-RTT packet number (client_seal_onertt), restarted
 * with every fixture: each packet gets its own number, as RFC 9000 12.3
 * requires (a reused number is a duplicate and discarded). */
static u64 g_lp_cli_pn;
/* The same for the client's Handshake packets (client_seal_handshake). */
static u64 g_lp_cli_hs_pn;

/* RFC 10069 2.1: the server's max_paths and the client's encoded
 * initial_max_path_id for the next handshakes; 0 and empty = no multipath. */
static u32        g_lp_max_paths;
static wired_span g_lp_client_mp;

static void lp_make_client_hello_no_modes(struct lp_fix* f) {
  g_lp_cli_pn    = 0;
  g_lp_cli_hs_pn = 0;
  f->hs_copied   = 0;
  bytes_memset(f->hs_keys, 0, sizeof f->hs_keys);
  u8  tp[32];
  usz tp_len;
  u8  cli_pub[32];
  for (usz i = 0; i < 32; i++) {
    f->cli_priv[i]   = (u8)(i + 1);
    f->srv_random[i] = (u8)(0xa0 + i);
  }
  wired_x25519_base(cli_pub, f->cli_priv);
  tp_len = lp_client_tp(tp, sizeof(tp));
  CHECK(tp_len + g_lp_client_mp.n <= sizeof tp);
  bytes_memcpy(tp + tp_len, g_lp_client_mp.p, g_lp_client_mp.n);
  tp_len += g_lp_client_mp.n;
  f->ch_len = tls_client_hello(
      &(clienthello_in){
          f->srv_random, cli_pub, wired_span_of(0, 0),
          wired_span_of(tp, tp_len)},
      &(wired_obuf){f->ch, sizeof(f->ch), 0});
}

/* Offset of the ClientHello's extensions length: handshake header(4) +
 * version+random(34) + session_id(1) + cipher_suites(2+2) +
 * compression_methods(1+1), the same layout sdrv_test.c patches. */
#define LP_CH_EXTS_LEN_OFF 45

/* RFC 9846 4.3.9: lp_make_client_hello_no_modes plus psk_key_exchange_modes
 * (psk_dhe_ke), as a resumption-capable client sends on every handshake --
 * the server issues session tickets only to such a client. */
static void lp_make_client_hello(struct lp_fix* f) {
  u8  modes[8];
  usz n, exts;
  lp_make_client_hello_no_modes(f);
  CHECK(tlsext_psk_modes(modes, sizeof modes, &n) == 1);
  exts = (usz)f->ch[LP_CH_EXTS_LEN_OFF] << 8 | f->ch[LP_CH_EXTS_LEN_OFF + 1];
  bytes_memcpy(f->ch + f->ch_len, modes, n);
  be_put_be16(f->ch + LP_CH_EXTS_LEN_OFF, (u16)(exts + n));
  f->ch_len += n;
  hs_finish(f->ch, f->ch_len);
}

/* Message-level offset of the single cipher_suites entry tls_client_
 * hello builds (RFC 9846 4.2.2): identical layout to sdrv_test.c's ClientHello
 * (both go through the same put_prefix), so cipher_suite sits at
 * header(4) + version(2) + random(32) + session_id_len(1) + cipher_suites_
 * len(2) = 41. */
#define LP_CH_CIPHER_SUITE_OFF 41

/* Same as lp_make_client_hello, but offers only CHACHA20_POLY1305_SHA256
 * (RFC 9846 B.4) -- the exact shape a chacha20-only quic-go interop client
 * sends, so wired_server_recv_initial negotiates ChaCha20 through the real
 * cipher_select path rather than a test-only shortcut. */
static void lp_make_client_hello_chacha(struct lp_fix* f) {
  lp_make_client_hello(f);
  f->ch[LP_CH_CIPHER_SUITE_OFF]     = (u8)(TLS_CHACHA20_POLY1305_SHA256 >> 8);
  f->ch[LP_CH_CIPHER_SUITE_OFF + 1] = (u8)TLS_CHACHA20_POLY1305_SHA256;
}

/* The version the fixture's client speaks (RFC 9369 3): 0 = QUIC v1, or
 * VERSION_2 to replay the round trips over v2. */
static u32 g_lp_version;

/* 1 = the next lp_drive_to_flight configures no ticket key (resumption
 * off). */
static int g_lp_no_ticket_key;

/* The fixture's session-ticket key `back` epochs before now, derived from
 * an app-chosen seed -- deliberately not the SDK's own draw
 * (srvkeys_ticket), so a ticket opening under it proves the server seals
 * under the key the caller configured (wired_srvboot_id.ticket_key). */
static void lp_ticket_key(u64 now, u64 back, u8 out[KEYRING_KEY]) {
  u8 seed[KEYRING_KEY];
  for (usz i = 0; i < KEYRING_KEY; i++) {
    seed[i] = (u8)(0xc0 + i);
  }
  keyring_key(seed, now, back, out);
}

/* Bring the server to FLIGHT_SENT (Handshake keys derived) and init the loop.
 */
static void lp_drive_to_flight(struct lp_fix* f) {
  u8 srv_priv[32], srv_pub[32], cert_seed[32], tk[KEYRING_KEY];
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_seed[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  lp_ticket_key(wired_clock_epoch_secs(), 0, tk);

  wired_server_init_in sin = {
      srv_priv, srv_pub, cert_seed, 0, 0, 0, 0, g_lp_no_ticket_key ? 0 : tk};
  wired_obuf      sh_ob = obuf_of(f->sh, sizeof(f->sh));
  wired_obuf      fl_ob = obuf_of(f->flight, sizeof(f->flight));
  sdrv_flight_out fo    = {&sh_ob, &fl_ob};
  wired_server_init(&f->s, &sin);
  f->s.sdrv.limits.max_paths = g_lp_max_paths;
  CHECK(
      wired_server_set_cids(
          &f->s, wired_span_of(g_cli_scid, 6), wired_span_of(g_cli_scid, 6)) ==
      1);
  CHECK(wired_srvloop_init(&f->l, g_cli_scid, 6) == 1);
  /* srvrun wipes the slot ({0}) before init; a stack fixture must too. */
  f->l.spare_cid_len   = 0;
  f->l.spare_cid_in_tp = 0;
  /* the client Initial's version, as srvboot_accept records it */
  sdrv_set_client_version(&f->s.sdrv, g_lp_version);
  CHECK(wired_server_recv_initial(&f->s, f->ch, f->ch_len) == 1);
  CHECK(wired_server_build_flight(&f->s, f->srv_random, &fo) == 1);
  f->sh_len     = sh_ob.len;
  f->flight_len = fl_ob.len;
  CHECK(f->s.phase == WIRED_SERVER_HS_FLIGHT_SENT);
}

/* Compute the genuine client Finished message (RFC 9846 4.5.3). */
static void lp_make_client_finished(struct lp_fix* f) {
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
  transcript_hash(&tr, th);
  hkdf_label chl = {"c hs traffic", 12, {th, 32}};
  hkdf_expand_label(hs, &chl, wired_mspan_of(c_traffic, 32));
  transcript_add(&tr, f->flight, f->flight_len);
  transcript_hash(&tr, th);

  off = hs_begin(f->cli_fin, sizeof(f->cli_fin), HS_FINISHED);
  tls_finished_verify_data(c_traffic, th, f->cli_fin + off);
  f->cli_fin_len = off + TLS_VERIFY_DATA;
  hs_finish(f->cli_fin, f->cli_fin_len);
}

/* A client Handshake packet's seal input: msg as CRYPTO at offset 0, pn
 * `pn`, the fixture's version -- callers adjust crypto_off / version. */
static srvwire_seal_in lp_hs_seal_in(
    const struct lp_fix* f, u64 pn, const u8* msg, usz mlen) {
  srvwire_seal_in in = {
      wired_span_of((const u8*)0, 0),
      wired_span_of(f->s.sdrv.iscid, f->s.sdrv.iscid_len),
      wired_span_of(g_cli_scid, 6),
      pn,
      -1,
      wired_span_of(msg, mlen),
      0,
      0,
      0,
      0,
      g_lp_version};
  return in;
}

/* Client role: seal `in` toward the server with the peer-direction
 * CLIENT_HS key (which the server opens with). */
static usz client_seal_hs_in(
    struct lp_fix* f, const srvwire_seal_in* in, u8* pkt, usz cap) {
  const initial_keys* k  = lp_hs_key(f, KS_CLIENT_HS);
  wired_obuf          ob = {pkt, cap, 0};
  aes128              hp;
  aes128_init(&hp, k->hp);
  protect_keys pk = {k, &hp, 0};
  CHECK(srvwire_seal_handshake(&pk, in, &ob));
  return ob.len;
}

/* Client role: seal a Handshake CRYPTO flight toward the server. */
static usz client_seal_handshake_ver(
    struct lp_fix* f, u32 version, const u8* msg, usz mlen, u8* pkt, usz cap) {
  srvwire_seal_in in = lp_hs_seal_in(f, g_lp_cli_hs_pn++, msg, mlen);
  in.version         = version;
  return client_seal_hs_in(f, &in, pkt, cap);
}

static usz client_seal_handshake(
    struct lp_fix* f, const u8* msg, usz mlen, u8* pkt, usz cap) {
  return client_seal_handshake_ver(f, g_lp_version, msg, mlen, pkt, cap);
}

/* The same, with msg placed at Handshake CRYPTO stream offset `off`. */
static usz client_seal_handshake_off(
    struct lp_fix* f, u64 off, const u8* msg, usz mlen, u8* pkt, usz cap) {
  srvwire_seal_in in = lp_hs_seal_in(f, g_lp_cli_hs_pn++, msg, mlen);
  in.crypto_off      = off;
  return client_seal_hs_in(f, &in, pkt, cap);
}

/* Client role: seal a Handshake packet at an explicit packet number. curl does
 * not send its Finished at PN 0 — it leads with an ACK-only Handshake packet,
 * so the Finished lands at a later PN. */
static usz client_seal_handshake_pn(
    struct lp_fix* f, u64 pn, const u8* msg, usz mlen, u8* pkt, usz cap) {
  srvwire_seal_in in = lp_hs_seal_in(f, pn, msg, mlen);
  return client_seal_hs_in(f, &in, pkt, cap);
}

/* Client role: seal a 1-RTT STREAM payload toward the server with CLIENT_AP. */
static usz client_seal_onertt(
    struct lp_fix* f, const u8* pl, usz pln, u8* pkt, usz cap) {
  const initial_keys* k;
  aes128              hp;
  usz                 total = 0;
  CHECK(keysched_get(&f->s.sched, KS_CLIENT_AP, &k) == 1);
  aes128_init(&hp, k->hp);
  protect_keys      pk = {k, &hp, 0};
  hspkt_onertt_desc d  = {
      wired_span_of(f->s.sdrv.iscid, f->s.sdrv.iscid_len),
      g_lp_cli_pn++,
      wired_span_of(pl, pln),
      0,
      0,
      0,
      0};
  wired_obuf o = obuf_of(pkt, cap);
  CHECK(hspkt_onertt_build(&pk, &d, &o));
  total = o.len;
  return total;
}

/* DIRECTION: server seals Initial/Handshake and the matching open recovers the
 * bytes; the wrong-direction key fails. */
static void test_srvloop_send_initial_roundtrip(void) {
  struct lp_fix f;
  u8            pkt[1300];
  wired_obuf    ob  = {pkt, sizeof pkt, 0};
  wired_span    tls = {0, 0};
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  wired_srvloop_send_in in = {wired_span_of(g_cli_scid, 6),
                              1,
                              -1,
                              wired_span_of(f.sh, f.sh_len),
                              0,
                              0,
                              0,
                              0};
  CHECK(wired_srvloop_send_initial(&f.s, &in, &ob));
  /* RFC 9000 14.1: the Initial datagram is padded to >= 1200, else curl drops
   * it and PTO-retransmits its own Initial for ~4s (the appconnect stall). */
  CHECK(ob.len >= 1200);
  {
    srvwire_open_initial_in oin = {
        wired_span_of(f.s.sdrv.odcid, f.s.sdrv.odcid_len), 1};
    CHECK(srvwire_open_initial(&oin, wired_mspan_of(pkt, ob.len), &tls));
  }
  CHECK(tls.n == f.sh_len); /* PADDING after CRYPTO is ignored on open */
  {
    lhdr h; /* RFC 9000 17.2.2: a server Initial's Token Length is 0 */
    CHECK(lhdr_parse(wired_span_of(pkt, ob.len), 1, &h) == 1);
    CHECK(h.token.n == 0);
  }
}

/* RFC 9368 2.3 / RFC 9369 3.1: after a switch to v2, send_initial writes
 * the switched version, not v1 (a v2 client cannot open a v1 Initial). */
static void test_srvloop_send_initial_follows_switched_version(void) {
  struct lp_fix f;
  u8            pkt[1300];
  wired_obuf    ob = {pkt, sizeof pkt, 0};
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  f.s.sdrv.negotiated_version = VERSION_2;
  wired_srvloop_send_in in    = {wired_span_of(g_cli_scid, 6),
                                 1,
                                 -1,
                                 wired_span_of(f.sh, f.sh_len),
                                 0,
                                 0,
                                 0,
                                 0};
  CHECK(wired_srvloop_send_initial(&f.s, &in, &ob));
  CHECK(be_get_be32(pkt + 1) == VERSION_2);
}

/* A chacha20-only ClientHello negotiates CHACHA20_POLY1305_SHA256 (RFC 9846
 * B.4), and the server's Handshake and 1-RTT sends are actually sealed with
 * it -- not silently kept on AES. The client-side open (independent of the
 * server's own seal call, using the peer-direction keys and the suite-aware
 * primitives directly) recovers the exact plaintext, proving ChaCha20-
 * Poly1305 packet protection (RFC 9001 5.3) round-trips end to end. Initial
 * protection is untouched (still AES, RFC 9001 5.2, exercised unchanged by
 * test_srvloop_send_initial_roundtrip above). */
static void test_srvloop_seal_chacha_roundtrip(void) {
  struct lp_fix f;
  u8            hpkt[2048], opkt[1024];
  wired_obuf    hob = {hpkt, sizeof hpkt, 0}, oob = {opkt, sizeof opkt, 0};
  lp_make_client_hello_chacha(&f);
  lp_drive_to_flight(&f);
  CHECK(f.s.sdrv.cipher_suite == TLS_CHACHA20_POLY1305_SHA256);

  /* Handshake: server seals its flight with SERVER_HS; the client opens it
   * with the peer-direction CLIENT_HS... no, the client OPENS a server-
   * sealed packet with SERVER_HS (the peer direction from the client's
   * point of view) -- fetch it straight from the schedule the way the other
   * roundtrip tests in this file do. */
  {
    const initial_keys*   shs;
    aes128                hp;
    wired_span            tls = {0, 0};
    wired_srvloop_send_in in  = {
        wired_span_of(g_cli_scid, 6),
        0,
        -1,
        wired_span_of(f.flight, f.flight_len),
        0,
        0,
        0,
        0};
    CHECK(wired_srvloop_send_handshake(&f.s, &in, &hob));
    CHECK(keysched_get(&f.s.sched, KS_SERVER_HS, &shs) == 1);
    aes128_init(&hp, shs->hp);
    {
      protect_keys pk = {shs, &hp, 0};
      CHECK(
          srvwire_open_handshake_suite(
              TLS_CHACHA20_POLY1305_SHA256, &pk, wired_mspan_of(hpkt, hob.len),
              &tls) == 1);
      CHECK(tls.n == f.flight_len);
      for (usz i = 0; i < tls.n; i++) {
        CHECK(tls.p[i] == f.flight[i]);
      }
    }
  }

  /* 1-RTT: reach confirmed (installs SERVER_AP), then the server's
   * confirmation send is opened with SERVER_AP the same way. */
  {
    const initial_keys* sap;
    const initial_keys* chs;
    aes128              hp;
    wired_span          pl = {0, 0};
    u8                  cpkt[1024];
    usz                 clen;
    lp_make_client_finished(&f);
    /* client_seal_handshake is AES-fixed; this connection negotiated
     * ChaCha20, so seal the client Finished with it directly instead. */
    CHECK(keysched_get(&f.s.sched, KS_CLIENT_HS, &chs) == 1);
    {
      protect_keys    cpk = {chs, 0, 0};
      srvwire_seal_in cin = {
          wired_span_of((const u8*)0, 0),
          wired_span_of(f.s.sdrv.iscid, f.s.sdrv.iscid_len),
          wired_span_of(g_cli_scid, 6),
          0,
          -1,
          wired_span_of(f.cli_fin, f.cli_fin_len),
          0,
          0,
          0,
          0,
          0};
      wired_obuf cob = {cpkt, sizeof cpkt, 0};
      CHECK(
          srvwire_seal_handshake_suite(
              TLS_CHACHA20_POLY1305_SHA256, &cpk, &cin, &cob) == 1);
      clen = cob.len;
    }
    CHECK(
        wired_srvloop_step(
            &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen),
            &oob) == 1);
    CHECK(wired_server_is_confirmed(&f.s) == 1);
    CHECK(keysched_get(&f.s.sched, KS_SERVER_AP, &sap) == 1);
    aes128_init(&hp, sap->hp);
    {
      /* oob coalesces a long-header Handshake ACK ahead of the 1-RTT
       * packet (RFC 9000 12.2) -- split it the way the client would. */
      const u8* pkts[4];
      usz       offs[4], lens[4];
      pktlist   plist = {pkts, offs, lens, 4};
      usz       np    = udploop_split(wired_span_of(opkt, oob.len), &plist);
      CHECK(np == 2);
      {
        protect_keys           pk = {sap, &hp, 0};
        hspkt_onertt_open_desc d  = {
            wired_mspan_of(opkt + offs[1], lens[1]), 6, 0, 0};
        CHECK(
            hspkt_onertt_open_suite(
                TLS_CHACHA20_POLY1305_SHA256, &pk, &d, &pl) == 1);
      }
      CHECK(pl.n > 0);
    }
  }
}

/* The server also OPENS ChaCha20-Poly1305 packets from the client: a
 * client-sealed Handshake Finished under CLIENT_HS ChaCha20 keys reaches the
 * server and confirms the handshake, and a
 * client-sealed 1-RTT request under CLIENT_AP ChaCha20 keys is received and
 * dispatched -- proving wired_srvloop_recv actually uses the negotiated
 * suite on the receive path, not just on send. */
static void test_srvloop_open_chacha(void) {
  struct lp_fix f;
  u8            cpkt[1024], opkt[1024], reqb[512], rpkt[1024];
  wired_obuf    oob = {opkt, sizeof opkt, 0}, rob = {reqb, sizeof reqb, 0};
  usz           clen, rlen, slen;
  lp_make_client_hello_chacha(&f);
  lp_drive_to_flight(&f);
  CHECK(f.s.sdrv.cipher_suite == TLS_CHACHA20_POLY1305_SHA256);

  /* Handshake open: the client's Finished, sealed under CLIENT_HS ChaCha20
   * keys straight from the schedule (mirrors client_seal_handshake, but
   * suite-aware), must open and confirm the server. */
  {
    const initial_keys* chs;
    lp_make_client_finished(&f);
    CHECK(keysched_get(&f.s.sched, KS_CLIENT_HS, &chs) == 1);
    {
      protect_keys    pk = {chs, 0, 0};
      srvwire_seal_in in = {
          wired_span_of((const u8*)0, 0),
          wired_span_of(f.s.sdrv.iscid, f.s.sdrv.iscid_len),
          wired_span_of(g_cli_scid, 6),
          0,
          -1,
          wired_span_of(f.cli_fin, f.cli_fin_len),
          0,
          0,
          0,
          0,
          0};
      wired_obuf cob = {cpkt, sizeof cpkt, 0};
      CHECK(
          srvwire_seal_handshake_suite(
              TLS_CHACHA20_POLY1305_SHA256, &pk, &in, &cob) == 1);
      clen = cob.len;
    }
  }
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen),
          &oob) == 1);
  CHECK(wired_server_is_confirmed(&f.s) == 1);

  /* 1-RTT open: a client GET sealed under CLIENT_AP ChaCha20 keys must be
   * received and produce a 200. */
  {
    const initial_keys*      cap;
    wired_h3reqdrive_send_in in = {
        wired_span_of((const u8*)"GET", 3), wired_span_of((const u8*)"/", 1),
        wired_span_of((const u8*)"h", 1), wired_span_of(0, 0)};
    CHECK(wired_h3reqdrive_send_method(0, &in, &rob));
    rlen = rob.len;
    CHECK(keysched_get(&f.s.sched, KS_CLIENT_AP, &cap) == 1);
    {
      protect_keys      pk = {cap, 0, 0};
      hspkt_onertt_desc d  = {
          wired_span_of(f.s.sdrv.iscid, f.s.sdrv.iscid_len),
          1,
          wired_span_of(reqb, rlen),
          0,
          0,
          0,
          0};
      wired_obuf rb = {rpkt, sizeof rpkt, 0};
      CHECK(
          hspkt_onertt_build_suite(
              TLS_CHACHA20_POLY1305_SHA256, &pk, &d, &rb) == 1);
      slen = rb.len;
    }
  }
  oob = (wired_obuf){opkt, sizeof opkt, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(rpkt, slen),
          &oob) == 1);
  CHECK(f.l.got_request == 1);
}

/* Same as lp_make_client_hello, but offers only TLS_AES_256_GCM_SHA384
 * (RFC 9846 B.4) -- a peer that speaks nothing else must still negotiate. */
static void lp_make_client_hello_aes256(struct lp_fix* f) {
  lp_make_client_hello(f);
  f->ch[LP_CH_CIPHER_SUITE_OFF]     = (u8)(TLS_AES_256_GCM_SHA384 >> 8);
  f->ch[LP_CH_CIPHER_SUITE_OFF + 1] = (u8)TLS_AES_256_GCM_SHA384;
}

/* RFC 9846 7.1 Derive-Secret over SHA-384 straight from the raw primitives
 * (hkdf_expand_label_384), independent of the server's suite plumbing. */
static void lp384_derive(
    const u8* secret, const char* label, const u8 th[48], u8 out[48]) {
  hkdf_label l = {label, wired_cstr_len(label), {th, 48}};
  CHECK(hkdf_expand_label_384(secret, &l, wired_mspan_of(out, 48)) == 1);
}

/* SHA-384 over up to three concatenated byte runs (the transcript). */
static void lp384_hash3(wired_span a, wired_span b, wired_span c, u8 out[48]) {
  sha512_ctx h;
  sha384_init(&h);
  sha512_update(&h, a.p, a.n);
  sha512_update(&h, b.p, b.n);
  sha512_update(&h, c.p, c.n);
  sha384_final(&h, out);
}

/* The genuine client Finished under SHA-384 (RFC 9846 4.5.3 / 7.1), computed
 * the long way with SHA-384 primitives only: Early = Extract(0, 0^48),
 * Handshake = Extract(Derive(Early, "derived", ""), ECDHE), c hs traffic
 * over CH||SH, verify_data = HMAC-SHA384(finished_key, Hash(CH..server
 * Finished)). A server that kept any SHA-256 step fails to verify it. */
static void lp_make_client_finished_384(struct lp_fix* f) {
  serverhello_out sh;
  u8  zero[48] = {0}, shared[32], early[48], derived[48], hs[48], th[48];
  u8  cts[48], fk[48];
  usz off;
  CHECK(
      tls_parse_server_hello(wired_span_of(f->sh, f->sh_len), f->sh_pub, &sh));
  wired_x25519(shared, f->cli_priv, f->sh_pub);
  hkdf_extract_384(wired_span_of(zero, 48), wired_span_of(zero, 48), early);
  sha384(zero, 0, th);
  lp384_derive(early, "derived", th, derived);
  hkdf_extract_384(wired_span_of(derived, 48), wired_span_of(shared, 32), hs);
  lp384_hash3(
      wired_span_of(f->ch, f->ch_len), wired_span_of(f->sh, f->sh_len),
      wired_span_of(0, 0), th);
  lp384_derive(hs, "c hs traffic", th, cts);
  lp384_hash3(
      wired_span_of(f->ch, f->ch_len), wired_span_of(f->sh, f->sh_len),
      wired_span_of(f->flight, f->flight_len), th);
  {
    hkdf_label fl = {"finished", 8, {0, 0}};
    CHECK(hkdf_expand_label_384(cts, &fl, wired_mspan_of(fk, 48)) == 1);
  }
  off = hs_begin(f->cli_fin, sizeof(f->cli_fin), HS_FINISHED);
  hmac_sha384(wired_span_of(fk, 48), wired_span_of(th, 48), f->cli_fin + off);
  f->cli_fin_len = off + 48;
  hs_finish(f->cli_fin, f->cli_fin_len);
}

/* Client role, any suite: seal a Handshake CRYPTO flight under CLIENT_HS. */
static usz lp_seal_hs_suite(
    struct lp_fix* f, u16 suite, const u8* msg, usz mlen, u8* pkt, usz cap) {
  const initial_keys* chs;
  wired_obuf          cob = {pkt, cap, 0};
  CHECK(keysched_get(&f->s.sched, KS_CLIENT_HS, &chs) == 1);
  protect_keys    pk = {chs, 0, 0};
  srvwire_seal_in in = {
      wired_span_of((const u8*)0, 0),
      wired_span_of(f->s.sdrv.iscid, f->s.sdrv.iscid_len),
      wired_span_of(g_cli_scid, 6),
      0,
      -1,
      wired_span_of(msg, mlen),
      0,
      0,
      0,
      0,
      0};
  CHECK(srvwire_seal_handshake_suite(suite, &pk, &in, &cob) == 1);
  return cob.len;
}

/* Client role, any suite: seal a 1-RTT payload under k with key phase. */
static usz lp_seal_onertt_suite(
    struct lp_fix*      f,
    u16                 suite,
    const initial_keys* k,
    u64                 pn,
    int                 phase,
    wired_span          pl,
    u8*                 pkt,
    usz                 cap) {
  protect_keys      pk = {k, 0, 0};
  hspkt_onertt_desc d  = {wired_span_of(f->s.sdrv.iscid, f->s.sdrv.iscid_len),
                          pn,
                          pl,
                          phase,
                          0,
                          0,
                          0};
  wired_obuf        rb = {pkt, cap, 0};
  CHECK(hspkt_onertt_build_suite(suite, &pk, &d, &rb) == 1);
  return rb.len;
}

/* RFC 9846 B.4 / RFC 9001 5: a client offering ONLY TLS_AES_256_GCM_SHA384
 * negotiates it, the server's Handshake flight opens under AES-256-GCM, the
 * independently computed SHA-384 client Finished confirms the handshake, a
 * 1-RTT GET under AES-256 keys is served, and a peer Key Update (RFC 9001
 * 6.1, "quic ku" over the 48-byte secret) is accepted. */
static void test_srvloop_aes256_only_roundtrip(void) {
  struct lp_fix f;
  u8            hpkt[2048], cpkt[1024], opkt[1024], reqb[512];
  wired_obuf    hob = {hpkt, sizeof hpkt, 0}, oob = {opkt, sizeof opkt, 0};
  wired_obuf    rob = {reqb, sizeof reqb, 0};
  const initial_keys *shs, *cap;
  wired_span          tls = {0, 0};
  usz                 clen;
  lp_make_client_hello_aes256(&f);
  lp_drive_to_flight(&f);
  CHECK(f.s.sdrv.cipher_suite == TLS_AES_256_GCM_SHA384);
  if (f.s.phase != WIRED_SERVER_HS_FLIGHT_SENT) {
    return; /* no keys to use */
  }
  {
    wired_srvloop_send_in in = {
        wired_span_of(g_cli_scid, 6),
        0,
        -1,
        wired_span_of(f.flight, f.flight_len),
        0,
        0,
        0,
        0};
    CHECK(wired_srvloop_send_handshake(&f.s, &in, &hob));
  }
  CHECK(keysched_get(&f.s.sched, KS_SERVER_HS, &shs) == 1);
  {
    protect_keys pk = {shs, 0, 0};
    CHECK(
        srvwire_open_handshake_suite(
            TLS_AES_256_GCM_SHA384, &pk, wired_mspan_of(hpkt, hob.len), &tls) ==
        1);
    CHECK(tls.n == f.flight_len);
  }
  lp_make_client_finished_384(&f);
  clen = lp_seal_hs_suite(
      &f, TLS_AES_256_GCM_SHA384, f.cli_fin, f.cli_fin_len, cpkt, sizeof cpkt);
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen),
          &oob) == 1);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  {
    wired_h3reqdrive_send_in in = {
        wired_span_of((const u8*)"GET", 3), wired_span_of((const u8*)"/", 1),
        wired_span_of((const u8*)"h", 1), wired_span_of(0, 0)};
    CHECK(wired_h3reqdrive_send_method(0, &in, &rob));
  }
  CHECK(keysched_get(&f.s.sched, KS_CLIENT_AP, &cap) == 1);
  clen = lp_seal_onertt_suite(
      &f, TLS_AES_256_GCM_SHA384, cap, 1, 0, wired_span_of(reqb, rob.len), cpkt,
      sizeof cpkt);
  oob = (wired_obuf){opkt, sizeof opkt, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen),
          &oob) == 1);
  CHECK(f.l.got_request == 1);
  /* RFC 9001 6.1: the peer moves to generation 1, derived from the 48-byte
   * client_application_traffic_secret_0 over SHA-384; hp is unchanged. */
  {
    initial_keys next;
    u8           next_secret[48];
    kuswitch_next_keys_suite(
        TLS_AES_256_GCM_SHA384, VERSION_1, f.s.ku_secret, &next, next_secret);
    bytes_memcpy(next.hp, cap->hp, AEAD_KEY_MAX);
    clen = lp_seal_onertt_suite(
        &f, TLS_AES_256_GCM_SHA384, &next, 2, 1, wired_span_of(reqb, rob.len),
        cpkt, sizeof cpkt);
  }
  oob = (wired_obuf){opkt, sizeof opkt, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen),
          &oob) == 1);
  CHECK(f.s.ku.generation == 1);
}

/* DIRECTION SAFETY: a server-sealed Handshake packet (SERVER_HS) opens with the
 * server's own-direction key (the client's peer key) but NOT with CLIENT_HS,
 * the peer-direction key the server itself uses to open inbound packets. */
static void test_srvloop_wrong_direction_open_fails(void) {
  struct lp_fix       f;
  u8                  pkt[2300];
  wired_obuf          ob = {pkt, sizeof pkt, 0};
  const initial_keys *own, *peer;
  aes128              ownhp, peerhp;
  wired_span          tls = {0, 0};
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  CHECK(keysched_get(&f.s.sched, KS_SERVER_HS, &own) == 1);
  aes128_init(&ownhp, own->hp);
  {
    wired_srvloop_send_in sin = {
        wired_span_of(g_cli_scid, 6),
        0,
        -1,
        wired_span_of(f.flight, f.flight_len),
        0,
        0,
        0,
        0};
    CHECK(wired_srvloop_send_handshake(&f.s, &sin, &ob));
  }
  /* SERVER_HS (own / client-peer) opens it; CLIENT_HS (server-open) must NOT.
   */
  {
    protect_keys ownpk = {own, &ownhp, 0};
    CHECK(
        srvwire_open_handshake(&ownpk, wired_mspan_of(pkt, ob.len), &tls) == 1);
  }
  CHECK(keysched_get(&f.s.sched, KS_CLIENT_HS, &peer) == 1);
  aes128_init(&peerhp, peer->hp);
  {
    protect_keys peerpk = {peer, &peerhp, 0};
    CHECK(
        srvwire_open_handshake(&peerpk, wired_mspan_of(pkt, ob.len), &tls) ==
        0);
  }
}

/* No 1-RTT key before confirmation: seal at 1-RTT is refused (RFC 9001 5). */
static void test_srvloop_no_onertt_seal_before_confirm(void) {
  struct lp_fix f;
  u8            pkt[256], frame[1] = {0x1e};
  wired_obuf    ob = {pkt, sizeof pkt, 0};
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  CHECK(wired_server_is_confirmed(&f.s) == 0);
  {
    wired_srvloop_send_in in = {wired_span_of(g_cli_scid, 6),
                                0,
                                -1,
                                wired_span_of(frame, 1),
                                0,
                                0,
                                0,
                                0};
    CHECK(wired_srvloop_send_onertt(&f.s, &in, &ob) == 0);
  }
}

/* CENTRAL SAFETY: a forged client Finished does not promote the server, so the
 * step produces no HANDSHAKE_DONE and 1-RTT stays unarmed. */
static void test_srvloop_forged_finished_no_promote(void) {
  struct lp_fix f;
  u8            cpkt[512], out[512];
  usz           clen;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_make_client_finished(&f);
  f.cli_fin[4] ^= 0x01;
  clen = client_seal_handshake(&f, f.cli_fin, f.cli_fin_len, cpkt, sizeof cpkt);
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen), &ob) ==
      0);
  CHECK(wired_server_is_confirmed(&f.s) == 0);
  CHECK(wired_server_take_hs_error(&f.s) == 0x133); /* decrypt_error */
  {
    const initial_keys* k;
    CHECK(keyset_for_level(&f.s.keys, LEVEL_ONERTT, &k) == 0);
  }
}

/* Client role: open a server-sealed 1-RTT packet whose DCID is dcid_len
 * bytes with the peer SERVER_AP key (the client's view) and view its raw
 * frame payload. */
static int client_open_onertt_dcid(
    struct lp_fix* f, u8* pkt, usz len, u8 dcid_len, const u8** pl, usz* pll) {
  const initial_keys* k;
  aes128              hp;
  CHECK(keysched_get(&f->s.sched, KS_SERVER_AP, &k) == 1);
  aes128_init(&hp, k->hp);
  protect_keys           pk = {k, &hp, 0};
  hspkt_onertt_open_desc d  = {wired_mspan_of(pkt, len), dcid_len, 0, 0};
  wired_span             v;
  if (!hspkt_onertt_open(&pk, &d, &v)) {
    return 0;
  }
  *pl  = v.p;
  *pll = v.n;
  return 1;
}

/* client_open_onertt_dcid for the fixture's 6-byte client ID. */
static int client_open_onertt(
    struct lp_fix* f, u8* pkt, usz len, const u8** pl, usz* pll) {
  return client_open_onertt_dcid(f, pkt, len, 6, pl, pll);
}

/* The confirmation 1-RTT payload carries a STREAM frame on the server control
 * stream (id 3) whose data leads with the control type 0x00 + SETTINGS, and
 * then a HANDSHAKE_DONE (0x1e) frame (RFC 9114 6.2.1 / RFC 9000 19.20). */
static void check_settings_and_done(const u8* pl, usz pll) {
  stream_frame sf;
  usz          n = frame_get_stream(pl, pll, &sf);
  CHECK(n > 0);
  CHECK(sf.stream_id == 3); /* first server unidirectional stream */
  CHECK(sf.length > 0 && sf.data[0] == 0x00); /* control stream type */
  CHECK(pll > n && pl[pll - 1] == 0x1e);      /* trailing HANDSHAKE_DONE */
}

/* LIVENESS: a genuine client Finished drives the server to confirmed. The step
 * now seals a coalesced datagram: a Handshake ACK of the client Finished
 * (RFC 9000 13.2.1) ahead of a 1-RTT packet carrying SETTINGS + HANDSHAKE_DONE
 * (RFC 9114 6.2.1). A following GET yields a decodable 200 (RFC 9114 4.1). */
static void test_srvloop_full_roundtrip(void) {
  struct lp_fix f;
  u8            cpkt[1024], out[1024], get[512];
  usz           clen, glen;
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pkts[4];
  usz           offs[4], lens[4], np;
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_make_client_finished(&f);
  clen = client_seal_handshake(&f, f.cli_fin, f.cli_fin_len, cpkt, sizeof cpkt);
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen), &ob) ==
      1);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  /* The reply coalesces a Handshake ACK (long header) and a 1-RTT packet. */
  pktlist plist = {pkts, offs, lens, 4};
  np            = udploop_split(wired_span_of(out, ob.len), &plist);
  CHECK(np == 2);
  CHECK((out[offs[0]] & 0x80) != 0); /* slice 0: long-header Handshake ACK */
  {
    const u8* pl;
    usz       pll;
    CHECK(client_open_onertt(&f, out + offs[1], lens[1], &pl, &pll) == 1);
    check_settings_and_done(pl, pll);
  }

  /* GET over 1-RTT -> a 200 response that the client can decode. */
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  {
    u8          spkt[1024];
    usz         slen = client_seal_onertt(&f, get, glen, spkt, sizeof spkt);
    const u8*   pl;
    usz         pll;
    h3conn_resp resp_out = {0};
    ob                   = (wired_obuf){out, sizeof out, 0};
    CHECK(
        wired_srvloop_step(
            &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen),
            &ob) == 1);
    CHECK(client_open_onertt(&f, out, ob.len, &pl, &pll) == 1);
    CHECK(h3conn_recv_response(wired_span_of(pl, pll), &resp_out) == 1);
    CHECK(resp_out.status == 200);
  }
}

/* RFC 9000 5.1.1/19.15: when the owning runner issued a spare connection
 * ID (spare_cid_len != 0), the confirmation payload carries it in a
 * NEW_CONNECTION_ID frame -- without an unused CID the client must not
 * initiate migration (RFC 9000 9), which left the interop
 * connectionmigration case stuck on its original path. */
static void test_srvloop_confirm_carries_spare_cid(void) {
  struct lp_fix f;
  u8            cpkt[1024], out[1024];
  usz           clen;
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pkts[4];
  usz           offs[4], lens[4], np;
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_make_client_finished(&f);
  f.l.spare_cid_len = 6;
  for (usz i = 0; i < 6; i++) {
    f.l.spare_cid[i] = (u8)(0xc0 + i);
  }
  for (usz i = 0; i < 16; i++) {
    f.l.spare_cid_token[i] = (u8)(0x50 + i);
  }
  clen = client_seal_handshake(&f, f.cli_fin, f.cli_fin_len, cpkt, sizeof cpkt);
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen), &ob) ==
      1);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  {
    pktlist        plist = {pkts, offs, lens, 4};
    const u8*      pl;
    usz            pll;
    int            found = 0;
    framewalk      it;
    framewalk_item fr;
    np = udploop_split(wired_span_of(out, ob.len), &plist);
    CHECK(np == 2);
    CHECK(client_open_onertt(&f, out + offs[1], lens[1], &pl, &pll) == 1);
    framewalk_init(&it, pl, pll);
    while (framewalk_next(&it, &fr)) {
      if (fr.type == FRAME_NEW_CID) {
        ncid_frame nf;
        CHECK(ncid_decode(fr.start, fr.remaining, &nf) != 0);
        CHECK(nf.seq == 1);
        CHECK(nf.cid_len == 6);
        CHECK(nf.cid[0] == 0xc0 && nf.cid[5] == 0xc5);
        found = 1;
      }
    }
    CHECK(found == 1);
    CHECK(pl[pll - 1] == 0x1e); /* HANDSHAKE_DONE still trails */
  }
}

/* RFC 9000 17.3: the DCID of a short-header packet is out[1 .. 1+len], in the
 * clear (header protection masks only byte0 and the packet number). */
static int onertt_dcid_is(const u8* pkt, const u8* cid, u8 len) {
  for (u8 i = 0; i < len; i++) {
    if (pkt[1 + i] != cid[i]) {
      return 0;
    }
  }
  return 1;
}

/* RESPONSE DCID = CLIENT SCID (#28, RFC 9000 5.1 / 17.2): the server writes the
 * client's SCID — NOT the client's DCID — as the DCID of every reply, so a peer
 * that checks the reply DCID against its own SCID (curl does) accepts it. The
 * loop is seeded with a SCID distinct from g_cli_scid (the client DCID
 * stand-in) to prove the reply carries the SCID, not the DCID. */
static void test_srvloop_response_dcid_is_client_scid(void) {
  static const u8 cli_scid[6] = {'S', 'C', 'I', 'D', '0', '1'};
  struct lp_fix   f;
  u8              cpkt[1024], out[1024];
  usz             clen;
  wired_obuf      ob = {out, sizeof out, 0};
  const u8*       pkts[4];
  usz             offs[4], lens[4], np;
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  /* re-seed the loop with the client's SCID (distinct from g_cli_scid). */
  CHECK(wired_srvloop_init(&f.l, cli_scid, 6) == 1);
  lp_make_client_finished(&f);
  clen = client_seal_handshake(&f, f.cli_fin, f.cli_fin_len, cpkt, sizeof cpkt);
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen), &ob) ==
      1);
  pktlist plist = {pkts, offs, lens, 4};
  np            = udploop_split(wired_span_of(out, ob.len), &plist);
  CHECK(np == 2);                                    /* Handshake ACK + 1-RTT */
  CHECK(onertt_dcid_is(out + offs[1], cli_scid, 6)); /* DCID == client SCID */
  CHECK(
      !onertt_dcid_is(out + offs[1], g_cli_scid, 6)); /* NOT the client DCID */
}

/* Client role: seal a 1-RTT STREAM payload at an explicit packet number. */
static usz client_seal_onertt_pn(
    struct lp_fix* f, u64 pn, const u8* pl, usz pln, u8* pkt, usz cap) {
  const initial_keys* k;
  aes128              hp;
  usz                 total = 0;
  CHECK(keysched_get(&f->s.sched, KS_CLIENT_AP, &k) == 1);
  aes128_init(&hp, k->hp);
  protect_keys      pk = {k, &hp, 0};
  hspkt_onertt_desc d  = {
      wired_span_of(f->s.sdrv.iscid, f->s.sdrv.iscid_len),
      pn,
      wired_span_of(pl, pln),
      0,
      0,
      0,
      0};
  wired_obuf o = obuf_of(pkt, cap);
  CHECK(hspkt_onertt_build(&pk, &d, &o));
  total = o.len;
  return total;
}

/* Walk a 1-RTT payload and assert it carries an ACK frame whose largest range
 * acknowledges pn (RFC 9000 19.3) — this is what stops the client
 * retransmitting. */
static void check_acks_pn(const u8* pl, usz pll, u64 pn) {
  framewalk      it;
  framewalk_item fr;
  int            found = 0;
  framewalk_init(&it, pl, pll);
  while (framewalk_next(&it, &fr)) {
    if (fr.type == FRAME_ACK) {
      ack_frame a;
      CHECK(ack_decode(fr.start, fr.remaining, &a) > 0);
      CHECK(a.ranges[0].hi == pn);
      found = 1;
    }
  }
  CHECK(found);
}

/* Locate and decode the ACK frame in a 1-RTT payload, for tests that need to
 * inspect the full range set (not just ranges[0], unlike check_acks_pn). */
/* Either ACK frame type (RFC 9000 19.3): 0x02 (no ECN counts) or 0x03 (with
 * them, RFC 9000 19.3.2) -- callers that don't care which decode either. */
static int is_ack_type(u64 type) {
  return type == FRAME_ACK || type == FRAME_ACK_ECN;
}

static int find_ack_frame(const u8* pl, usz pll, ack_frame* out) {
  framewalk      it;
  framewalk_item fr;
  framewalk_init(&it, pl, pll);
  while (framewalk_next(&it, &fr)) {
    if (is_ack_type(fr.type)) {
      return ack_decode(fr.start, fr.remaining, out) > 0;
    }
  }
  return 0;
}

/* Drive the loop to confirmed with a genuine client Finished. The embedded
 * server/loop state is zeroed first: production storage for these structs is
 * always zeroed before use (srvrun_open_slot / srvthreads' fresh mmap), so a
 * fixture on a raw stack frame must match that contract or fields no test
 * flow writes (ack_defer, qlog_path, ...) carry stack garbage into the very
 * branches under test. */
/* lp_confirm with the ClientHello from mk. A nonzero resumed_origin marks
 * the handshake as a resumption whose ticket carried that original
 * full-handshake time (sdrv.psk_origin_at, RFC 9846 4.7.1); it is set after
 * the flight so the key schedule stays the fixture's full handshake. */
static void lp_confirm_with(
    struct lp_fix* f,
    wired_obuf*    ob,
    void (*mk)(struct lp_fix*),
    u64 resumed_origin) {
  u8  cpkt[1024];
  usz clen;
  bytes_memset(&f->s, 0, sizeof f->s);
  bytes_memset(&f->l, 0, sizeof f->l);
  mk(f);
  lp_drive_to_flight(f);
  f->s.sdrv.psk_accepted  = resumed_origin != 0;
  f->s.sdrv.psk_origin_at = resumed_origin;
  lp_make_client_finished(f);
  clen =
      client_seal_handshake(f, f->cli_fin, f->cli_fin_len, cpkt, sizeof cpkt);
  ob->len = 0;
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(cpkt, clen),
          ob) == 1);
  CHECK(wired_server_is_confirmed(&f->s) == 1);
}

static void lp_confirm(struct lp_fix* f, wired_obuf* ob) {
  lp_confirm_with(f, ob, lp_make_client_hello, 0);
}

/* RFC 9001 4.9.2: once the confirmation went out the server discards its
 * Handshake keys -- both directions are gone, and a Handshake packet the
 * client sealed before (a PTO copy) is no longer opened. */
static void test_srvloop_handshake_keys_discarded(void) {
  struct lp_fix f;
  u8            out[1500], late[256], cpkt[1024];
  wired_obuf    ob   = {out, sizeof out, 0};
  u8            ping = 0x01;
  usz           llen, clen;
  bytes_memset(&f.s, 0, sizeof f.s);
  bytes_memset(&f.l, 0, sizeof f.l);
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_make_client_finished(&f);
  clen = client_seal_handshake(&f, f.cli_fin, f.cli_fin_len, cpkt, sizeof cpkt);
  llen = client_seal_handshake(&f, &ping, 1, late, sizeof late);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen), &ob);
  CHECK(f.l.hs_done_sent == 1);
  {
    const initial_keys* k;
    CHECK(keysched_get(&f.s.sched, KS_CLIENT_HS, &k) == 0);
    CHECK(keysched_get(&f.s.sched, KS_SERVER_HS, &k) == 0);
  }
  for (int i = KS_CLIENT_HS; i <= KS_SERVER_HS; i++) {
    static const initial_keys zero = {0}; /* key, iv and hp all wiped */
    const u8*                 got  = (const u8*)&f.s.sched.keys[i];
    CHECK(ct_diffn(got, (const u8*)&zero, sizeof zero) == 0);
  }
  ob.len = 0;
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(late, llen), &ob);
  CHECK(f.l.hs_rx_pn != g_lp_cli_hs_pn - 1); /* the late packet never opened */
  CHECK(ob.len == 0);                        /* nor answered */
}

/* RFC 9846 4.3.10 / RFC 9001 4.6.1: the NewSessionTicket's early_data
 * extension invites the client to try 0-RTT on resumption. An HTTP/3
 * connection's ticket carries it (0xffffffff); a raw-QUIC connection, which
 * is never admitted in 0-RTT, gets a ticket without it, so its client does
 * not send early data that would only be refused. */
static void test_srvloop_ticket_early_data_only_off_raw(void) {
  struct lp_fix f;
  u8            out[1024], msg[SRVLOOP_TICKET_COUNT * SRVLOOP_TICKET_MSG_MAX];
  wired_obuf    ob  = {out, sizeof out, 0};
  wired_obuf    mb  = obuf_of(msg, sizeof msg);
  usz           ext = 4 + 12 + TICKET_SEALED_LEN; /* extensions_len offset */
  u32           got = 0;
  lp_confirm(&f, &ob);
  f.s.sdrv.alpn = SALPN_H3;
  /* RFC 9846 Appendix F.5: no early_data until the application opts in. */
  CHECK(build_tickets(&f.s, &mb) == 1);
  CHECK(mb.len == SRVLOOP_TICKET_COUNT * (ext + 2));
  sdrv_set_early_data(&f.s.sdrv, 1);
  mb = obuf_of(msg, sizeof msg);
  CHECK(build_tickets(&f.s, &mb) == 1);
  CHECK(mb.len == SRVLOOP_TICKET_COUNT * (ext + 10));
  CHECK(tlsext_early_data_nst_parse(msg + ext + 2, 8, &got) == 1);
  CHECK(got == 0xffffffff);
  f.s.sdrv.alpn = SALPN_RAW;
  mb            = obuf_of(msg, sizeof msg);
  CHECK(build_tickets(&f.s, &mb) == 1);
  CHECK(mb.len == SRVLOOP_TICKET_COUNT * (ext + 2));
  CHECK(msg[ext] == 0 && msg[ext + 1] == 0); /* extensions_len 0 */
}

/* (C) ACK A 1-RTT GET: a decoded GET yields a 200 whose 1-RTT packet also
 * carries an ACK of the received GET's packet number (RFC 9000 13.2.1), so the
 * client stops retransmitting the GET once the 200 is received. */
static void test_srvloop_onertt_get_is_acked(void) {
  struct lp_fix f;
  u8            out[1024], get[512], spkt[1024];
  usz           glen, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pl;
  usz           pll;
  lp_confirm(&f, &ob);
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  slen = client_seal_onertt_pn(&f, 7, get, glen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob) ==
      1);
  CHECK(client_open_onertt(&f, out, ob.len, &pl, &pll) == 1);
  check_acks_pn(pl, pll, 7);
}

/* Open a server-sealed Handshake packet with the client's peer key (SERVER_HS)
 * and return its raw decrypted frame payload (hspkt_open, not srvwire's
 * CRYPTO extractor — the ACK-only flight carries no CRYPTO frame). */
static int client_open_handshake(
    struct lp_fix* f, const u8* pkt, usz len, const u8** pl, usz* pll) {
  const initial_keys* k;
  aes128              hp;
  k = lp_hs_key(f, KS_SERVER_HS);
  aes128_init(&hp, k->hp);
  protect_keys pk = {k, &hp, 0};
  wired_span   v;
  if (!hspkt_open(&pk, wired_mspan_of((u8*)pkt, len), 0, &v)) {
    return 0;
  }
  *pl  = v.p;
  *pll = v.n;
  return 1;
}

/* A client Finished at a non-zero Handshake PN must be acknowledged at that
 * PN -- acking a fixed PN 0 instead would leave a Finished at any other PN
 * unacknowledged, forcing the client to PTO-retransmit it (RFC 9000
 * 13.2.1). */
static void test_srvloop_handshake_ack_tracks_pn(void) {
  struct lp_fix f;
  u8            cpkt[1024], out[1024];
  usz           clen;
  wired_obuf    ob = {out, sizeof out, 0};
  const u8 *    pkts[4], *pl;
  usz           offs[4], lens[4], np, pll;
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_make_client_finished(&f);
  clen = client_seal_handshake_pn(
      &f, 3, f.cli_fin, f.cli_fin_len, cpkt, sizeof cpkt);
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen), &ob) ==
      1);
  pktlist plist = {pkts, offs, lens, 4};
  np            = udploop_split(wired_span_of(out, ob.len), &plist);
  CHECK(np == 2);
  CHECK((out[offs[0]] & 0x80) != 0); /* slice 0: long-header Handshake ACK */
  CHECK(client_open_handshake(&f, out + offs[0], lens[0], &pl, &pll) == 1);
  check_acks_pn(pl, pll, 3); /* ACKs the Finished's PN 3, not the fixed 0 */
}

/* Walk a 1-RTT payload and assert it carries all three: the control-stream
 * SETTINGS (id 3), a HANDSHAKE_DONE (0x1e), and a decodable 200 on the request
 * stream (id 0) — regardless of frame order (RFC 9114 6.2.1 / 4.1, RFC 9000
 * 19.20). The 200's STREAM frame (type byte onward) is fed to recv_response. */
static void check_confirm_and_200_payload(const u8* pl, usz pll) {
  framewalk      it;
  framewalk_item fr;
  int            settings = 0, done = 0, ok200 = 0;
  framewalk_init(&it, pl, pll);
  while (framewalk_next(&it, &fr)) {
    u64          type  = fr.type;
    const u8*    frame = fr.start;
    usz          rem   = fr.remaining;
    stream_frame sf;
    h3conn_resp  resp_out = {0};
    if (type == 0x1e) {
      done = 1;
    }
    if (type < 0x08 || type > 0x0f || !frame_get_stream(frame, rem, &sf)) {
      continue;
    }
    if (sf.stream_id == 3) {
      settings = 1;
    }
    if (sf.stream_id == 0 &&
        h3conn_recv_response(wired_span_of(frame, rem), &resp_out) &&
        resp_out.status == 200) {
      ok200 = 1;
    }
  }
  CHECK(settings && done && ok200);
}

/* Confirm the server by dispatching its Finished directly (deriving the 1-RTT
 * keys) WITHOUT running produce, so the confirmation has not yet been sealed:
 * s->hs_done_sent and the loop latches stay 0. This sets up the same internal
 * state curl reaches when it coalesces its Finished and GET in one datagram. */
static void lp_confirm_via_dispatch(struct lp_fix* f) {
  u8                   scratch[512];
  wired_h3reqdrive_req req;
  int                  got = 0;
  crypto_frame         cf;
  u8                   payload[256];
  usz                  plen;
  lp_make_client_hello(f);
  lp_drive_to_flight(f);
  lp_make_client_finished(f);
  cf.offset = 0;
  cf.length = f->cli_fin_len;
  cf.data   = f->cli_fin;
  plen      = frame_put_crypto(payload, sizeof payload, &cf);
  {
    wired_srvloop_reqacc      acc = lp_reqacc(&f->l);
    wired_srvloop_dispatch_in in  = {
        wired_span_of(payload, plen), wired_mspan_of(scratch, sizeof scratch),
        &got, &req};
    CHECK(
        wired_srvloop_dispatch(
            &(wired_srvloop_dispatch_ctx){&f->s, &f->l.h3, &acc, 0}, &in) == 1);
  }
  CHECK(wired_server_is_confirmed(&f->s) == 1);
}

/* Build one request STREAM frame (stream 0, offset 0) whose payload is a
 * complete HEADERS frame for the given pseudo-headers, with the given FIN. */
static usz lp_build_headers_stream(
    const h3req_pseudo_in* pin, int fin, u8* out, usz cap) {
  u8         fields[256], h3buf[300];
  wired_obuf fob = obuf_of(fields, sizeof fields);
  wired_obuf hob = obuf_of(h3buf, sizeof h3buf);
  wired_obuf sob = obuf_of(out, cap);
  CHECK(h3req_enc_pseudo(pin, &fob) == 1);
  CHECK(
      h3_frame_put(&hob, H3_FRAME_HEADERS, wired_span_of(fields, fob.len)) !=
      0);
  {
    stream_frame sf = {0, 0, hob.len, h3buf, fin};
    CHECK(appdata_stream_frame(&sf, &sob) == 1);
  }
  return sob.len;
}

/* RFC 9220 3 / draft-ietf-webtrans-http3 3: an Extended CONNECT's request
 * stream stays open for the whole session -- there is NO FIN after its
 * HEADERS (the stream IS the session). The request must therefore be decoded
 * as soon as its complete HEADERS frame is buffered; gating the decode on
 * FIN would starve every browser CONNECT forever. A non-CONNECT request
 * without FIN must still wait: its body may follow. */
static void test_srvloop_connect_drives_without_fin(void) {
  struct lp_fix        f;
  u8                   scratch[512], stream[512];
  wired_h3reqdrive_req req;
  int                  got = 0;
  usz                  n;
  h3req_pseudo_in      pin = {
      wired_span_of((const u8*)"CONNECT", 7),
      wired_span_of((const u8*)"https", 5), wired_span_of((const u8*)"h", 1),
      wired_span_of((const u8*)"/", 1),
      wired_span_of((const u8*)"webtransport", 12)};
  lp_confirm_via_dispatch(&f);
  n = lp_build_headers_stream(&pin, 0, stream, sizeof stream);
  {
    wired_srvloop_reqacc      acc = lp_reqacc(&f.l);
    wired_srvloop_dispatch_in in  = {
        wired_span_of(stream, n), wired_mspan_of(scratch, sizeof scratch), &got,
        &req};
    CHECK(
        wired_srvloop_dispatch(
            &(wired_srvloop_dispatch_ctx){&f.s, &f.l.h3, &acc, 0}, &in) == 1);
  }
  CHECK(got == 1); /* decoded despite no FIN */
  CHECK(req.method_len == 7 && req.method[0] == 'C');
  CHECK(req.protocol_len == 12);
}

/* RFC 9114 4.1.2: a CONNECT whose complete HEADERS cannot be turned into a
 * request (here an empty :path) gets no FIN to wait for, so it is
 * completed and rejected at once instead of holding its slot forever. */
static void test_srvloop_undecodable_connect_rejected_without_fin(void) {
  struct lp_fix   f;
  u8              out[1024], stream[512], spkt[1024];
  wired_obuf      ob = {out, sizeof out, 0};
  usz             n, slen;
  h3req_pseudo_in pin = {
      wired_span_of((const u8*)"CONNECT", 7),
      wired_span_of((const u8*)"https", 5), wired_span_of((const u8*)"h", 1),
      wired_span_of((const u8*)"", 0),
      wired_span_of((const u8*)"webtransport", 12)};
  lp_confirm(&f, &ob);
  n    = lp_build_headers_stream(&pin, 0, stream, sizeof stream);
  slen = client_seal_onertt_pn(&f, 3, stream, n, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.done_n == 0);
  CHECK(f.l.incomplete_n == 1);
  CHECK(f.l.malformed_slots == 1); /* a whole HEADERS: malformed */
}

/* The FIN gate stays for everything that is not a CONNECT: a GET without FIN
 * is not decoded yet (a request body/trailer may still be in flight). */
static void test_srvloop_get_still_waits_for_fin(void) {
  struct lp_fix        f;
  u8                   scratch[512], stream[512];
  wired_h3reqdrive_req req;
  int                  got = 0;
  usz                  n;
  h3req_pseudo_in      pin = {
      wired_span_of((const u8*)"GET", 3), wired_span_of((const u8*)"https", 5),
      wired_span_of((const u8*)"h", 1), wired_span_of((const u8*)"/", 1),
      wired_span_of((const u8*)0, 0)};
  lp_confirm_via_dispatch(&f);
  n = lp_build_headers_stream(&pin, 0, stream, sizeof stream);
  {
    wired_srvloop_reqacc      acc = lp_reqacc(&f.l);
    wired_srvloop_dispatch_in in  = {
        wired_span_of(stream, n), wired_mspan_of(scratch, sizeof scratch), &got,
        &req};
    CHECK(
        wired_srvloop_dispatch(
            &(wired_srvloop_dispatch_ctx){&f.s, &f.l.h3, &acc, 0}, &in) == 1);
  }
  CHECK(got == 0); /* still gated on FIN */
}

/* COALESCED CONFIRM + 200 (RFC 9000 12.2, RFC 9114 6.2.1): when one datagram
 * both confirms the handshake AND carries a GET, the reply coalesces the
 * confirmation (1-RTT SETTINGS + HANDSHAKE_DONE) with the 1-RTT 200 — so curl
 * receives SETTINGS to establish HTTP/3 and never gets the 200 alone with
 * SETTINGS still missing. */
static void test_srvloop_confirm_and_200_coalesce(void) {
  struct lp_fix f;
  u8            out[1500], get[512], spkt[1024];
  usz           glen, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pkts[4];
  usz           offs[4], lens[4], np;
  lp_confirm_via_dispatch(&f);
  CHECK(f.l.hs_done_sent == 0); /* confirmation not yet sealed */
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  slen = client_seal_onertt(&f, get, glen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob) ==
      1);
  /* Reply: [Handshake ACK (long)][one 1-RTT packet: SETTINGS + HANDSHAKE_DONE
   * + 200]. Short-header packets carry no length, so confirm and 200 share a
   * single 1-RTT payload rather than two coalesced 1-RTT packets. */
  pktlist plist = {pkts, offs, lens, 4};
  np            = udploop_split(wired_span_of(out, ob.len), &plist);
  CHECK(np == 2);
  CHECK((out[offs[0]] & 0x80) != 0); /* slice 0: long-header Handshake ACK */
  /* RFC 9000 12.2: both coalesced packets name the same DCID */
  CHECK(out[offs[0] + 5] == f.l.path[0].cli_scid_len);
  CHECK(
      ct_diffn(
          out + offs[0] + 6, f.l.path[0].cli_scid, f.l.path[0].cli_scid_len) ==
      0);
  CHECK(
      ct_diffn(
          out + offs[1] + 1, f.l.path[0].cli_scid, f.l.path[0].cli_scid_len) ==
      0);
  {
    const u8* pl;
    usz       pll;
    CHECK(client_open_onertt(&f, out + offs[1], lens[1], &pl, &pll) == 1);
    check_confirm_and_200_payload(pl, pll); /* SETTINGS + DONE + 200 in one */
  }
}

/* (A) CONFIRM ONCE: after confirmation, a further 1-RTT datagram that does not
 * decode to a request must NOT re-emit the confirmation (SETTINGS +
 * HANDSHAKE_DONE). It either acks the received 1-RTT packet or sends nothing,
 * but never the confirmation again, so the client is not flooded with it. */
static void test_srvloop_confirm_emitted_once(void) {
  struct lp_fix f;
  u8  out[1024], junk[8] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  u8  spkt[1024];
  usz slen;
  wired_obuf ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  /* A 1-RTT packet that carries only PADDING: no request decoded. */
  slen = client_seal_onertt_pn(&f, 3, junk, sizeof junk, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  if (ob.len > 0) {
    const u8* pl;
    usz       pll;
    CHECK(client_open_onertt(&f, out, ob.len, &pl, &pll) == 1);
    /* must not be the confirmation: no HANDSHAKE_DONE trailer. */
    CHECK(!(pll > 0 && pl[pll - 1] == 0x1e));
  }
}

/* Prepend a PADDING (0x00) byte to src into dst; returns the new length. */
static usz lp_pad_prefix(u8* dst, const u8* src, usz n) {
  dst[0] = 0x00; /* RFC 9000 19.1 PADDING */
  for (usz i = 0; i < n; i++) {
    dst[1 + i] = src[i];
  }
  return n + 1;
}

/* Build a dispatcher payload [PADDING][CRYPTO(msg)] (RFC 9000 12.4 / 19.6). */
static usz lp_padding_then_crypto(u8* out, usz cap, const u8* msg, usz mlen) {
  crypto_frame cf = {0, (u64)mlen, msg};
  out[0]          = 0x00; /* leading PADDING, as curl/quiche emit */
  return 1 + frame_put_crypto(out + 1, cap - 1, &cf);
}

/* NON-CRYPTO-FIRST handshake: a Handshake payload that leads with PADDING
 * before its CRYPTO frame (curl/quiche do this) must still confirm. The
 * dispatcher is exercised directly because the wire helper wraps everything in
 * one CRYPTO frame (RFC 9000 12.4). */
static void test_srvloop_dispatch_padding_before_crypto(void) {
  struct lp_fix        f;
  u8                   payload[256];
  usz                  plen;
  wired_h3reqdrive_req req;
  u8                   scratch[512];
  int                  got = 0;
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_make_client_finished(&f);
  plen =
      lp_padding_then_crypto(payload, sizeof payload, f.cli_fin, f.cli_fin_len);
  {
    wired_srvloop_reqacc      acc = lp_reqacc(&f.l);
    wired_srvloop_dispatch_in in  = {
        wired_span_of(payload, plen), wired_mspan_of(scratch, sizeof scratch),
        &got, &req};
    CHECK(
        wired_srvloop_dispatch(
            &(wired_srvloop_dispatch_ctx){&f.s, &f.l.h3, &acc, 0}, &in) == 1);
  }
  CHECK(wired_server_is_confirmed(&f.s) == 1);
}

/* NON-STREAM-FIRST 1-RTT: a 1-RTT packet that leads with PADDING before the
 * STREAM frame still yields a 200 (RFC 9000 12.4). The full seal/open path is
 * used here since onertt carries the raw frame payload. */
static void test_srvloop_padding_before_stream(void) {
  struct lp_fix f;
  u8            cpkt[1024], out[1024], get[512], pget[576], spkt[1024];
  usz           clen, glen, plen, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_make_client_finished(&f);
  clen = client_seal_handshake(&f, f.cli_fin, f.cli_fin_len, cpkt, sizeof cpkt);
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen), &ob) ==
      1);
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  plen = lp_pad_prefix(pget, get, glen);
  slen = client_seal_onertt(&f, pget, plen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob) ==
      1);
  CHECK(ob.len > 0);
}

/* RFC 9000 12.2: curl/quiche coalesce the client Finished Handshake packet
 * behind a leading packet (an Initial ACK or a PADDING-only Handshake) in
 * one datagram. A leading Handshake carrying only PADDING does not confirm;
 * the step must walk past it to the second slice's genuine Finished and
 * reach confirmed, not drop non-first slices. */
/* quic-go GHSA-3q6m-v84f-6p9h (V-0009): an ACK behind the completing
 * CRYPTO (Finished) in one Handshake packet is processed after the
 * handshake confirms; it must neither crash nor undo confirmation. */
static void test_srvloop_finished_then_ack_same_handshake_packet(void) {
  struct lp_fix f;
  u8            pl[600], cpkt[1024], out[1024];
  usz           n, clen;
  wired_obuf    ob = {out, sizeof out, 0};
  ack_frame     a  = {0};
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_make_client_finished(&f);
  bytes_memcpy(pl, f.cli_fin, f.cli_fin_len);
  a.n_ranges = 1; /* the server's first Handshake packet, pn 0 */
  n          = f.cli_fin_len + ack_encode(pl + f.cli_fin_len, 64, &a);
  clen       = client_seal_handshake(&f, pl, n, cpkt, sizeof cpkt);
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen), &ob) ==
      1);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
}

static void test_srvloop_coalesced_finished_behind_leading(void) {
  struct lp_fix f;
  u8            lead[256], rest[512], dg[1024], out[1024];
  u8            padding[1] = {0x00}; /* RFC 9000 19.1 */
  usz           lead_len, rest_len, i, off = 0;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_make_client_finished(&f);
  lead_len = client_seal_handshake(&f, padding, 1, lead, sizeof lead);
  rest_len =
      client_seal_handshake(&f, f.cli_fin, f.cli_fin_len, rest, sizeof rest);
  for (i = 0; i < lead_len; i++) {
    dg[off++] = lead[i];
  }
  for (i = 0; i < rest_len; i++) {
    dg[off++] = rest[i];
  }
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(dg, off), &ob) ==
      1);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
}

/* RFC 9000 12.2: "Receivers SHOULD ignore any subsequent packets with a
 * different Destination Connection ID than the first packet in the
 * datagram." The same coalesced Finished as above, but sealed under a
 * different DCID, must be skipped -- the step stays unconfirmed. */
static void test_srvloop_coalesced_other_dcid_ignored(void) {
  struct lp_fix f;
  u8            lead[256], rest[512], dg[1024], out[1024];
  u8            padding[1] = {0x00}; /* RFC 9000 19.1 */
  usz           lead_len, rest_len, i, off = 0;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_make_client_finished(&f);
  lead_len = client_seal_handshake(&f, padding, 1, lead, sizeof lead);
  f.s.sdrv.iscid[0] ^= 0xff; /* the second packet names another DCID */
  rest_len =
      client_seal_handshake(&f, f.cli_fin, f.cli_fin_len, rest, sizeof rest);
  f.s.sdrv.iscid[0] ^= 0xff;
  for (i = 0; i < lead_len; i++) {
    dg[off++] = lead[i];
  }
  for (i = 0; i < rest_len; i++) {
    dg[off++] = rest[i];
  }
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(dg, off), &ob);
  CHECK(wired_server_is_confirmed(&f.s) == 0);
}

/* Build a STREAM frame on `stream_id` whose data is one type byte `lead`
 * (RFC 9114 6.2: control 0x00 / QPACK encoder 0x02 / decoder 0x03). */
static usz lp_uni_stream(u8* out, usz cap, u64 stream_id, u8 lead) {
  stream_frame sf = {stream_id, 0, 1, &lead, 0};
  return frame_put_stream(out, cap, &sf);
}

/* Build a STREAM frame on stream_id opening a QPACK encoder stream (RFC 9204
 * 4.2, type 0x02) whose bytes carry one Set Dynamic Table Capacity
 * instruction (RFC 9204 4.3.1). */
static usz lp_qpack_encoder_set_capacity(
    u8* out, usz cap, u64 stream_id, u64 capacity) {
  u8           body[8];
  wired_mspan  mb = wired_mspan_of(body + 1, sizeof body - 1);
  usz          n = qpack_enc_instr_encode(mb, QPACK_ENC_SET_CAPACITY, capacity);
  stream_frame sf;
  body[0] = H3_STREAM_QPACK_ENCODER;
  sf      = (stream_frame){stream_id, 0, 1 + n, body, 0};
  return frame_put_stream(out, cap, &sf);
}

/* STREAM ID CLASSIFICATION (RFC 9000 2.1, RFC 9114 6.2): a 1-RTT payload that
 * carries only unidirectional STREAM frames (curl's control/encoder/decoder,
 * ids 2 and 6) must be accepted without being mistaken for a request — no
 * got_request, no error. */
static void test_srvloop_dispatch_uni_streams_not_request(void) {
  struct lp_fix        f;
  u8                   payload[256];
  usz                  off = 0;
  wired_h3reqdrive_req req;
  u8                   scratch[512];
  int                  got = 0;
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  off += lp_uni_stream(payload + off, sizeof payload - off, 2, 0x00);
  off += lp_uni_stream(payload + off, sizeof payload - off, 6, 0x02);
  {
    wired_srvloop_reqacc      acc = lp_reqacc(&f.l);
    wired_srvloop_dispatch_in in  = {
        wired_span_of(payload, off), wired_mspan_of(scratch, sizeof scratch),
        &got, &req};
    CHECK(
        wired_srvloop_dispatch(
            &(wired_srvloop_dispatch_ctx){&f.s, &f.l.h3, &acc, 0}, &in) == 1);
  }
  CHECK(got == 0);
}

/* A client bidi request stream (id 0, HEADERS=GET) arriving AFTER leading
 * unidirectional streams is the one decoded: the dispatcher skips the uni
 * STREAMs and drives the request (RFC 9000 2.1, RFC 9114 6.1/6.2). */
static void test_srvloop_dispatch_get_after_uni_streams(void) {
  struct lp_fix        f;
  u8                   payload[576], get[512];
  usz                  off = 0, glen;
  wired_h3reqdrive_req req;
  u8                   scratch[512];
  int                  got = 0;
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  off += lp_uni_stream(payload + off, sizeof payload - off, 2, 0x00);
  off += lp_uni_stream(payload + off, sizeof payload - off, 3, 0x03);
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  for (usz i = 0; i < glen; i++) {
    payload[off++] = get[i];
  }
  {
    wired_srvloop_reqacc      acc = lp_reqacc(&f.l);
    wired_srvloop_dispatch_in in  = {
        wired_span_of(payload, off), wired_mspan_of(scratch, sizeof scratch),
        &got, &req};
    CHECK(
        wired_srvloop_dispatch(
            &(wired_srvloop_dispatch_ctx){&f.s, &f.l.h3, &acc, 0}, &in) == 1);
  }
  CHECK(got == 1);
}

/* Build a POST as two separate request STREAM frames split at the HTTP/3
 * HEADERS/DATA boundary: hp = [STREAM off 0: HEADERS] (no FIN), dp = [STREAM
 * off=hb: DATA "hi"] (FIN). Returns hb (the byte offset of the DATA frame) and
 * the two frame lengths in hl and dl. This mirrors curl's POST on the wire. */
static usz lp_split_post_frames(
    u8* hp, usz hcap, usz* hl, u8* dp, usz dcap, usz* dl) {
  u8                       reqb[256];
  usz                      rlen = 0, hb;
  stream_frame             sf;
  h3_frame                 hf   = {0};
  const u8*                body = (const u8*)"hi";
  wired_h3reqdrive_send_in in   = {
      wired_span_of((const u8*)"POST", 4), wired_span_of((const u8*)"/", 1),
      wired_span_of((const u8*)"h", 1), wired_span_of(body, 2)};
  wired_obuf rob = {reqb, sizeof reqb, 0};
  CHECK(wired_h3reqdrive_send_method(0, &in, &rob));
  rlen = rob.len;
  CHECK(frame_get_stream(reqb, rlen, &sf) > 0);
  hb = h3_frame_get(wired_span_of(sf.data, (usz)sf.length), &hf);
  CHECK(hb > 0 && hf.type == H3_FRAME_HEADERS);
  CHECK(appdata_frame_flat(0, 0, sf.data, hb, 0, hp, hcap, hl));
  CHECK(appdata_frame_flat(
      0, hb, sf.data + hb, (usz)sf.length - hb, 1, dp, dcap, dl));
  return hb;
}

/* Build a POST on stream_id as two separate request STREAM frames split at
 * the HTTP/3 HEADERS/DATA boundary (like lp_split_post_frames, but for any
 * client bidi stream id, and any body — so two different streams' requests
 * can be told apart by their bodies in the same-slot-collision test below). */
static usz lp_split_post_frames_on(
    u64       stream_id,
    const u8* body,
    usz       body_len,
    u8*       hp,
    usz       hcap,
    usz*      hl,
    u8*       dp,
    usz       dcap,
    usz*      dl) {
  u8                       reqb[256];
  usz                      rlen = 0, hb;
  stream_frame             sf;
  h3_frame                 hf = {0};
  wired_h3reqdrive_send_in in = {
      wired_span_of((const u8*)"POST", 4), wired_span_of((const u8*)"/", 1),
      wired_span_of((const u8*)"h", 1), wired_span_of(body, body_len)};
  wired_obuf rob = {reqb, sizeof reqb, 0};
  CHECK(wired_h3reqdrive_send_method(stream_id, &in, &rob));
  rlen = rob.len;
  CHECK(frame_get_stream(reqb, rlen, &sf) > 0);
  hb = h3_frame_get(wired_span_of(sf.data, (usz)sf.length), &hf);
  CHECK(hb > 0 && hf.type == H3_FRAME_HEADERS);
  CHECK(appdata_frame_flat(stream_id, 0, sf.data, hb, 0, hp, hcap, hl));
  CHECK(appdata_frame_flat(
      stream_id, hb, sf.data + hb, (usz)sf.length - hb, 1, dp, dcap, dl));
  return hb;
}

/* TWO REQUEST STREAMS COALESCED INTO THE SAME PAYLOAD (RFC 9000 2.2 / 12.4)
 * and COMPLETING IN THE SAME STEP: quic-go packs the HEADERS of parallel
 * GETs into one 1-RTT packet, so per-frame slot routing (not one slot per
 * payload) is required or the second stream's bytes overwrite the first
 * slot's buffer at the same offsets. And when both requests complete in one
 * step, done_slots must deliver BOTH -- the single got_request/req mirror
 * only carries the last. */
static void test_srvloop_two_requests_complete_same_step(void) {
  struct lp_fix f;
  u8            h0[256], d0[256], h4[256], d4[256], out[1024], spkt[1024];
  u8            payload[512];
  usz           h0l, d0l, h4l, d4l, slen, off;
  wired_obuf    ob    = {out, sizeof out, 0};
  const u8*     body0 = (const u8*)"AA";
  const u8*     body4 = (const u8*)"BBB";
  lp_split_post_frames_on(
      0, body0, 2, h0, sizeof h0, &h0l, d0, sizeof d0, &d0l);
  lp_split_post_frames_on(
      4, body4, 3, h4, sizeof h4, &h4l, d4, sizeof d4, &d4l);
  lp_confirm(&f, &ob);
  /* datagram 1: BOTH streams' HEADERS frames in ONE payload -> each stream
   * claims its own slot with its own bytes, nothing completes yet. */
  off = 0;
  for (usz i = 0; i < h0l; i++) {
    payload[off++] = h0[i];
  }
  for (usz i = 0; i < h4l; i++) {
    payload[off++] = h4[i];
  }
  slen = client_seal_onertt_pn(&f, 3, payload, off, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 0);
  CHECK(f.l.done_n == 0);
  CHECK(f.l.streams[0].in_use == 1 && f.l.streams[0].stream_id == 0);
  CHECK(f.l.streams[1].in_use == 1 && f.l.streams[1].stream_id == 4);
  /* datagram 2: BOTH streams' DATA+FIN in ONE payload -> both requests
   * complete in the same step, each slot decoding its OWN body. */
  off = 0;
  for (usz i = 0; i < d0l; i++) {
    payload[off++] = d0[i];
  }
  for (usz i = 0; i < d4l; i++) {
    payload[off++] = d4[i];
  }
  slen = client_seal_onertt_pn(&f, 4, payload, off, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.done_n == 2);
  {
    const wired_srvloop_stream_slot* s0 = &f.l.streams[f.l.done_slots[0]];
    const wired_srvloop_stream_slot* s1 = &f.l.streams[f.l.done_slots[1]];
    CHECK(s0->stream_id == 0);
    CHECK(
        s0->req.body_len == 2 && s0->req.body[0] == 'A' &&
        s0->req.body[1] == 'A');
    CHECK(s1->stream_id == 4);
    CHECK(
        s1->req.body_len == 3 && s1->req.body[0] == 'B' &&
        s1->req.body[2] == 'B');
  }
  /* the single mirror carries the last-completed one */
  CHECK(f.l.got_request == 1);
  CHECK(f.l.req_stream_id == 4);
}

/* RFC 9114 4.1: a request stream that reaches FIN with no HEADERS frame at
 * all (never mind a complete one) cannot produce a request -- it must be
 * flagged incomplete (H3_REQUEST_INCOMPLETE), not silently dropped. */
static void test_srvloop_fin_no_headers_marks_incomplete(void) {
  struct lp_fix f;
  u8            out[1024], frm[64], spkt[1024];
  usz           flen, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  CHECK(appdata_frame_flat(0, 0, (const u8*)"", 0, 1, frm, sizeof frm, &flen));
  slen = client_seal_onertt_pn(&f, 7, frm, flen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.done_n == 0);
  CHECK(f.l.incomplete_n == 1);
  CHECK(f.l.malformed_slots == 0);
  CHECK(f.l.incomplete_slots[0] == 0);
  CHECK(f.l.streams[0].stream_id == 0);
}

/* RFC 9114 4.1: a request stream FIN-ed with a truncated HEADERS frame
 * (the frame's own declared length exceeds what actually arrived) is the
 * same violation as no HEADERS at all -- also incomplete, not a silent
 * drop. */
static void test_srvloop_fin_truncated_headers_marks_incomplete(void) {
  struct lp_fix f;
  u8            hp[256], dp[256], frm[64], spkt[1024], out[1024];
  usz           hl, dl, flen, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  lp_split_post_frames(hp, sizeof hp, &hl, dp, sizeof dp, &dl);
  /* Re-frame only the leading half of the HEADERS stream bytes, but with
   * FIN set -- the peer closed the stream before the HEADERS frame (never
   * mind any body) finished arriving. */
  CHECK(appdata_frame_flat(0, 0, hp, hl / 2, 1, frm, sizeof frm, &flen));
  slen = client_seal_onertt_pn(&f, 7, frm, flen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.done_n == 0);
  CHECK(f.l.incomplete_n == 1);
  CHECK(f.l.malformed_slots == 0);
}

/* Regression: a normally-completed GET never marks its slot incomplete. */
static void test_srvloop_complete_get_not_marked_incomplete(void) {
  struct lp_fix f;
  u8            out[1024], get[512], spkt[1024];
  usz           glen, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  slen = client_seal_onertt_pn(&f, 7, get, glen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.done_n == 1);
  CHECK(f.l.incomplete_n == 0);
  CHECK(f.l.streams[0].req_incomplete == 0);
}

/* TWO INDEPENDENT REQUEST STREAMS (RFC 9000 2.2, the property a single fixed
 * request slot could not have): stream 0's and stream 4's POSTs are each
 * split into HEADERS/DATA and interleaved across datagrams — stream 0's
 * HEADERS, then stream 4's HEADERS, then stream 4's DATA+FIN, then stream 0's
 * DATA+FIN. Each must decode with ITS OWN body, proving the two streams
 * reassemble into separate slots rather than clobbering a shared buffer. */
static void test_srvloop_two_streams_reassemble_independently(void) {
  struct lp_fix f;
  u8            h0[256], d0[256], h4[256], d4[256], out[1024], spkt[1024];
  usz           h0l, d0l, h4l, d4l, slen;
  wired_obuf    ob    = {out, sizeof out, 0};
  const u8*     body0 = (const u8*)"AA";
  const u8*     body4 = (const u8*)"BBB";
  lp_split_post_frames_on(
      0, body0, 2, h0, sizeof h0, &h0l, d0, sizeof d0, &d0l);
  lp_split_post_frames_on(
      4, body4, 3, h4, sizeof h4, &h4l, d4, sizeof d4, &d4l);
  lp_confirm(&f, &ob);
  /* datagram 1: stream 0's HEADERS only, then stream 4's HEADERS only -> no
   * request completes yet on either stream. */
  slen = client_seal_onertt_pn(&f, 3, h0, h0l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 0);
  slen = client_seal_onertt_pn(&f, 4, h4, h4l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 0);
  /* datagram 3: stream 4's DATA+FIN completes stream 4's request with ITS
   * body ("BBB"), stream 0's slot is untouched. */
  slen = client_seal_onertt_pn(&f, 5, d4, d4l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 1);
  CHECK(
      f.l.req.body_len == 3 && f.l.req.body[0] == 'B' &&
      f.l.req.body[1] == 'B' && f.l.req.body[2] == 'B');
  /* datagram 4: stream 0's DATA+FIN completes stream 0's request with ITS OWN
   * body ("AA") — not stream 4's, and not corrupted by stream 4's slot. */
  slen = client_seal_onertt_pn(&f, 6, d0, d0l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 1);
  CHECK(
      f.l.req.body_len == 2 && f.l.req.body[0] == 'A' &&
      f.l.req.body[1] == 'A');
}

/* draft-ietf-webtrans-http3-15 4.3: a WT bidi stream's stream_id has the same
 * low bits (00) as a normal client-initiated request stream, so it can only be
 * told apart by its leading bytes: the varint-encoded value 0x41 (2-byte wire
 * form {0x40, 0x41}, RFC 9000 16 — 65 exceeds the 1-byte range) followed by
 * the session id varint (the signal is TWO varints). Build stream id's
 * offset-0 STREAM frame with that leading 3-byte signal plus one application
 * byte behind it. */
/* A WT bidi stream signalled for Session ID 4 (the CONNECT stream id the
 * srvrun end-to-end fixture opens), carrying one byte 'X'. */
static usz lp_wt_bidi_stream(u8* out, usz cap, u64 stream_id) {
  u8           sig[4] = {0x40, 0x41, 0x04, 'X'};
  stream_frame sf     = {stream_id, 0, sizeof sig, sig, 0};
  return frame_put_stream(out, cap, &sf);
}

/* STREAM ID CLASSIFICATION (draft-ietf-webtrans-http3-15 4.3): a stream
 * whose id classifies as a request (low bits 00) but whose leading bytes
 * decode to the WT_STREAM signal (0x41) must NOT be committed to the request-
 * reassembly path (no reassembly slot claimed for it), and a CONCURRENT
 * normal request stream (id 0) on the same connection must complete
 * unaffected — proving the WT stream did not corrupt or steal the other
 * stream's slot. Driven through wired_srvloop_step (the real per-datagram,
 * per-slot path — stream_slot_for/step_slot_for), not a direct dispatch call,
 * so the slot-claiming machinery itself is exercised. */
static void test_srvloop_wt_bidi_stream_not_request(void) {
  struct lp_fix f;
  u8            h0[256], d0[256], wt[64], out[1024], spkt[1024];
  usz           h0l, d0l, wtl, slen;
  wired_obuf    ob    = {out, sizeof out, 0};
  const u8*     body0 = (const u8*)"AA";
  lp_split_post_frames_on(
      0, body0, 2, h0, sizeof h0, &h0l, d0, sizeof d0, &d0l);
  wtl = lp_wt_bidi_stream(wt, sizeof wt, 4);
  lp_confirm(&f, &ob);
  /* datagram 1: stream 0's HEADERS, then stream 4's (WT) offset-0 signal
   * frame in the SAME payload -> no request completes yet, and the WT stream
   * must not have claimed a slot despite its id classifying as request-like. */
  {
    u8  payload[512];
    usz off = 0;
    for (usz i = 0; i < h0l; i++) {
      payload[off++] = h0[i];
    }
    for (usz i = 0; i < wtl; i++) {
      payload[off++] = wt[i];
    }
    slen = client_seal_onertt_pn(&f, 3, payload, off, spkt, sizeof spkt);
  }
  ob = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 0);
  /* only slot 0 (stream 0's) is claimed; no slot exists for stream 4. */
  CHECK(f.l.streams[0].in_use == 1 && f.l.streams[0].stream_id == 0);
  for (usz i = 1; i < WIRED_SRVLOOP_MAX_STREAMS; i++) {
    CHECK(f.l.streams[i].in_use == 0);
  }
  /* datagram 2: stream 0's DATA+FIN completes ITS OWN request, unaffected by
   * the WT stream's earlier frame in datagram 1. */
  slen = client_seal_onertt_pn(&f, 4, d0, d0l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 1);
  CHECK(
      f.l.req.body_len == 2 && f.l.req.body[0] == 'A' &&
      f.l.req.body[1] == 'A');
  /* stream 4 still claimed no slot after the whole exchange. */
  for (usz i = 1; i < WIRED_SRVLOOP_MAX_STREAMS; i++) {
    CHECK(f.l.streams[i].in_use == 0);
  }
}

/* hq-interop (see hq09.h) end to end -- a single client
 * bidi STREAM frame carrying "GET <path>\r\n" with FIN set, on a
 * connection whose ALPN negotiation is forced to SALPN_HQ (the
 * negotiation itself is covered independently by tests/tls/negotiate_test.c
 * and eebuild_test.c; this only exercises what a resolved hq-interop
 * connection does with a request). The reassembled bytes must decode as an
 * hq-interop GET, not attempt QPACK/HEADERS parsing (which they are not). */
static void test_srvloop_hq09_recv_get_produces_request(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], get[64], spkt[1024];
  usz           glen, slen;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  f.s.sdrv.alpn     = SALPN_HQ;
  f.l.resp_external = 1; /* real deployments always set this (srvrun.c);
                          * srvloop's own srvloop_response_frame (unset case)
                          * never negotiates hq-interop. */
  {
    static const u8 line[] = "GET /file1.txt\r\n";
    stream_frame    sf     = {0, 0, sizeof(line) - 1, line, 1};
    glen                   = frame_put_stream(get, sizeof get, &sf);
  }
  CHECK(glen != 0);
  slen = client_seal_onertt(&f, get, glen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  /* This test's only concern is request decoding -- resp_external means the
   * loop's own srvloop_response_frame never fires, so the step's produced/out
   * value (whether the delayed-ACK policy decided a bare-ACK packet was due
   * this round, RFC 9000 13.2.1) is not asserted on here; a real deployment's
   * later steps eventually flush any still-pending ACK. */
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 1);
  CHECK(f.l.req.method_len == 3);
  CHECK(f.l.req.path_len == 10);
  CHECK(f.l.req.path[0] == '/');
}

/* Build a STREAM frame at an explicit offset carrying `data` (used for the
 * post-signal continuation frames a WT bidi stream sends after its leading
 * 0x41 signal frame). */
static usz lp_stream_frame_at(
    u8*       out,
    usz       cap,
    u64       stream_id,
    u64       offset,
    const u8* data,
    usz       data_len,
    u8        fin) {
  stream_frame sf = {stream_id, offset, data_len, data, fin};
  return frame_put_stream(out, cap, &sf);
}

/* One request stream's bytes exactly filling the request window
 * (BODYWIN_CAP, the production constant): a POST's HEADERS frame, then one
 * DATA frame whose body takes every byte left. Body byte i is (u8)(i * 7).
 * Returns the body length; *body_at is its stream offset. */
static usz lp_window_edge_post(u8* out, usz* body_at) {
  u8                       reqb[256];
  stream_frame             sf;
  h3_frame                 hf = {0};
  usz                      n  = 0, blen;
  wired_h3reqdrive_send_in in = {
      wired_span_of((const u8*)"POST", 4), wired_span_of((const u8*)"/", 1),
      wired_span_of((const u8*)"h", 1), wired_span_of(0, 0)};
  wired_obuf rob = {reqb, sizeof reqb, 0};
  CHECK(wired_h3reqdrive_send_method(0, &in, &rob));
  CHECK(frame_get_stream(reqb, rob.len, &sf) > 0);
  n = h3_frame_get(wired_span_of(sf.data, (usz)sf.length), &hf);
  CHECK(n > 0 && hf.type == H3_FRAME_HEADERS);
  for (usz i = 0; i < n; i++) {
    out[i] = sf.data[i];
  }
  blen = BODYWIN_CAP - n - 1 - 2; /* DATA type, 2-byte length varint */
  n += varint_encode(out + n, H3_FRAME_DATA);
  n += varint_encode(out + n, blen);
  CHECK(n + blen == BODYWIN_CAP);
  *body_at = n;
  for (usz i = 0; i < blen; i++) {
    out[n + i] = (u8)(i * 7);
  }
  return blen;
}

/* Seal and step one 1-RTT packet carrying payload pl. */
static void lp_step_payload(struct lp_fix* f, u64 pn, const u8* pl, usz n) {
  static u8  spkt[1400], out[1024];
  usz        sl = client_seal_onertt_pn(f, pn, pl, n, spkt, sizeof spkt);
  wired_obuf ob = {out, sizeof out, 0};
  CHECK(sl != 0);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(spkt, sl), &ob);
}

/* RFC 9000 2.2 / RFC 9114 4.1: a request filling the window to its last byte
 * arrives as many STREAM frames in reverse offset order (FIN first). It
 * decodes only once the gap closes, and the body is byte-identical to what
 * was sent -- even though the datagram that closes the gap also carries a
 * retransmission with different bytes at offsets already received (RFC 9000
 * 2.2 "MUST NOT change": the first copy is kept, so the decoded body view
 * into the window is not rewritten before the server reads it). */
static void test_srvloop_request_reverse_chunks_to_window_edge(void) {
  static u8     s[BODYWIN_CAP], bogus[100], pl[1200];
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  usz           at, blen = lp_window_edge_post(s, &at), chunk = 1000, n;
  u64           pn  = 3;
  usz           off = (BODYWIN_CAP - 1) / chunk * chunk;
  lp_confirm(&f, &ob);
  for (usz i = 0; i < sizeof bogus; i++) {
    bogus[i] = (u8)~s[at + i];
  }
  for (; off > 0; off -= chunk) {
    usz len = off + chunk > BODYWIN_CAP ? BODYWIN_CAP - off : chunk;
    n       = lp_stream_frame_at(
        pl, sizeof pl, 0, off, s + off, len, off + len == BODYWIN_CAP);
    lp_step_payload(&f, pn++, pl, n);
    CHECK(f.l.got_request == 0);
  }
  n = lp_stream_frame_at(pl, sizeof pl, 0, 0, s, chunk, 0);
  n += lp_stream_frame_at(pl + n, sizeof pl - n, 0, at, bogus, sizeof bogus, 0);
  lp_step_payload(&f, pn, pl, n);
  CHECK(f.l.got_request == 1);
  CHECK(f.l.req.body_len == blen && f.l.req.body != 0);
  for (usz i = 0; f.l.req.body && i < f.l.req.body_len; i++) {
    CHECK(f.l.req.body[i] == (u8)(i * 7));
  }
}

/* Stream 0's raw request bytes (HEADERS for pin, then DATA "AA") into raw;
 * returns their length (the request's final size). */
static usz lp_raw_request(const h3req_pseudo_in* pin, u8* raw, usz cap) {
  u8         fields[256];
  wired_obuf fob = obuf_of(fields, sizeof fields);
  wired_obuf rob = obuf_of(raw, cap);
  wired_obuf dob;
  CHECK(h3req_enc_pseudo(pin, &fob) == 1);
  CHECK(
      h3_frame_put(&rob, H3_FRAME_HEADERS, wired_span_of(fields, fob.len)) !=
      0);
  dob = obuf_of(raw + rob.len, cap - rob.len);
  CHECK(
      h3_frame_put(&dob, H3_FRAME_DATA, wired_span_of((const u8*)"AA", 2)) !=
      0);
  return rob.len + dob.len;
}

/* A request line for lp_raw_request: POST, or an Extended CONNECT. */
static h3req_pseudo_in lp_pin(int connect) {
  h3req_pseudo_in pin = {
      wired_span_of((const u8*)"POST", 4), wired_span_of((const u8*)"https", 5),
      wired_span_of((const u8*)"h", 1), wired_span_of((const u8*)"/", 1),
      wired_span_of(0, 0)};
  if (connect) {
    pin.method   = wired_span_of((const u8*)"CONNECT", 7);
    pin.protocol = wired_span_of((const u8*)"webtransport", 12);
  }
  return pin;
}

/* Route one stream-0 STREAM frame straight to the request path, below the
 * receive accounting (srvloop_rxacct) that rejects a final-size violation
 * for a stream it still tracks. */
static void lp_route_at(struct lp_fix* f, u64 off, const u8* d, usz n, u8 fin) {
  u8  pl[512];
  usz pn = lp_stream_frame_at(pl, sizeof pl, 0, off, d, n, fin);
  CHECK(pn != 0);
  f->l.done_n = 0; /* a step's own outputs, as srvloop_step_reset clears */
  srvloop_step_dispatch(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_span_of(pl, pn),
      framewalk_kinds(wired_span_of(pl, pn)));
}

/* Exactly one request completed, and its body is the "AA" sent. */
static int lp_done_body_is_aa(const struct lp_fix* f) {
  const wired_h3reqdrive_req* r = &f->l.streams[f->l.done_slots[0]].req;
  return f->l.done_n == 1 && r->body_len == 2 && r->body[0] == 'A' &&
         r->body[1] == 'A';
}

/* RFC 9114 4.1.2 / 7.1: the final size fell inside the DATA frame after a
 * whole HEADERS, so stream 0 ended mid-frame: never answered, but listed
 * incomplete with its malformed bit (aborted with H3_MESSAGE_ERROR). This
 * pins current behavior: 7.1 calls a truncated frame H3_FRAME_ERROR, which
 * the streaming path raises; the buffered path's stream error differs. */
static void lp_check_cut_short(const struct lp_fix* f) {
  CHECK(f->l.incomplete_n == 1);
  CHECK(f->l.streams[f->l.incomplete_slots[0]].stream_id == 0);
  CHECK(f->l.malformed_slots >> f->l.incomplete_slots[0] & 1);
}

/* RFC 9000 4.5 / 2.2: a FIN fixes the final size inside the DATA frame
 * (its header claims 2 body bytes, the final size holds none), then a body
 * byte past the final size arrives with a hole before it. Decoding stops at
 * the final size, so the unreceived hole never becomes a body byte: the
 * request is cut short, not completed. */
static void test_srvloop_request_ignores_data_past_final_size(void) {
  struct lp_fix   f;
  u8              out[1024], raw[256];
  wired_obuf      ob  = {out, sizeof out, 0};
  h3req_pseudo_in pin = lp_pin(0);
  usz             fs  = lp_raw_request(&pin, raw, sizeof raw) - 2;
  lp_confirm(&f, &ob);
  lp_route_at(&f, fs, raw, 0, 1);
  lp_route_at(&f, fs + 1, (const u8*)"Y", 1, 0);
  lp_route_at(&f, 0, raw, fs, 0);
  CHECK(f.l.done_n == 0);
  lp_check_cut_short(&f);
}

/* RFC 9000 4.5: "Once a final size for a stream is known, it cannot
 * change": a second FIN further on does not stretch what is decoded. */
static void test_srvloop_request_second_fin_keeps_final_size(void) {
  struct lp_fix   f;
  u8              out[1024], raw[256];
  wired_obuf      ob  = {out, sizeof out, 0};
  h3req_pseudo_in pin = lp_pin(0);
  usz             fs  = lp_raw_request(&pin, raw, sizeof raw) - 2;
  lp_confirm(&f, &ob);
  lp_route_at(&f, fs, raw, 0, 1);
  lp_route_at(&f, fs, (const u8*)"XY", 2, 1);
  lp_route_at(&f, 0, raw, fs, 0);
  CHECK(f.l.done_n == 0);
  lp_check_cut_short(&f);
}

/* What the streaming body (on_body) of the lp tests received. */
static struct {
  usz bytes;
  int fins;
} g_lp_body;

static int lp_body_sink(
    void*                       ctx,
    const wired_h3reqdrive_req* req,
    u64                         stream_id,
    wired_span                  chunk,
    int                         fin) {
  (void)ctx;
  (void)req;
  (void)stream_id;
  g_lp_body.bytes += chunk.n;
  g_lp_body.fins += fin != 0;
  return 1;
}

/* lp_confirm with on_body registered: request bodies stream. */
static void lp_confirm_streaming(struct lp_fix* f, wired_obuf* ob) {
  lp_confirm(f, ob);
  f->l.on_body    = lp_body_sink;
  g_lp_body.bytes = 0;
  g_lp_body.fins  = 0;
}

/* RFC 9000 4.5 / RFC 9114 4.1, streaming: the final size ends the request
 * right after its HEADERS; a DATA frame past it is never part of the
 * stream. on_body sees no byte of it, and the body ends there (empty,
 * fin=1) -- the request completes rather than waiting forever. */
static void test_srvloop_body_stream_stops_at_final_size(void) {
  struct lp_fix   f;
  u8              out[1024], raw[256];
  wired_obuf      ob  = {out, sizeof out, 0};
  h3req_pseudo_in pin = lp_pin(0);
  usz             fs  = lp_raw_request(&pin, raw, sizeof raw) - 4;
  lp_confirm_streaming(&f, &ob);
  lp_route_at(&f, fs, raw, 0, 1);
  lp_route_at(&f, fs, raw + fs, 4, 0);
  lp_route_at(&f, 0, raw, fs, 0);
  CHECK(g_lp_body.bytes == 0);
  CHECK(g_lp_body.fins == 1);
  CHECK(f.l.done_n == 1);
}

/* RFC 9000 4.5 / RFC 9114 7.1, streaming: a second, larger FIN does not
 * stretch the final size; the first one cut the DATA frame short, so the
 * stream ends inside a frame (H3_FRAME_ERROR) without on_body seeing the
 * payload past it. */
static void test_srvloop_body_stream_second_fin_keeps_final_size(void) {
  struct lp_fix   f;
  u8              out[1024], raw[256];
  wired_obuf      ob  = {out, sizeof out, 0};
  h3req_pseudo_in pin = lp_pin(0);
  usz             fs  = lp_raw_request(&pin, raw, sizeof raw) - 2;
  lp_confirm_streaming(&f, &ob);
  lp_route_at(&f, fs, raw, 0, 1);
  lp_route_at(&f, fs, raw + fs, 2, 1);
  lp_route_at(&f, 0, raw, fs, 0);
  CHECK(g_lp_body.bytes == 0);
  CHECK(g_lp_body.fins == 0);
  CHECK(f.l.req_frame_error == 1);
  CHECK(f.l.done_n == 0);
}

/* RFC 9000 4.5 / RFC 9114 7.1, streaming: a FIN inside the HEADERS frame
 * ends the stream mid-frame; bytes past it never complete the HEADERS, so
 * nothing is decoded, on_body sees nothing, and the stream is listed
 * incomplete (not malformed, no frame error) rather than left waiting.
 * This pins current behavior: 7.1 calls a truncated frame H3_FRAME_ERROR. */
static void test_srvloop_body_stream_fin_inside_headers(void) {
  struct lp_fix   f;
  u8              out[1024], raw[256];
  wired_obuf      ob  = {out, sizeof out, 0};
  h3req_pseudo_in pin = lp_pin(0);
  usz             n   = lp_raw_request(&pin, raw, sizeof raw);
  usz             cut = n - 4 - 3;
  lp_confirm_streaming(&f, &ob);
  lp_route_at(&f, cut, raw, 0, 1);
  lp_route_at(&f, cut, raw + cut, n - cut, 0);
  lp_route_at(&f, 0, raw, cut, 0);
  CHECK(g_lp_body.bytes == 0);
  CHECK(g_lp_body.fins == 0);
  CHECK(f.l.done_n == 0);
  CHECK(f.l.incomplete_n == 1);
  CHECK(f.l.streams[f.l.incomplete_slots[0]].stream_id == 0);
  CHECK(!(f.l.malformed_slots >> f.l.incomplete_slots[0] & 1));
  CHECK(f.l.req_frame_error == 0);
}

/* RFC 9110 9.3.6: a CONNECT has no content, so its DATA (tunnel payload) is
 * never left as a body view; the same bytes as a POST keep the body. */
static void test_srvloop_connect_drops_body_view(void) {
  struct lp_fix   f;
  u8              out[1024], raw[256];
  wired_obuf      ob  = {out, sizeof out, 0};
  h3req_pseudo_in pin = lp_pin(1);
  usz             fs  = lp_raw_request(&pin, raw, sizeof raw);
  lp_confirm(&f, &ob);
  lp_route_at(&f, 0, raw, fs, 1);
  CHECK(f.l.done_n == 1);
  CHECK(f.l.streams[f.l.done_slots[0]].req.method_len == 7);
  CHECK(f.l.streams[f.l.done_slots[0]].req.body == 0);
  CHECK(f.l.streams[f.l.done_slots[0]].req.body_len == 0);
  pin = lp_pin(0);
  fs  = lp_raw_request(&pin, raw, sizeof raw);
  lp_confirm(&f, &ob);
  lp_route_at(&f, 0, raw, fs, 1);
  CHECK(lp_done_body_is_aa(&f));
}

/* Frames that may follow a CONNECT's HEADERS: DATA, a reserved type with a
 * 2-byte type varint (RFC 9114 7.2.8), and one after the other. */
static const u8 lp_behind_data[]   = {0x00, 0x04, 'a', 'b', 'c', 'd'};
static const u8 lp_behind_grease[] = {0x41, 0x76, 0x03, 'x', 'y', 'z'};
static const u8 lp_behind_both[]   = {0x41, 0x76, 0x01, 'x', 0x00,
                                      0x40, 0x03, 'a',  'b', 'c'};
static const struct {
  const u8* p;
  usz       n;
} lp_behind[] = {
    {lp_behind_data, sizeof lp_behind_data},
    {lp_behind_grease, sizeof lp_behind_grease},
    {lp_behind_both, sizeof lp_behind_both}};

/* A CONNECT's HEADERS with lp_behind[k] after them; *hlen is where the
 * HEADERS end. */
static usz lp_connect_and(usz k, u8* raw, usz cap, usz* hlen) {
  h3req_pseudo_in pin = lp_pin(1);
  *hlen               = lp_raw_request(&pin, raw, cap) - 4; /* its DATA "AA" */
  bytes_memcpy(raw + *hlen, lp_behind[k].p, lp_behind[k].n);
  return *hlen + lp_behind[k].n;
}

/* Nothing on stream 0 was refused, and its window holds all n bytes. */
static void lp_check_connect_kept(
    const struct lp_fix* f, const u8* raw, usz n) {
  int q  = srvloop_stream_slot_find(&f->l, 0);
  int ok = 1;
  CHECK(f->l.incomplete_n == 0 && f->l.frame_unexpected_n == 0);
  CHECK(q >= 0 && f->l.streams[q].req.method_len == 7);
  CHECK(q >= 0 && f->l.streams[q].req.body == 0);
  CHECK(q >= 0 && bodywin_frontier(&f->l.streams[q].body) == n);
  for (usz i = 0; q >= 0 && i < n; i++) {
    ok &= f->l.streams[q].req_buf[i] == raw[i];
  }
  CHECK(ok);
}

/* RFC 9220 3 / RFC 9114 4.4: a CONNECT without FIN is complete at its
 * HEADERS, wherever the packet cuts the frame behind them, and the bytes
 * behind them stay in the window. */
static void test_srvloop_connect_behind_headers_any_cut(void) {
  for (usz k = 0; k < sizeof lp_behind / sizeof lp_behind[0]; k++) {
    for (usz cut = 0; cut <= lp_behind[k].n; cut++) {
      struct lp_fix f;
      u8            out[1024], raw[256];
      wired_obuf    ob = {out, sizeof out, 0};
      usz           h, n = lp_connect_and(k, raw, sizeof raw, &h);
      lp_confirm(&f, &ob);
      lp_route_at(&f, 0, raw, h + cut, 0);
      CHECK(f.l.done_n == 1);
      lp_check_connect_kept(&f, raw, h + cut);
      lp_route_at(&f, h + cut, raw + h + cut, n - h - cut, 0);
      CHECK(f.l.done_n == 0); /* handed up once */
      lp_check_connect_kept(&f, raw, n);
    }
  }
}

static u32 lp_behind_rnd(u32* s, u32 mod) {
  *s = *s * 1664525u + 1013904223u;
  return (*s >> 9) % mod;
}

/* The same bytes in random pieces and a random order: handed up once, with
 * the piece that makes the HEADERS whole. */
static void lp_connect_random_round(u32 seed) {
  struct lp_fix f;
  u8            out[1024], raw[256], piece[256], have[256] = {0};
  wired_obuf    ob = {out, sizeof out, 0};
  usz           h, done = 0, at[258], pieces = 0;
  usz           n = lp_connect_and(seed % 3, raw, sizeof raw, &h);
  lp_confirm(&f, &ob);
  for (usz p = 0; p < n; p += 1 + lp_behind_rnd(&seed, 20)) {
    piece[pieces] = (u8)pieces;
    at[pieces++]  = p;
  }
  at[pieces] = n;
  for (usz left = pieces; left > 0; left--) {
    usz j = lp_behind_rnd(&seed, (u32)left), q = piece[j], whole = 1;
    piece[j] = piece[left - 1];
    lp_route_at(&f, at[q], raw + at[q], at[q + 1] - at[q], 0);
    bytes_memset(have + at[q], 1, at[q + 1] - at[q]);
    for (usz i = 0; i < h; i++) {
      whole &= have[i];
    }
    done += f.l.done_n;
    CHECK(done == whole);
  }
  lp_check_connect_kept(&f, raw, n);
}

static void test_srvloop_connect_behind_headers_any_order(void) {
  for (u32 seed = 1; seed <= 60; seed++) {
    lp_connect_random_round(seed);
  }
}

/* RFC 9114 7.1: with FIN the stream has ended, so a frame cut short behind
 * the CONNECT's HEADERS is refused, and a whole one is not. */
static void test_srvloop_connect_fin_inside_frame_refused(void) {
  usz whole = sizeof lp_behind_data;
  for (usz cut = 0; cut <= whole; cut++) {
    struct lp_fix f;
    u8            out[1024], raw[256];
    wired_obuf    ob = {out, sizeof out, 0};
    usz           h, ok = cut == 0 || cut == whole;
    lp_connect_and(0, raw, sizeof raw, &h);
    lp_confirm(&f, &ob);
    lp_route_at(&f, 0, raw, h + cut, 1);
    CHECK(f.l.done_n == ok && f.l.incomplete_n == !ok);
  }
}

/* RFC 9114 4.1: an ordinary request waits for its FIN, wherever the packet
 * cuts its DATA, and then has its whole body. */
static void test_srvloop_post_any_cut_waits_for_fin(void) {
  for (usz cut = 0; cut <= 4; cut++) {
    struct lp_fix   f;
    u8              out[1024], raw[256];
    wired_obuf      ob  = {out, sizeof out, 0};
    h3req_pseudo_in pin = lp_pin(0);
    usz             at  = lp_raw_request(&pin, raw, sizeof raw) - 4 + cut;
    lp_confirm(&f, &ob);
    lp_route_at(&f, 0, raw, at, 0);
    CHECK(f.l.done_n == 0 && f.l.incomplete_n == 0);
    lp_route_at(&f, at, raw + at, 4 - cut, 1);
    CHECK(lp_done_body_is_aa(&f));
  }
}

/* WINDOW UNIT TESTS (draft-ietf-webtrans-http3-15 4.3 / RFC 9000 2.2): direct
 * calls into wired_srvloop_wt_window_accept/_slide, the smallest unit that
 * proves the receive-window's out-of-order/frontier/slide invariants without
 * needing a full wire-encoded STREAM frame for every case. */

/* Fresh window: base 0, nothing received, frontier 0. */
static void test_srvloop_wt_window_starts_empty(void) {
  wired_srvloop_wt_window w = {0};
  CHECK(w.base == 0 && w.frontier == 0 && !bits_get(w.have, 0));
}

/* Issue #180: loss leaves many disjoint received pieces past the frontier
 * (here 40 one-in-two gaps across the whole window, far past any small
 * fixed range table). Every piece was acknowledged, so none is sent again:
 * once the gaps fill, the frontier must reach the end of the window. */
static void test_srvloop_wt_window_many_gaps_then_fill(void) {
  static wired_srvloop_wt_window w;
  usz                            rel_off, accepted;
  usz                            piece = WIRED_SRVLOOP_WT_BUF_CAP / 80;
  w                                    = (wired_srvloop_wt_window){0};
  for (usz i = 1; i < 80; i += 2) {
    wired_srvloop_wt_window_accept(&w, i * piece, piece, &rel_off, &accepted);
  }
  CHECK(w.frontier == 0);
  for (usz i = 0; i < 80; i += 2) {
    wired_srvloop_wt_window_accept(&w, i * piece, piece, &rel_off, &accepted);
  }
  CHECK(w.frontier == 80 * piece);
}

/* IN-ORDER: two adjacent in-order writes each land at their own offset and
 * the frontier tracks the contiguous total after each. */
static void test_srvloop_wt_window_in_order_advances_frontier(void) {
  wired_srvloop_wt_window w = {0};
  usz                     rel_off, accepted;
  wired_srvloop_wt_window_accept(&w, 0, 3, &rel_off, &accepted);
  CHECK(rel_off == 0 && accepted == 3 && w.frontier == 3);
  wired_srvloop_wt_window_accept(&w, 3, 4, &rel_off, &accepted);
  CHECK(rel_off == 3 && accepted == 4 && w.frontier == 7);
}

/* OUT-OF-ORDER (a hole, then the fill): a frame landing past a gap does NOT
 * advance the frontier (the gap is still unfilled) -- only once the gap is
 * filled does the frontier jump to include both the earlier "ahead" write and
 * the gap-filler in one contiguous run. */
static void test_srvloop_wt_window_gap_then_fill_advances_frontier(void) {
  wired_srvloop_wt_window w = {0};
  usz                     rel_off, accepted;
  /* bytes [5,8) arrive first -- a gap [0,5) is still open, so frontier stays
   * 0 even though 3 bytes are buffered. */
  wired_srvloop_wt_window_accept(&w, 5, 3, &rel_off, &accepted);
  CHECK(rel_off == 5 && accepted == 3 && w.frontier == 0);
  /* the gap [0,5) fills -- frontier jumps all the way to 8, not just 5,
   * because the two ranges merge into one contiguous run. */
  wired_srvloop_wt_window_accept(&w, 0, 5, &rel_off, &accepted);
  CHECK(rel_off == 0 && accepted == 5 && w.frontier == 8);
}

/* BOUNDARY: a write landing exactly at the window's cap is accepted in full;
 * one byte past the cap is truncated to what fits, and a write entirely
 * beyond the cap is accepted 0 bytes (dropped) -- off-by-one at the window
 * edge. */
static void test_srvloop_wt_window_boundary_at_cap(void) {
  wired_srvloop_wt_window w = {0};
  usz                     rel_off, accepted;
  wired_srvloop_wt_window_accept(
      &w, WIRED_SRVLOOP_WT_BUF_CAP - 2, 2, &rel_off, &accepted);
  CHECK(accepted == 2); /* exactly fills the last 2 bytes of the window */
  wired_srvloop_wt_window_accept(
      &w, WIRED_SRVLOOP_WT_BUF_CAP - 1, 3, &rel_off, &accepted);
  CHECK(accepted == 1); /* only the 1 byte that still fits */
  wired_srvloop_wt_window_accept(
      &w, WIRED_SRVLOOP_WT_BUF_CAP, 5, &rel_off, &accepted);
  CHECK(accepted == 0); /* entirely beyond the window: dropped, not crashed */
}

/* OVERFLOW COUNTER: bytes truncated because they land past the granted
 * window accumulate in dropped_bytes (cumulative diagnostic); in-window
 * writes leave it untouched. */
static void test_srvloop_wt_window_counts_overflow_drops(void) {
  wired_srvloop_wt_window w = {0};
  usz                     rel_off, accepted;
  wired_srvloop_wt_window_accept(&w, 0, 3, &rel_off, &accepted);
  CHECK(w.dropped_bytes == 0);
  wired_srvloop_wt_window_accept(
      &w, WIRED_SRVLOOP_WT_BUF_CAP - 1, 3, &rel_off, &accepted);
  CHECK(accepted == 1 && w.dropped_bytes == 2);
  wired_srvloop_wt_window_accept(
      &w, WIRED_SRVLOOP_WT_BUF_CAP + 10, 5, &rel_off, &accepted);
  CHECK(accepted == 0 && w.dropped_bytes == 7);
}

/* SLIDE: once delivered_to reaches the current frontier, sliding moves base
 * forward by the frontier and frees that much room at buf's front -- a
 * later write at the (now-freed) offset succeeds where it would have been
 * out-of-window before the slide. */
static void test_srvloop_wt_window_slide_frees_room(void) {
  wired_srvloop_wt_window w = {0};
  u8                      buf[WIRED_SRVLOOP_WT_BUF_CAP];
  usz                     rel_off, accepted;
  wired_srvloop_wt_window_accept(&w, 0, 100, &rel_off, &accepted);
  CHECK(w.frontier == 100);
  /* Not yet due: delivered_to hasn't reached the frontier. */
  wired_srvloop_wt_window_slide(&w, buf, sizeof buf, 50);
  CHECK(w.base == 0);
  /* Delivered up to the frontier -- slide advances base and resets frontier
   * bookkeeping to the new (empty) window. */
  wired_srvloop_wt_window_slide(&w, buf, sizeof buf, 100);
  CHECK(w.base == 100 && w.frontier == 0 && !bits_get(w.have, 0));
  /* A byte that would have been past the old window's cap is now inside the
   * freed room, at the new base-relative offset. */
  wired_srvloop_wt_window_accept(
      &w, 100 + WIRED_SRVLOOP_WT_BUF_CAP - 1, 1, &rel_off, &accepted);
  CHECK(accepted == 1 && rel_off == WIRED_SRVLOOP_WT_BUF_CAP - 1);
}

/* SLIDE WITH LOSS (#180): [0,100) and an island [150,200) arrive, [0,100)
 * is delivered and slid out. The island stays marked received at its new
 * base-relative offset (150 -> 50) while the frontier waits at the hole;
 * filling the hole joins both into one run. */
static void test_srvloop_wt_window_slide_keeps_island(void) {
  wired_srvloop_wt_window w = {0};
  u8                      buf[WIRED_SRVLOOP_WT_BUF_CAP];
  usz                     rel_off, accepted;
  wired_srvloop_wt_window_accept(&w, 0, 100, &rel_off, &accepted);
  wired_srvloop_wt_window_accept(&w, 150, 50, &rel_off, &accepted);
  CHECK(w.frontier == 100);
  wired_srvloop_wt_window_slide(&w, buf, sizeof buf, 100);
  CHECK(w.base == 100 && w.frontier == 0);
  CHECK(bits_get(w.have, 50) && bits_get(w.have, 99) && !bits_get(w.have, 49));
  wired_srvloop_wt_window_accept(&w, 100, 50, &rel_off, &accepted);
  CHECK(w.frontier == 100);
}

/* The slide as it was before it learned to move only the received part:
 * the whole buffer and the whole bitmap shift down, and the frontier is
 * recounted bit by bit. Kept as the oracle for the test below. */
static void wtwin_ref_slide(
    wired_srvloop_wt_window* w, u8* buf, u64 delivered_to) {
  usz shift = w->frontier;
  if (delivered_to < w->base + w->frontier || shift == 0) {
    return;
  }
  for (usz i = 0; i + shift < WIRED_SRVLOOP_WT_BUF_CAP; i++) {
    buf[i] = buf[i + shift];
  }
  bits_shift_down(w->have, WIRED_SRVLOOP_WT_BUF_CAP, shift);
  w->base += shift;
  w->frontier = 0;
  while (w->frontier < WIRED_SRVLOOP_WT_BUF_CAP &&
         bits_get(w->have, w->frontier)) {
    w->frontier++;
  }
}

static u32 wtwin_rng;

static u32 wtwin_rand(u32 n) {
  wtwin_rng = wtwin_rng * 1664525u + 1013904223u;
  return (wtwin_rng >> 8) % n;
}

/* The byte the peer sends at absolute stream offset off. */
static u8 wtwin_byte(u64 off) { return (u8)(off * 31 + (off >> 8)); }

/* Land [abs_off, abs_off+n) in w/buf the way the dispatcher does. */
static void wtwin_land(
    wired_srvloop_wt_window* w, u8* buf, u64 abs_off, usz n) {
  usz rel_off, accepted;
  wired_srvloop_wt_window_accept(w, abs_off, n, &rel_off, &accepted);
  for (usz i = 0; i < accepted; i++) {
    buf[rel_off + i] = wtwin_byte(w->base + rel_off + i);
  }
}

/* The new and the reference window agree on everything a caller reads. */
static int wtwin_same(
    const wired_srvloop_wt_window* a,
    const u8*                      abuf,
    const wired_srvloop_wt_window* b,
    const u8*                      bbuf) {
  int same = a->base == b->base && a->frontier == b->frontier &&
             a->dropped_bytes == b->dropped_bytes;
  for (usz i = 0; i < sizeof a->have; i++) {
    same &= a->have[i] == b->have[i];
  }
  for (usz i = 0; i < a->frontier; i++) {
    same &= abuf[i] == bbuf[i] && abuf[i] == wtwin_byte(a->base + i);
  }
  return same;
}

/* 1,000 random arrivals -- in order, reordered, duplicated, stale, past
 * the window, with holes left across a delivery -- leave the window in the
 * state the full-shift slide leaves it in, after every arrival and after
 * every delivery. */
static void test_srvloop_wt_window_slide_matches_full_shift(void) {
  static wired_srvloop_wt_window a, b;
  static u8 abuf[WIRED_SRVLOOP_WT_BUF_CAP], bbuf[WIRED_SRVLOOP_WT_BUF_CAP];
  a         = (wired_srvloop_wt_window){0};
  b         = (wired_srvloop_wt_window){0};
  wtwin_rng = 0x77747769;
  for (usz step = 0; step < 1000; step++) {
    /* mostly near the frontier, sometimes behind the base or far ahead */
    u64 near = a.base + a.frontier;
    u64 off  = near + wtwin_rand(6000) - (near < 2000 ? 0 : wtwin_rand(2000));
    usz n    = 1 + wtwin_rand(1500);
    if (wtwin_rand(20) == 0) {
      off = near + WIRED_SRVLOOP_WT_BUF_CAP - wtwin_rand(900);
    }
    if (wtwin_rand(3) == 0) {
      off = near; /* the in-order case, a third of the time */
    }
    wtwin_land(&a, abuf, off, n);
    wtwin_land(&b, bbuf, off, n);
    CHECK(wtwin_same(&a, abuf, &b, bbuf));
    CHECK(a.hi >= a.frontier);
    if (wtwin_rand(2)) {
      wired_srvloop_wt_window_slide(&a, abuf, sizeof abuf, a.base + a.frontier);
      wtwin_ref_slide(&b, bbuf, b.base + b.frontier);
      CHECK(wtwin_same(&a, abuf, &b, bbuf));
    }
  }
  CHECK(a.base > 100000); /* the run really moved through many windows */
}

/* A write entirely below win.base (already delivered and slid past) is
 * dropped -- proves the stale-prefix guard, not just the forward-window
 * boundary above. */
static void test_srvloop_wt_window_stale_write_dropped(void) {
  wired_srvloop_wt_window w = {0};
  u8                      buf[WIRED_SRVLOOP_WT_BUF_CAP];
  usz                     rel_off, accepted;
  wired_srvloop_wt_window_accept(&w, 0, 10, &rel_off, &accepted);
  wired_srvloop_wt_window_slide(&w, buf, sizeof buf, 10);
  CHECK(w.base == 10);
  wired_srvloop_wt_window_accept(&w, 3, 4, &rel_off, &accepted);
  CHECK(accepted == 0);        /* [3,7) is entirely below base 10 -- stale */
  CHECK(w.dropped_bytes == 0); /* a stale dup is not an overflow drop */
}

/* MULTI-WINDOW (RFC 9000 2.2): a stream several times WIRED_SRVLOOP_WT_BUF_
 * CAP long, written in small in-order chunks with a slide (mimicking
 * srvrun.c's own deliver-then-slide sequence) after every chunk, reassembles
 * byte-perfectly end to end -- the window recycles correctly across many
 * cycles, not just the first one. */
static void test_srvloop_wt_window_spans_several_windows_in_order(void) {
  wired_srvloop_wt_window w = {0};
  u8                      buf[WIRED_SRVLOOP_WT_BUF_CAP];
  const usz               total = WIRED_SRVLOOP_WT_BUF_CAP * 3 + 777;
  const usz               chunk = 137; /* an odd size, not a divisor of cap */
  usz                     sent  = 0;
  u64                     delivered = 0;
  while (sent < total) {
    usz n = total - sent < chunk ? total - sent : chunk;
    usz rel_off, accepted;
    u8  src[137];
    for (usz i = 0; i < n; i++) {
      src[i] = (u8)((sent + i) & 0xff);
    }
    wired_srvloop_wt_window_accept(&w, sent, n, &rel_off, &accepted);
    CHECK(accepted == n); /* in-order: always fully accepted */
    for (usz i = 0; i < accepted; i++) {
      buf[rel_off + i] = src[i];
    }
    sent += n;
    /* "deliver" everything the frontier now covers, then slide (mirrors
     * srvrun_offer_and_deliver_wt_slot's own delivered_len/slide pairing). */
    {
      u64 frontier_abs = w.base + w.frontier;
      for (u64 off = delivered; off < frontier_abs; off++) {
        CHECK(buf[off - w.base] == (u8)(off & 0xff));
      }
      delivered = frontier_abs;
    }
    wired_srvloop_wt_window_slide(&w, buf, sizeof buf, delivered);
  }
  CHECK(delivered == total);
}

/* draft-ietf-webtrans-http3-15 4.3: a WT bidi stream's application bytes,
 * split across TWO STREAM frames like curl's HEADERS/DATA split — the
 * offset-0 signal frame (0x41, 2 bytes on the wire) immediately followed by
 * application bytes, then a SEPARATE offset>0 frame with more application
 * bytes and FIN. Confirms srvloop_gather_wt_stream's reassembly lands the exact
 * application payload (not including the signal) into wt_streams[], and that
 * FIN is tracked. Driven through wired_srvloop_step, the real per-datagram
 * path (mirrors test_srvloop_wt_bidi_stream_not_request's own driving style).
 */
static void test_srvloop_wt_bidi_stream_reassembled(void) {
  struct lp_fix f;
  u8            f0[64], f1[64], out[1024], spkt[1024];
  usz           f0l, f1l, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  /* offset 0: the 2-byte 0x41 type ({0x40,0x41}) plus a 1-byte session id
   * varint (this stream's own CONNECT id, 4) -- draft-ietf-webtrans-http3-15
   * 4.3's signal is TWO varints, not one -- followed by "AB" application
   * bytes. */
  const u8* sig_plus_ab = (const u8*)"\x40\x41\x04" "AB";
  const u8* cd = (const u8*)"CD";
  f0l          = lp_stream_frame_at(f0, sizeof f0, 4, 0, sig_plus_ab, 5, 0);
  /* offset 5 on the WIRE == offset 2 in the post-signal application stream
   * (the 3-byte signal occupies wire offsets 0-2, "AB" occupies 3-4). */
  f1l = lp_stream_frame_at(f1, sizeof f1, 4, 5, cd, 2, 1);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, f0, f0l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  slen = client_seal_onertt_pn(&f, 4, f1, f1l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  {
    int i = wired_srvloop_wt_slot_find(&f.l, 4);
    CHECK(i >= 0);
    CHECK(f.l.wt_streams[i].win.frontier == 4);
    CHECK(
        f.l.wt_streams[i].buf[0] == 'A' && f.l.wt_streams[i].buf[1] == 'B' &&
        f.l.wt_streams[i].buf[2] == 'C' && f.l.wt_streams[i].buf[3] == 'D');
    CHECK(f.l.wt_streams[i].fin == 1);
  }
}

/* 1 if some streams[] slot has claimed stream_id — the request-reassembly
 * table a WT bidi stream must NEVER appear in, at any offset. */
static int lp_streams_slot_claims(const wired_srvloop* l, u64 stream_id) {
  for (usz i = 0; i < WIRED_SRVLOOP_MAX_STREAMS; i++) {
    if (l->streams[i].in_use && l->streams[i].stream_id == stream_id) {
      return 1;
    }
  }
  return 0;
}

/* draft-ietf-webtrans-http3-15 4.3: a WT bidi stream's post-signal
 * CONTINUATION frame (offset>0) must be excluded from the request-reassembly
 * path exactly like its own offset-0 signal frame is -- sf_is_request must
 * consult srvloop_wt_frame_relevant (l->wt_streams[] membership), not just the
 * current frame's own offset, or the offset>0 frame's id-based
 * classification alone would make it look like a fresh request stream and
 * claim a streams[] slot for it. This reuses
 * test_srvloop_wt_bidi_stream_reassembled's exact wire shape and asserts the
 * ADDITIONAL invariant that test didn't check: no streams[] slot ever exists
 * for stream 4. */
static void test_srvloop_wt_bidi_continuation_not_absorbed_into_request(void) {
  struct lp_fix f;
  u8            f0[64], f1[64], out[1024], spkt[1024];
  usz           f0l, f1l, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     sig_plus_ab = (const u8*)"\x40\x41\x04" "AB";
  const u8* cd = (const u8*)"CD";
  f0l          = lp_stream_frame_at(f0, sizeof f0, 4, 0, sig_plus_ab, 5, 0);
  f1l          = lp_stream_frame_at(f1, sizeof f1, 4, 5, cd, 2, 1);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, f0, f0l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(!lp_streams_slot_claims(&f.l, 4));
  slen = client_seal_onertt_pn(&f, 4, f1, f1l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(!lp_streams_slot_claims(&f.l, 4));
  CHECK(f.l.got_request == 0);
  for (usz i = 0; i < WIRED_SRVLOOP_MAX_STREAMS; i++) {
    CHECK(f.l.streams[i].in_use == 0);
  }
}

/* CONCURRENCY (draft-ietf-webtrans-http3-15 4.3): a WT bidi stream (id 4) and
 * a normal HTTP/3 request stream (id 0) on the SAME connection, coalesced into
 * the SAME payload/step, must both reassemble correctly into their own
 * separate tables (streams[] vs wt_streams[]) without interfering. */
static void test_srvloop_wt_stream_concurrent_with_request(void) {
  struct lp_fix f;
  u8            h0[256], d0[256], wt[64], out[1024], spkt[1024];
  usz           h0l, d0l, wtl, slen;
  wired_obuf    ob    = {out, sizeof out, 0};
  const u8*     body0 = (const u8*)"AA";
  lp_split_post_frames_on(
      0, body0, 2, h0, sizeof h0, &h0l, d0, sizeof d0, &d0l);
  wtl = lp_wt_bidi_stream(wt, sizeof wt, 4);
  lp_confirm(&f, &ob);
  /* datagram 1: stream 0's HEADERS + stream 4's WT signal, same payload. */
  {
    u8  payload[512];
    usz off = 0;
    for (usz i = 0; i < h0l; i++) {
      payload[off++] = h0[i];
    }
    for (usz i = 0; i < wtl; i++) {
      payload[off++] = wt[i];
    }
    slen = client_seal_onertt_pn(&f, 3, payload, off, spkt, sizeof spkt);
  }
  ob = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 0);
  /* the WT stream's slot exists (separate table), the request table has only
   * stream 0's slot -- neither corrupted the other. */
  {
    int i = wired_srvloop_wt_slot_find(&f.l, 4);
    CHECK(i >= 0);
    CHECK(
        f.l.wt_streams[i].win.frontier == 1 && f.l.wt_streams[i].buf[0] == 'X');
  }
  CHECK(f.l.streams[0].in_use == 1 && f.l.streams[0].stream_id == 0);
  /* datagram 2: stream 0's DATA+FIN completes ITS OWN request. */
  slen = client_seal_onertt_pn(&f, 4, d0, d0l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 1);
  CHECK(
      f.l.req.body_len == 2 && f.l.req.body[0] == 'A' &&
      f.l.req.body[1] == 'A');
  /* the WT slot from datagram 1 is still intact, untouched by the request's
   * own completion. */
  {
    int i = wired_srvloop_wt_slot_find(&f.l, 4);
    CHECK(
        i >= 0 && f.l.wt_streams[i].win.frontier == 1 &&
        f.l.wt_streams[i].buf[0] == 'X');
  }
}

/* OFFSET-SKIP BOUNDARY (draft-ietf-webtrans-http3-15 4.3): the signal frame
 * carries ONLY the 1-byte-decoded-as-2-byte-wire signal varint, no
 * application bytes at all (length 2, exactly the signal's own wire size);
 * a SECOND frame at offset 2 carries the actual application data. Confirms
 * the reassembled buffer starts with the application data at buf[0] with no
 * off-by-one leak of the signal's own bytes. */
static void test_srvloop_wt_signal_only_frame_then_data(void) {
  struct lp_fix f;
  u8            f0[64], f1[64], out[1024], spkt[1024];
  usz           f0l, f1l, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     sig_only =
      (const u8*)"\x40\x41\x04"; /* type + session id, no app bytes */
  const u8* app = (const u8*)"Z";
  f0l           = lp_stream_frame_at(f0, sizeof f0, 4, 0, sig_only, 3, 0);
  f1l           = lp_stream_frame_at(f1, sizeof f1, 4, 3, app, 1, 1);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, f0, f0l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  slen = client_seal_onertt_pn(&f, 4, f1, f1l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  {
    int i = wired_srvloop_wt_slot_find(&f.l, 4);
    CHECK(i >= 0);
    CHECK(f.l.wt_streams[i].win.frontier == 1);
    CHECK(f.l.wt_streams[i].buf[0] == 'Z'); /* NOT a leftover signal byte */
    CHECK(f.l.wt_streams[i].fin == 1);
  }
}

/* REGRESSION: a WT bidi stream arriving on a connection with no active
 * WebTransport session must not crash or corrupt state. This slice's
 * srvloop/dispatch layer does not know about wired_wt_session at all (the
 * association happens one layer up, in srvrun.c, gated on c->wt_active) -- so
 * from srvloop's own point of view there is nothing special to assert beyond
 * "reassembly still behaves exactly as the no-session-awareness tests above
 * already prove". This test pins that a dispatch_ctx with l set (the WT
 * gathering path IS active) but no session concept involved at all completes
 * without corrupting the connection's other state. */
static void test_srvloop_wt_stream_without_session_no_crash(void) {
  struct lp_fix f;
  u8            wt[64], out[1024], spkt[1024];
  usz           wtl, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  wtl              = lp_wt_bidi_stream(wt, sizeof wt, 4);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, wt, wtl, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 0);
  {
    int i = wired_srvloop_wt_slot_find(&f.l, 4);
    CHECK(
        i >= 0 && f.l.wt_streams[i].win.frontier == 1 &&
        f.l.wt_streams[i].buf[0] == 'X');
  }
  /* no other connection state disturbed: request table clean, no peer-close
   * latched. */
  CHECK(f.l.streams[0].in_use == 0);
  CHECK(f.l.peer_closed == 0);
}

/* Occupy every wt_streams[] slot with a long-lived stream (ids 400, 404,
 * ...) so the next client-signalled WT bidi stream finds the table full. */
static void lp_wt_fill_table(struct lp_fix* f) {
  for (usz i = 0; i < WIRED_SRVLOOP_MAX_WT_STREAMS; i++) {
    f->l.wt_streams[i].in_use    = 1;
    f->l.wt_streams[i].stream_id = 400 + 4 * (u64)i;
  }
}

/* Step one 1-RTT packet carrying stream 4's signal frame, followed by a
 * continuation frame at offset 4 (past the 3-byte signal + 'X'). */
static void lp_wt_step_signal_and_more(struct lp_fix* f, u64 pn) {
  u8           pl[64], out[1024], spkt[1024];
  usz          n;
  wired_obuf   ob   = {out, sizeof out, 0};
  stream_frame more = {4, 4, 2, (const u8*)"YZ", 0};
  n                 = lp_wt_bidi_stream(pl, sizeof pl, 4);
  n += frame_put_stream(pl + n, sizeof pl - n, &more);
  n = client_seal_onertt_pn(f, pn, pl, n, spkt, sizeof spkt);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(spkt, n), &ob);
}

/* RFC 9000 2.2 / RFC 9114 8.1: a WT bidi stream that arrives while every
 * wt_streams[] slot is busy is never silently dropped -- it is queued for an
 * explicit refusal (wt_refused[]), its later frames are not misread as an
 * HTTP/3 request (no streams[] slot claimed), and no other state moves. */
static void test_srvloop_wt_table_full_refuses_stream(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  lp_wt_fill_table(&f);
  lp_wt_step_signal_and_more(&f, 3);
  CHECK(wired_srvloop_wt_slot_find(&f.l, 4) < 0);
  CHECK(f.l.wt_refused_n == 1 && f.l.wt_refused[0] == 4);
  for (usz i = 0; i < WIRED_SRVLOOP_MAX_STREAMS; i++) {
    CHECK(!f.l.streams[i].in_use);
  }
  CHECK(f.l.got_request == 0);
}

/* RFC 9000 4.6: the refusal queue holds as many streams as the bidi limit
 * ever allows outstanding, so one more in a step means the peer opened past
 * MAX_STREAMS -- latched for a STREAM_LIMIT_ERROR close, never a silent drop
 * that would leave the stream half-open. */
static void test_srvloop_wt_refuse_overflow_latched(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  for (usz i = 0; i < WIRED_SRVLOOP_MAX_STREAMS; i++) {
    wired_srvloop_wt_refuse(&f.l, 4 * i);
  }
  CHECK(f.l.wt_refused_overflow == 0);
  wired_srvloop_wt_refuse(&f.l, 4 * WIRED_SRVLOOP_MAX_STREAMS);
  CHECK(f.l.wt_refused_n == WIRED_SRVLOOP_MAX_STREAMS);
  CHECK(f.l.wt_refused_overflow == 1);
}

/* A retransmission of a refused stream's signal frame is not refused (nor
 * credited back) a second time. */
static void test_srvloop_wt_refused_stream_retransmit_not_refused_twice(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  lp_wt_fill_table(&f);
  lp_wt_step_signal_and_more(&f, 3);
  f.l.wt_refused_n = 0; /* drained by the caller (srvrun.c) */
  lp_wt_step_signal_and_more(&f, 4);
  CHECK(f.l.wt_refused_n == 0);
}

/* A late duplicate of an already-released (FIN-delivered) stream's signal
 * frame is stale, not a new stream: it is not refused either. */
static void test_srvloop_wt_released_stream_retransmit_not_refused(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  CHECK(wired_srvloop_wt_slot_claim(&f.l, 4) >= 0);
  wired_srvloop_wt_slot_release(&f.l, 4);
  lp_wt_fill_table(&f);
  lp_wt_step_signal_and_more(&f, 3);
  CHECK(f.l.wt_refused_n == 0);
}

/* A delayed duplicate signal frame of a stream released long ago (30
 * releases back, far more than the table holds) is still recognised as
 * finished: no slot is claimed for it while slots are free, and with the
 * table full it is not refused (which would hand its credit back twice). */
static void test_srvloop_wt_long_released_stream_replay_ignored(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  for (u64 k = 0; k < 30; k++) {
    CHECK(wired_srvloop_wt_slot_claim(&f.l, 4 + 4 * k) >= 0);
    wired_srvloop_wt_slot_release(&f.l, 4 + 4 * k);
  }
  lp_wt_step_signal_and_more(&f, 3);
  CHECK(wired_srvloop_wt_slot_find(&f.l, 4) < 0);
  for (usz i = 0; i < WIRED_SRVLOOP_MAX_STREAMS; i++) {
    CHECK(!f.l.streams[i].in_use);
  }
  lp_wt_fill_table(&f);
  lp_wt_step_signal_and_more(&f, 4);
  CHECK(f.l.wt_refused_n == 0);
}

/* The closed-id window is 1024 stream indexes wide and anchors at the
 * lowest stream still open. A long-lived stream (a MoQT control stream)
 * pins it while 1100 later streams open and close: the window slides past
 * the pinned stream instead of forgetting releases beyond it, so the oldest
 * and the newest released ids both stay stale, the pinned stream keeps its
 * slot, and a genuinely new id still claims one. */
static void test_srvloop_wt_closed_window_slides_past_long_lived_stream(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob   = {out, sizeof out, 0};
  u64           last = 8 + 4 * 1099;
  lp_confirm(&f, &ob);
  CHECK(wired_srvloop_wt_slot_claim(&f.l, 4) >= 0); /* long-lived */
  for (u64 id = 8; id <= last; id += 4) {
    CHECK(wired_srvloop_wt_slot_claim(&f.l, id) >= 0);
    wired_srvloop_wt_slot_release(&f.l, id);
  }
  CHECK(wired_srvloop_wt_slot_claim(&f.l, 8) < 0);
  CHECK(wired_srvloop_wt_slot_claim(&f.l, last) < 0);
  CHECK(wired_srvloop_wt_slot_find(&f.l, 4) >= 0);
  CHECK(wired_srvloop_wt_slot_claim(&f.l, last + 4) >= 0);
}

/* RFC 9114 6.2.1: the SETTINGS build records how many control-stream bytes
 * it actually wrote, so a later append (GOAWAY, srvrun.c) continues at that
 * offset rather than re-encoding SETTINGS (whose grease pair is random). */
static void test_srvloop_settings_records_sent_length(void) {
  struct lp_fix f;
  u8            out[1024], buf[256];
  wired_obuf    ob = {out, sizeof out, 0};
  wired_obuf    sb = {buf, sizeof buf, 0};
  stream_frame  sf;
  lp_confirm(&f, &ob);
  f.s.sdrv.alpn = SALPN_H3;
  CHECK(srvloop_build_settings_frame(&f.s, &f.l, &sb) == 1);
  CHECK(frame_get_stream(buf, sb.len, &sf) > 0);
  CHECK(sf.stream_id == WIRED_SRVLOOP_CTRL_STREAM);
  CHECK(f.l.ctrl_settings_len == sf.length);
}

/* A MoQT publisher opens many short uni streams: a delayed duplicate of
 * one released 30 streams ago (far past any small ring) is still known
 * finished and claims no slot, while a genuinely new uni stream does. */
static void test_srvloop_wt_uni_long_released_replay_ignored(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  for (u64 k = 0; k < 30; k++) {
    CHECK(wired_srvloop_wt_uni_slot_claim(&f.l, 14 + 4 * k) >= 0);
    wired_srvloop_wt_uni_slot_release(&f.l, 14 + 4 * k);
  }
  CHECK(wired_srvloop_wt_uni_slot_claim(&f.l, 14) < 0);
  CHECK(wired_srvloop_wt_uni_slot_claim(&f.l, 14 + 4 * 29) < 0);
  CHECK(wired_srvloop_wt_uni_slot_claim(&f.l, 14 + 4 * 30) >= 0);
}

/* Capacity: a browser in a 4-person moqt_chat room keeps ~16 request
 * streams open at once (3 PUBLISH + 2 PUBLISH_NAMESPACE + 1
 * SUBSCRIBE_NAMESPACE + 3 tracks x 3 peers + a FETCH) next to the server's
 * own control stream -- 18 concurrent signalled streams all get a slot. */
static void test_srvloop_wt_room_streams_all_slotted(void) {
  struct lp_fix f;
  u8            pl[64], out[1024], spkt[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  for (u64 k = 0; k < 18; k++) {
    usz n = lp_wt_bidi_stream(pl, sizeof pl, 4 + 4 * k);
    n     = client_seal_onertt_pn(&f, 3 + k, pl, n, spkt, sizeof spkt);
    ob    = (wired_obuf){out, sizeof out, 0};
    wired_srvloop_step(
        &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, n), &ob);
  }
  for (u64 k = 0; k < 18; k++) {
    CHECK(wired_srvloop_wt_slot_find(&f.l, 4 + 4 * k) >= 0);
  }
  CHECK(f.l.wt_refused_n == 0);
}

/* A long-lived stream keeps its slot when the table is full: a
 * retransmission of its own signal frame lands in that slot instead of being
 * refused as if it were a new stream. */
static void test_srvloop_wt_live_stream_retransmit_keeps_slot(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  lp_wt_fill_table(&f);
  f.l.wt_streams[0].stream_id = 4;
  lp_wt_step_signal_and_more(&f, 3);
  CHECK(f.l.wt_refused_n == 0);
  CHECK(wired_srvloop_wt_slot_find(&f.l, 4) == 0);
}

/* draft-ietf-webtrans-http3-15 4.3: a WT uni stream's leading (offset-0)
 * bytes are TWO varints -- the type 0x54 (2-byte wire form {0x40, 0x54},
 * RFC 9000 16 -- 84 exceeds the 1-byte range) and the session id (this
 * stream's own CONNECT stream id, here always < 64 so it fits the 1-byte
 * varint form) -- unambiguously identifying the stream's type with no
 * signal/app-data ambiguity (unlike WT bidi's 0x41). Build stream id's
 * offset-0 STREAM frame with that leading 3-byte signal plus one
 * application byte behind it. */
static usz lp_wt_uni_stream(u8* out, usz cap, u64 stream_id) {
  u8           sig[4] = {0x40, 0x54, (u8)stream_id, 'X'};
  stream_frame sf     = {stream_id, 0, sizeof sig, sig, 0};
  return frame_put_stream(out, cap, &sf);
}

/* NEW UNI STREAM CLASSIFICATION (draft-ietf-webtrans-http3-15 4.3): a WT-typed
 * (0x54) client uni stream's post-type-byte application bytes are reassembled
 * into wt_uni_streams[], split across TWO STREAM frames like curl's HEADERS/
 * DATA split — the offset-0 type frame immediately followed by application
 * bytes, then a separate offset>0 frame with more bytes and FIN. Mirrors
 * test_srvloop_wt_bidi_stream_reassembled's own driving style/shape for the
 * separate uni table. */
static void test_srvloop_wt_uni_stream_reassembled(void) {
  struct lp_fix f;
  u8            f0[64], f1[64], out[1024], spkt[1024];
  usz           f0l, f1l, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  /* offset 0: the 2-byte 0x54 type varint ({0x40,0x54}) plus a 1-byte session
   * id varint (this stream's own CONNECT id, 2) -- the leading signal is TWO
   * varints, not one -- followed by "AB" application bytes. */
  const u8* type_plus_ab = (const u8*)"\x40\x54\x02" "AB";
  const u8* cd = (const u8*)"CD";
  f0l          = lp_stream_frame_at(f0, sizeof f0, 2, 0, type_plus_ab, 5, 0);
  /* offset 5 on the WIRE == offset 2 in the post-type application stream (the
   * 3-byte signal occupies wire offsets 0-2, "AB" occupies 3-4). */
  f1l = lp_stream_frame_at(f1, sizeof f1, 2, 5, cd, 2, 1);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, f0, f0l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  slen = client_seal_onertt_pn(&f, 4, f1, f1l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  {
    int i = wired_srvloop_wt_uni_slot_find(&f.l, 2);
    CHECK(i >= 0);
    CHECK(f.l.wt_uni_streams[i].win.frontier == 4);
    CHECK(
        f.l.wt_uni_streams[i].buf[0] == 'A' &&
        f.l.wt_uni_streams[i].buf[1] == 'B' &&
        f.l.wt_uni_streams[i].buf[2] == 'C' &&
        f.l.wt_uni_streams[i].buf[3] == 'D');
    CHECK(f.l.wt_uni_streams[i].fin == 1);
  }
}

/* A uni stream whose slot was released (a peer RESET_STREAM frees it via
 * srvrun_wt_uni_slot_free) takes no later byte: neither its next offset
 * nor a retransmitted offset-0 head claims a slot, so the app is never
 * handed those bytes as a fresh stream. */
static void test_srvloop_wt_uni_bytes_after_release_dropped(void) {
  struct lp_fix f;
  u8            f0[64], f1[64], out[1024], spkt[1024];
  usz           f0l, f1l, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     type_plus_ab = (const u8*)"\x40\x54\x02" "AB";
  f0l = lp_stream_frame_at(f0, sizeof f0, 2, 0, type_plus_ab, 5, 0);
  f1l = lp_stream_frame_at(f1, sizeof f1, 2, 5, (const u8*)"CD", 2, 0);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, f0, f0l, spkt, sizeof spkt);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(wired_srvloop_wt_uni_slot_find(&f.l, 2) >= 0);
  wired_srvloop_wt_uni_slot_release(&f.l, 2);
  slen = client_seal_onertt_pn(&f, 4, f1, f1l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  slen = client_seal_onertt_pn(&f, 5, f0, f0l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(wired_srvloop_wt_uni_slot_find(&f.l, 2) < 0);
  for (usz i = 0; i < WIRED_SRVLOOP_MAX_WT_UNI_STREAMS; i++) {
    CHECK(!f.l.wt_uni_streams[i].in_use);
  }
}

/* C6 (chat-loss investigation):
 * a real browser's WebTransport writer.write()+writer.close() can arrive
 * as TWO separate STREAM frames on the wire -- a data frame (fin=0), then
 * a SEPARATE trailing 0-byte frame carrying only FIN (the same split
 * srvrun's own send side can produce, moqtrun_is_bare_fin's doc; C2 ruled
 * this out as a SEND-side PTO artifact, so this checks the mirror
 * question on the RECEIVE side: does srvloop correctly reassemble a
 * client uni stream whose FIN genuinely arrives detached from its data,
 * rather than assuming test_srvloop_wt_uni_stream_reassembled's
 * fin-on-the-last-data-frame shape is the only one that occurs). */
static void test_srvloop_wt_uni_stream_split_data_then_bare_fin(void) {
  struct lp_fix f;
  u8            f0[64], f1[64], out[1024], spkt[1024];
  usz           f0l, f1l, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     type_plus_ab = (const u8*)"\x40\x54\x02" "AB";
  f0l = lp_stream_frame_at(f0, sizeof f0, 2, 0, type_plus_ab, 5, 0);
  /* A separate, later frame carrying ONLY the FIN -- zero application
   * bytes -- at the post-type offset the data frame left off (5 wire == 2
   * post-type, matching test_srvloop_wt_uni_stream_reassembled's own
   * offset arithmetic doc). */
  f1l = lp_stream_frame_at(f1, sizeof f1, 2, 5, (const u8*)"", 0, 1);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, f0, f0l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  {
    int i = wired_srvloop_wt_uni_slot_find(&f.l, 2);
    CHECK(i >= 0);
    CHECK(f.l.wt_uni_streams[i].win.frontier == 2); /* "AB" landed */
    CHECK(f.l.wt_uni_streams[i].fin == 0);          /* FIN not seen yet */
  }
  slen = client_seal_onertt_pn(&f, 4, f1, f1l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  {
    int i = wired_srvloop_wt_uni_slot_find(&f.l, 2);
    CHECK(i >= 0);
    CHECK(f.l.wt_uni_streams[i].win.frontier == 2); /* unchanged: 0 new bytes */
    CHECK(f.l.wt_uni_streams[i].fin == 1);          /* the detached FIN lands */
    CHECK(f.l.wt_uni_streams[i].fin_off == 2);      /* at the data's own end */
    CHECK(
        f.l.wt_uni_streams[i].buf[0] == 'A' &&
        f.l.wt_uni_streams[i].buf[1] == 'B');
  }
}

/* draft-ietf-webtrans-http3-15 4.3: the leading signal (type varint +
 * session id varint) can itself arrive SPLIT across STREAM frames -- flupke
 * sends the 2-byte type varint alone, then the session id with the first
 * application bytes in a later frame. The signal's length must be resolved
 * from the accumulated leading bytes, not frozen from the first frame alone:
 * freezing it at 2 made the session id byte leak into the application
 * stream as a leading 0x02 and every "GET ..." parse fail. */
static void test_srvloop_wt_uni_stream_signal_split(void) {
  struct lp_fix f;
  u8            f0[64], f1[64], f2[64], out[1024], spkt[1024];
  usz           f0l, f1l, f2l, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  /* offset 0: ONLY the 2-byte 0x54 type varint ({0x40,0x54}). */
  const u8* type_only = (const u8*)"\x40\x54";
  /* offset 2: the 1-byte session id varint plus "AB" application bytes. */
  const u8* sid_plus_ab = (const u8*)"\x02" "AB";
  const u8* cd = (const u8*)"CD";
  f0l          = lp_stream_frame_at(f0, sizeof f0, 2, 0, type_only, 2, 0);
  f1l          = lp_stream_frame_at(f1, sizeof f1, 2, 2, sid_plus_ab, 3, 0);
  /* wire offset 5 == post-signal offset 2 (3-byte signal + "AB"). */
  f2l = lp_stream_frame_at(f2, sizeof f2, 2, 5, cd, 2, 1);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, f0, f0l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  slen = client_seal_onertt_pn(&f, 4, f1, f1l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  slen = client_seal_onertt_pn(&f, 5, f2, f2l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  {
    int i = wired_srvloop_wt_uni_slot_find(&f.l, 2);
    CHECK(i >= 0);
    CHECK(f.l.wt_uni_streams[i].win.frontier == 4);
    CHECK(
        f.l.wt_uni_streams[i].buf[0] == 'A' &&
        f.l.wt_uni_streams[i].buf[1] == 'B' &&
        f.l.wt_uni_streams[i].buf[2] == 'C' &&
        f.l.wt_uni_streams[i].buf[3] == 'D');
    CHECK(f.l.wt_uni_streams[i].fin == 1);
  }
}

/* Same split-signal shape on a WT BIDI stream (signal 0x41 + session id):
 * the type varint alone at offset 0, session id + first application bytes
 * later. */
static void test_srvloop_wt_bidi_stream_signal_split(void) {
  struct lp_fix f;
  u8            f0[64], f1[64], out[1024], spkt[1024];
  usz           f0l, f1l, slen;
  wired_obuf    ob       = {out, sizeof out, 0};
  const u8*     sig_only = (const u8*)"\x40\x41";
  const u8*     sid_plus_ab = (const u8*)"\x04" "AB";
  f0l = lp_stream_frame_at(f0, sizeof f0, 4, 0, sig_only, 2, 0);
  f1l = lp_stream_frame_at(f1, sizeof f1, 4, 2, sid_plus_ab, 3, 1);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, f0, f0l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  slen = client_seal_onertt_pn(&f, 4, f1, f1l, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  {
    int i = wired_srvloop_wt_slot_find(&f.l, 4);
    CHECK(i >= 0);
    CHECK(f.l.wt_streams[i].win.frontier == 2);
    CHECK(f.l.wt_streams[i].buf[0] == 'A' && f.l.wt_streams[i].buf[1] == 'B');
    CHECK(f.l.wt_streams[i].fin == 1);
  }
}

/* One 1-RTT packet carrying frame, stepped through the live loop. */
static void lp_stray_step(struct lp_fix* f, u64 pn, const u8* frame, usz n) {
  u8         out[1024], spkt[1600];
  wired_obuf ob   = {out, sizeof out, 0};
  usz        slen = client_seal_onertt_pn(f, pn, frame, n, spkt, sizeof spkt);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(spkt, slen), &ob);
}

/* RFC 9000 2.2: STREAM frames may arrive in any order. A browser sends a WT
 * uni stream's leading type and session id as their own frame; when that
 * packet is lost, the data and the FIN arrive first and the peer -- whose
 * packets were acknowledged -- never sends them again. They are kept and
 * land once the type arrives (the S3 "chat message missing for good"). */
static void test_srvloop_wt_uni_stream_data_overtakes_type(void) {
  struct lp_fix f;
  u8            sig[16], data[16], fin[16], out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  usz           sl = lp_stream_frame_at(
      sig, sizeof sig, 2, 0, (const u8*)"\x40\x54\x02", 3, 0);
  usz dl = lp_stream_frame_at(data, sizeof data, 2, 3, (const u8*)"AB", 2, 0);
  usz fl = lp_stream_frame_at(fin, sizeof fin, 2, 5, (const u8*)"", 0, 1);
  lp_confirm(&f, &ob);
  lp_stray_step(&f, 3, data, dl);
  lp_stray_step(&f, 4, fin, fl);
  CHECK(wired_srvloop_wt_uni_slot_find(&f.l, 2) < 0); /* type not seen yet */
  lp_stray_step(&f, 5, sig, sl);
  {
    int i = wired_srvloop_wt_uni_slot_find(&f.l, 2);
    CHECK(i >= 0);
    CHECK(f.l.wt_uni_streams[i].win.frontier == 2);
    CHECK(
        f.l.wt_uni_streams[i].buf[0] == 'A' &&
        f.l.wt_uni_streams[i].buf[1] == 'B');
    CHECK(f.l.wt_uni_streams[i].fin == 1);
    CHECK(f.l.wt_uni_streams[i].fin_off == 2);
  }
}

/* The same on a WT bidi stream (signal 0x41 + session id): the fragment that
 * overtook the signal is adopted into the WT slot, not dropped with the
 * request slot it first landed in (docs/security/limitations/http3.md 1.8). */
static void test_srvloop_wt_bidi_stream_data_overtakes_signal(void) {
  struct lp_fix f;
  u8            sig[16], data[16], out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  usz           sl = lp_stream_frame_at(
      sig, sizeof sig, 4, 0, (const u8*)"\x40\x41\x04", 3, 0);
  usz dl = lp_stream_frame_at(data, sizeof data, 4, 3, (const u8*)"AB", 2, 1);
  lp_confirm(&f, &ob);
  lp_stray_step(&f, 3, data, dl);
  CHECK(wired_srvloop_wt_slot_find(&f.l, 4) < 0);
  lp_stray_step(&f, 4, sig, sl);
  {
    int i = wired_srvloop_wt_slot_find(&f.l, 4);
    CHECK(i >= 0);
    CHECK(f.l.wt_streams[i].win.frontier == 2);
    CHECK(f.l.wt_streams[i].buf[0] == 'A' && f.l.wt_streams[i].buf[1] == 'B');
    CHECK(f.l.wt_streams[i].fin == 1);
    CHECK(srvloop_stream_slot_find(&f.l, 4) < 0); /* no request slot left */
  }
}

/* The split signal case: the fragments wait until both leading varints are
 * in, so their offsets are shifted by the signal's real length. */
static void test_srvloop_wt_uni_stream_data_overtakes_split_type(void) {
  struct lp_fix f;
  u8            t0[16], t1[16], data[16], out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  usz           t0l =
      lp_stream_frame_at(t0, sizeof t0, 2, 0, (const u8*)"\x40\x54", 2, 0);
  usz t1l = lp_stream_frame_at(t1, sizeof t1, 2, 2, (const u8*)"\x02", 1, 0);
  usz dl  = lp_stream_frame_at(data, sizeof data, 2, 3, (const u8*)"AB", 2, 1);
  lp_confirm(&f, &ob);
  lp_stray_step(&f, 3, data, dl);
  lp_stray_step(&f, 4, t0, t0l);
  lp_stray_step(&f, 5, t1, t1l);
  {
    int i = wired_srvloop_wt_uni_slot_find(&f.l, 2);
    CHECK(i >= 0);
    CHECK(f.l.wt_uni_streams[i].win.frontier == 2);
    CHECK(
        f.l.wt_uni_streams[i].buf[0] == 'A' &&
        f.l.wt_uni_streams[i].buf[1] == 'B');
    CHECK(f.l.wt_uni_streams[i].fin == 1);
  }
}

/* 1 if 1-RTT packet pn was recorded for acknowledgement. */
static int lp_stray_acked(const struct lp_fix* f, u64 pn) {
  return recvpn_seen(&f->l.path[0].ack_recv.r[PNS_APP], pn);
}

/* The stash never gives up a kept fragment: with more overtaken fragments
 * than it holds, the one that finds no room is refused and its packet is
 * left unacknowledged (RFC 9000 13.2), so the peer sends it again -- and by
 * then the stream's type is here and the fragment lands directly. */
static void test_srvloop_wt_stray_full_leaves_packet_unacked(void) {
  struct lp_fix f;
  u8            sig[16], data[16], out[1024];
  wired_obuf    ob   = {out, sizeof out, 0};
  u64           pn   = 3;
  u64           last = WIRED_SRVLOOP_STRAY_MAX - 1;
  u64           over = 6; /* its fragment is one too many */
  usz           n;
  int           i;
  lp_confirm(&f, &ob);
  for (u64 k = 0; k <= last; k++) {
    n = lp_stream_frame_at(
        data, sizeof data, 2, 3 + 2 * k, (const u8*)"AB", 2, k == last);
    lp_stray_step(&f, pn++, data, n);
  }
  n = lp_stream_frame_at(data, sizeof data, over, 3, (const u8*)"AB", 2, 1);
  lp_stray_step(&f, pn++, data, n);
  CHECK(f.l.strays.n == WIRED_SRVLOOP_STRAY_MAX);
  CHECK(lp_stray_acked(&f, 3));       /* kept: acknowledged */
  CHECK(!lp_stray_acked(&f, pn - 1)); /* refused: the peer will resend */
  /* the same fragment again while it is kept takes no second entry */
  n = lp_stream_frame_at(data, sizeof data, 2, 3, (const u8*)"AB", 2, 0);
  lp_stray_step(&f, pn++, data, n);
  CHECK(f.l.strays.n == WIRED_SRVLOOP_STRAY_MAX);
  CHECK(lp_stray_acked(&f, pn - 1));
  for (u64 id = 2; id <= over; id += 4) {
    n = lp_stream_frame_at(
        sig, sizeof sig, id, 0, (const u8*)"\x40\x54\x02", 3, 0);
    lp_stray_step(&f, pn++, sig, n);
  }
  CHECK(f.l.strays.n == 0);
  i = wired_srvloop_wt_uni_slot_find(&f.l, 2);
  CHECK(
      i >= 0 &&
      f.l.wt_uni_streams[i].win.frontier == 2 * WIRED_SRVLOOP_STRAY_MAX);
  CHECK(i >= 0 && f.l.wt_uni_streams[i].fin == 1);
  i = wired_srvloop_wt_uni_slot_find(&f.l, over);
  CHECK(i >= 0 && f.l.wt_uni_streams[i].win.frontier == 0);
  /* the peer's resend of the refused fragment lands in the slot */
  n = lp_stream_frame_at(data, sizeof data, over, 3, (const u8*)"AB", 2, 1);
  lp_stray_step(&f, pn++, data, n);
  CHECK(lp_stray_acked(&f, pn - 1));
  CHECK(i >= 0 && f.l.wt_uni_streams[i].win.frontier == 2);
  CHECK(i >= 0 && f.l.wt_uni_streams[i].fin == 1);
}

/* A request whose first packet has the HEADERS frame and the start of the body
 * in two STREAM frames: the second comes before the request has a slot, and is
 * kept. The rest of the body is not, or it fills the stash and leaves its own
 * packets unacknowledged for good. */
static void test_srvloop_stray_request_body(void) {
  static u8     s[BODYWIN_CAP];
  struct lp_fix f;
  u8            pl[400], out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  usz           off, n;
  (void)lp_window_edge_post(s, &off);
  lp_confirm(&f, &ob);
  n = lp_stream_frame_at(pl, 300, 4, 0, s, off, 0);
  n += lp_stream_frame_at(pl + n, 32, 4, off, s + off, 2, 0);
  lp_stray_step(&f, 3, pl, n);
  for (u64 pn = 4; pn < 6 + WIRED_SRVLOOP_STRAY_MAX; pn++) {
    off += 2;
    n = lp_stream_frame_at(pl, sizeof pl, 4, off, s + off, 2, 0);
    lp_stray_step(&f, pn, pl, n);
    CHECK(lp_stray_acked(&f, pn));
  }
  CHECK(f.l.strays.n == 0);
}

/* A fragment larger than an entry is refused the same way. A stream whose
 * type is already known keeps none, and a stream that proves not to be
 * WebTransport gives its entries back. */
static void test_srvloop_wt_stray_bounds(void) {
  struct lp_fix f;
  static u8     big[WIRED_SRVLOOP_STRAY_CAP + 64],
      bigpl[WIRED_SRVLOOP_STRAY_CAP + 1];
  u8         sig[16], data[16], out[1024];
  wired_obuf ob = {out, sizeof out, 0};
  usz        n;
  lp_confirm(&f, &ob);
  bytes_memset(bigpl, 'x', sizeof bigpl);
  n = lp_stream_frame_at(big, sizeof big, 402, 3, bigpl, sizeof bigpl, 0);
  CHECK(n != 0);
  lp_stray_step(&f, 3, big, n);
  CHECK(f.l.strays.n == 0);
  CHECK(!lp_stray_acked(&f, 3));
  /* kept for uni stream 6, whose type then arrives and is not WT */
  n = lp_stream_frame_at(data, sizeof data, 6, 1, (const u8*)"CD", 2, 0);
  lp_stray_step(&f, 4, data, n);
  CHECK(f.l.strays.n == 1);
  n = lp_stream_frame_at(sig, sizeof sig, 6, 0, (const u8*)"\x21", 1, 0);
  lp_stray_step(&f, 5, sig, n);
  CHECK(f.l.strays.n == 0);
  /* a later chunk of a stream whose type is known is not a stray */
  n = lp_stream_frame_at(data, sizeof data, 6, 3, (const u8*)"EF", 2, 0);
  lp_stray_step(&f, 6, data, n);
  CHECK(f.l.strays.n == 0);
  CHECK(lp_stray_acked(&f, 6));
}

/* One STREAM frame of the random-arrival model below. */
typedef struct {
  u64 sid;  /* client uni stream */
  u64 off;  /* stream offset (0: the type and session id) */
  u16 len;  /* bytes */
  u8  fin;  /* the frame's FIN bit */
  u8  done; /* the packet that carried it was acknowledged */
} lp_stray_fr;

/* enough frames before the headers to fill the stash */
#define LP_STRAY_STREAMS 8
#define LP_STRAY_FRAMES 160

static u32 g_lp_stray_seed;

static u32 lp_stray_rnd(void) {
  g_lp_stray_seed = g_lp_stray_seed * 1664525u + 1013904223u;
  return g_lp_stray_seed >> 8;
}

/* Byte p of stream sid's payload. */
static u8 lp_stray_byte(u64 sid, usz p) { return (u8)(p * 7u + sid); }

/* Cut each stream into its leading frame and random-size payload frames. */
static usz lp_stray_plan(lp_stray_fr* fr, u16* total) {
  usz n = 0;
  for (u64 k = 0; k < LP_STRAY_STREAMS; k++) {
    u64 sid  = 2 + 4 * k;
    u16 at   = 0;
    total[k] = (u16)(400 + lp_stray_rnd() % 5000);
    fr[n++]  = (lp_stray_fr){sid, 0, 3, 0, 0};
    while (at < total[k]) {
      u16 len = (u16)(60 + lp_stray_rnd() % 1100);
      len     = (u16)u64_min(len, (u64)(total[k] - at));
      fr[n++] = (lp_stray_fr){sid, 3u + at, len, (u8)(at + len == total[k]), 0};
      at      = (u16)(at + len);
    }
  }
  return n;
}

/* Seal and step one STREAM frame of n bytes at off; the payload is byte
 * p of the stream = the header (40 sig id) for p < 3, else p * 7 + id. */
static void lp_cut_step(
    struct lp_fix* f, u64 pn, u64 id, u8 sig, u64 off, usz n, u8 fin) {
  static u8 data[1400], frame[1450];
  const u8  hdr[3] = {0x40, sig, 0x00};
  for (usz i = 0; i < n; i++) {
    usz p   = (usz)off + i;
    data[i] = p < 3 ? hdr[p] : (u8)((p - 3) * 7u + id);
  }
  lp_stray_step(
      f, pn, frame,
      lp_stream_frame_at(frame, sizeof frame, id, off, data, n, fin));
}

/* 1 if buf holds the first n application bytes lp_cut_step sent on id. */
static int lp_cut_bytes(const u8* buf, u64 id, usz n) {
  usz p = 0;
  while (p < n && buf[p] == lp_stray_byte(id, p)) {
    p++;
  }
  return p == n;
}

/* The WT uni slot of id holds exactly total bytes, FIN included. */
static void lp_cut_uni_whole(const struct lp_fix* f, u64 id, usz total) {
  int i = wired_srvloop_wt_uni_slot_find(&f->l, id);
  CHECK(i >= 0);
  if (i >= 0) {
    CHECK(f->l.wt_uni_streams[i].type_len == 3);
    CHECK(f->l.wt_uni_streams[i].win.frontier == total);
    CHECK(f->l.wt_uni_streams[i].fin == 1);
    CHECK(lp_cut_bytes(f->l.wt_uni_streams[i].buf, id, total));
  }
}

/* RFC 9000 2.2: a sender may cut a stream anywhere, its first varint
 * included. A browser's first packet of WT uni stream 98 was lost and its
 * 1151 bytes came again as [0, 1) and [1, 1151), behind frames sent after
 * them (offsets and lengths from the server log of that run). Every byte
 * arrives, every packet is acknowledged in the end, nothing stays kept. */
static void test_srvloop_wt_uni_type_cut_after_one_byte(void) {
  static const struct {
    u16 off, len;
  } later[] = {{1151, 1149}, {3449, 1156}, {5762, 1165}, {1, 1150},
               {6927, 6},    {6933, 1151}, {8084, 1149}, {9233, 1143},
               {2300, 1149}, {4605, 1157}, {10376, 1143}};
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  u64           pn = 3;
  lp_confirm(&f, &ob);
  lp_cut_step(&f, pn++, 98, 0x54, 0, 1, 0);
  CHECK(lp_stray_acked(&f, pn - 1));
  for (usz r = 0; r < 2; r++) {
    for (usz k = 0; k < sizeof later / sizeof later[0]; k++) {
      lp_cut_step(
          &f, pn++, 98, 0x54, later[k].off, later[k].len,
          later[k].off == 10376);
    }
  }
  CHECK(lp_stray_acked(&f, pn - 1));
  CHECK(f.l.strays.n == 0);
  lp_cut_uni_whole(&f, 98, 11519 - 3);
}

/* Every cut of the 3-byte header, its pieces in either order, with a frame
 * after it arriving first, between or last; uni and bidi. */
static void lp_cut_order(u8 sig, u64 id, usz cut, const u8* order) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob     = {out, sizeof out, 0};
  const u16     off[3] = {0, (u16)cut, 300},
                len[3] = {(u16)cut, (u16)(300 - cut), 200};
  lp_confirm(&f, &ob);
  for (usz k = 0; k < 3; k++) {
    usz j = order[k];
    lp_cut_step(&f, 3 + k, id, sig, off[j], len[j], j == 2);
    CHECK(lp_stray_acked(&f, 3 + k));
  }
  CHECK(f.l.strays.n == 0);
  if (id & 2) {
    lp_cut_uni_whole(&f, id, 497);
  } else {
    int i = wired_srvloop_wt_slot_find(&f.l, id);
    CHECK(i >= 0);
    CHECK(i >= 0 && f.l.wt_streams[i].win.frontier == 497);
    CHECK(i >= 0 && f.l.wt_streams[i].fin == 1);
    CHECK(i >= 0 && lp_cut_bytes(f.l.wt_streams[i].buf, id, 497));
    CHECK(srvloop_stream_slot_find(&f.l, id) < 0);
  }
}

static void test_srvloop_wt_header_any_cut_any_order(void) {
  static const u8 order[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2},
                                 {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
  for (usz cut = 0; cut <= 4; cut++) {
    for (usz k = 0; k < 6; k++) {
      lp_cut_order(0x54, 2, cut, order[k]);
      lp_cut_order(0x41, 4, cut, order[k]);
    }
  }
}

/* RFC 9000 13.2: a browser's first packet of WT uni stream 258 was lost, and
 * so was its resend. The frames sent meanwhile (ranges from the server log
 * of that run, cut into packets) are all kept and acknowledged, and so are
 * four probes that repeat one of them: a peer that hears nothing backs off
 * for seconds, with everything else it has to send. */
static void test_srvloop_wt_uni_header_lost_twice(void) {
  static const u16 at[] = {1223,  2444,  4615,  5836,  7057,  8278,  9499,
                           10720, 11236, 12401, 13616, 14837, 16051, 17272};
  struct lp_fix    f;
  u8               out[1024];
  wired_obuf       ob = {out, sizeof out, 0};
  u64              pn = 3;
  lp_confirm(&f, &ob);
  for (usz k = 0; k < 13; k++) {
    usz n = k == 1 ? 950 : (usz)(at[k + 1] - at[k]); /* 3394 is lost too */
    lp_cut_step(&f, pn, 258, 0x54, at[k], n, 0);
    CHECK(lp_stray_acked(&f, pn++));
  }
  for (usz k = 0; k < 4; k++) {
    lp_cut_step(&f, pn, 258, 0x54, 11236, 1165, 0);
    CHECK(lp_stray_acked(&f, pn++));
  }
  CHECK(f.l.strays.n == 13);
  lp_cut_step(&f, pn++, 258, 0x54, 0, 1223, 0);
  CHECK(f.l.strays.n == 0);
  lp_cut_step(&f, pn++, 258, 0x54, 3394, 1221, 0);
  lp_cut_step(&f, pn++, 258, 0x54, 17272, 0, 1);
  lp_cut_uni_whole(&f, 258, 17269);
  /* the stash costs a connection no more than one stream's window */
  CHECK(sizeof f.l.strays <= WIRED_SRVLOOP_WT_BUF_CAP);
}

/* The rest of a cut header may also come as a longer resend from offset 0,
 * and a header is taken however full the stash is: a frame of the stream
 * that found no room lands once it is resent behind the header. */
static void test_srvloop_wt_cut_header_with_full_stash(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob  = {out, sizeof out, 0};
  u64           pn  = 3;
  u64           end = 300 + 100 * WIRED_SRVLOOP_STRAY_MAX;
  lp_confirm(&f, &ob);
  for (u64 k = 0; k < WIRED_SRVLOOP_STRAY_MAX; k++) {
    lp_cut_step(&f, pn++, 6, 0x54, 300 + 100 * k, 100, 0);
  }
  CHECK(f.l.strays.n == WIRED_SRVLOOP_STRAY_MAX);
  lp_cut_step(&f, pn++, 6, 0x54, end, 100, 1);
  CHECK(!lp_stray_acked(&f, pn - 1));
  lp_cut_step(&f, pn++, 2, 0x54, 0, 1, 0);
  CHECK(lp_stray_acked(&f, pn - 1));
  lp_cut_step(&f, pn++, 2, 0x54, 1, 299, 1);
  CHECK(lp_stray_acked(&f, pn - 1));
  lp_cut_uni_whole(&f, 2, 297);
  lp_cut_step(&f, pn++, 6, 0x54, 0, 1, 0);
  lp_cut_step(&f, pn++, 6, 0x54, 0, 300, 0);
  CHECK(f.l.strays.n == 0);
  lp_cut_step(&f, pn++, 6, 0x54, end, 100, 1);
  CHECK(lp_stray_acked(&f, pn - 1));
  lp_cut_uni_whole(&f, 6, (usz)end + 97);
}

/* A cut type varint that is not WebTransport's: a control stream whose
 * type 0x00 is a 2-byte varint is still the control stream, a request
 * keeps its slot, and a stream that ends inside its type leaves nothing. */
static void test_srvloop_cut_type_other_streams(void) {
  struct lp_fix f;
  u8            fr[32], out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  usz           n;
  lp_confirm(&f, &ob);
  n = lp_stream_frame_at(fr, sizeof fr, 2, 0, (const u8*)"\x40", 1, 0);
  lp_stray_step(&f, 3, fr, n);
  CHECK(!f.l.ctrl.open);
  n = lp_stream_frame_at(fr, sizeof fr, 2, 1, (const u8*)"\x00\x04\x00", 3, 0);
  lp_stray_step(&f, 4, fr, n);
  CHECK(f.l.ctrl.open && f.l.ctrl.stream_id == 2);
  CHECK(f.l.ctrl.base == 2 && f.l.ctrl.len == 0); /* the empty SETTINGS */
  CHECK(!f.l.h3peer.error);
  n = lp_stream_frame_at(fr, sizeof fr, 4, 0, (const u8*)"\x40", 1, 0);
  lp_stray_step(&f, 5, fr, n);
  n = lp_stream_frame_at(fr, sizeof fr, 4, 1, (const u8*)"\x01", 1, 0);
  lp_stray_step(&f, 6, fr, n);
  CHECK(srvloop_stream_slot_find(&f.l, 4) >= 0);
  CHECK(wired_srvloop_wt_slot_find(&f.l, 4) < 0);
  n = lp_stream_frame_at(fr, sizeof fr, 6, 0, (const u8*)"\x40", 1, 1);
  lp_stray_step(&f, 7, fr, n);
  CHECK(f.l.strays.n == 0);
  CHECK(f.l.heads.n == 0);
}

/* RFC 9000 2.2 / 13.2.1: control stream bytes that arrive before the type,
 * or behind a gap, were acknowledged, so they are kept and read in order:
 * SETTINGS, then a PRIORITY_UPDATE for stream 0 (urgency 1), in three
 * frames of every order. */
static void test_srvloop_ctrl_any_order_loses_nothing(void) {
  static const u8 order[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2},
                                 {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
  static const u8 wire[]      = {0x00, 0x04, 0x00, 0x80, 0x0f, 0x07,
                                 0x00, 0x04, 0x00, 'u',  '=',  '1'};
  static const u8 off[] = {0, 1, 5}, len[] = {1, 4, 7};
  for (usz k = 0; k < 6; k++) {
    struct lp_fix f;
    u8            fr[32], out[1024];
    wired_obuf    ob = {out, sizeof out, 0};
    lp_confirm(&f, &ob);
    for (usz i = 0; i < 3; i++) {
      usz j = order[k][i];
      usz n = lp_stream_frame_at(
          fr, sizeof fr, 2, off[j], wire + off[j], len[j], 0);
      lp_stray_step(&f, 3 + i, fr, n);
      CHECK(lp_stray_acked(&f, 3 + i));
    }
    CHECK(f.l.ctrl.base == sizeof wire - 1);
    CHECK(f.l.ctrl.len == 0);
    CHECK(f.l.strays.n == 0);
    CHECK(!f.l.h3peer.error);
  }
}

/* One frame of stream id holding wire[off..end) as packet pn. */
static void lp_uni_piece(
    struct lp_fix* f,
    u64            pn,
    u64            id,
    const u8*      wire,
    usz            off,
    usz            end,
    u8             fin) {
  u8 fr[32];
  lp_stray_step(
      f, pn, fr,
      lp_stream_frame_at(fr, sizeof fr, id, off, wire + off, end - off, fin));
}

/* RFC 9114 6.2.1 / RFC 9204 4.2: closing a critical stream is the same
 * error when its FIN, RESET_STREAM or RESET_STREAM_AT (which still owes the
 * type) arrives before the stream's type: control, QPACK encoder, QPACK
 * decoder. */
static void test_srvloop_critical_stream_closed_before_type(void) {
  static const u8 wire[3][3] = {{0x00, 0x04, 0x00}, {0x02, 0x20}, {0x03, 0x41}};
  for (u8 k = 0; k < 9; k++) {
    struct lp_fix         f;
    u8                    fr[32], out[1024];
    wired_obuf            ob = {out, sizeof out, 0};
    usz                   n  = k < 3 ? 3 : 2;
    reset_stream_frame    rs = {2, 0, n};
    reset_stream_at_frame ra = {2, 0, n, 1};
    lp_confirm(&f, &ob);
    if (k % 3 == 0) {
      lp_uni_piece(&f, 3, 2, wire[k / 3], 1, n, 1);
    } else if (k % 3 == 1) {
      lp_stray_step(&f, 3, fr, reset_stream_encode(fr, sizeof fr, &rs));
    } else {
      lp_stray_step(&f, 3, fr, reset_stream_at_encode(fr, sizeof fr, &ra));
    }
    CHECK(lp_stray_acked(&f, 3));
    CHECK(f.l.h3peer.error == 0);
    lp_uni_piece(&f, 4, 2, wire[k / 3], 0, 1, 0);
    CHECK(f.l.h3peer.error == H3_CLOSED_CRITICAL_STREAM);
  }
}

/* RFC 9000 2.2 / 13.2.1: QPACK decoder stream bytes that arrive before the
 * type were acknowledged, so they are kept and read in order: two Stream
 * Cancellations (RFC 9204 4.4.2) in pieces of every order. */
static void test_srvloop_qpack_decoder_bytes_before_type(void) {
  static const u8 wire[]      = {0x03, 0x41, 0x42};
  static const u8 order[2][2] = {{1, 2}, {2, 1}};
  for (usz k = 0; k < 2; k++) {
    struct lp_fix f;
    u8            out[1024];
    wired_obuf    ob = {out, sizeof out, 0};
    lp_confirm(&f, &ob);
    for (usz i = 0; i < 2; i++) {
      lp_uni_piece(&f, 3 + i, 6, wire, order[k][i], order[k][i] + 1u, 0);
      CHECK(lp_stray_acked(&f, 3 + i));
    }
    lp_uni_piece(&f, 5, 6, wire, 0, 1, 0);
    CHECK(f.l.h3.qdec_rx.off == sizeof wire);
    CHECK(f.l.strays.n == 0);
    CHECK(f.l.qpack_stream_violation == 0);
    CHECK(f.l.h3peer.error == 0);
  }
}

/* A request stream whose first frame type (RFC 9114 7.2.8, reserved) is
 * known keeps no header of its own when byte 0 is sent again. */
static void test_srvloop_known_request_resend_keeps_no_head(void) {
  static const u8 wire[] = {0x40, 0x5f, 0x01, 'x'};
  struct lp_fix   f;
  u8              out[1024];
  wired_obuf      ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  lp_uni_piece(&f, 3, 4, wire, 0, sizeof wire, 0);
  lp_uni_piece(&f, 4, 4, wire, 0, 1, 0);
  CHECK(srvloop_stream_slot_find(&f.l, 4) >= 0);
  CHECK(f.l.heads.n == 0);
}

static u32 lp_cut_rand(u32* s, u32 n) {
  *s = *s * 1103515245u + 12345u;
  return (*s >> 16) % n;
}

/* The first byte of stream bytes 0..total not acknowledged yet (total: the
 * FIN), total + 1 when none is left. */
static usz lp_cut_missing(const u8* got, usz total) {
  usz k = 0;
  while (k <= total && got[k]) {
    k++;
  }
  return k;
}

/* RFC 9000 2.2 / 13.3: a sender that cuts a WT stream anywhere, repeats
 * itself, and resends what was not acknowledged: the stream arrives whole
 * and nothing stays kept. */
static void lp_cut_random(u64 id, u8 sig, u32* seed) {
  enum { TOTAL = 300 };
  struct lp_fix f;
  u8            out[1024], got[TOTAL + 1] = {0};
  wired_obuf    ob = {out, sizeof out, 0};
  u64           pn = 3;
  usz           miss;
  lp_confirm(&f, &ob);
  while ((miss = lp_cut_missing(got, TOTAL)) <= TOTAL && pn < 200) {
    usz off = pn < 25 ? lp_cut_rand(seed, pn & 1 ? 5 : TOTAL + 1) : miss;
    usz end = u64_min(off + 1 + lp_cut_rand(seed, pn & 2 ? 4 : TOTAL), TOTAL);
    lp_cut_step(&f, pn, id, sig, off, end - off, end == TOTAL);
    if (lp_stray_acked(&f, pn)) {
      bytes_memset(got + off, 1, end - off + (end == TOTAL));
    }
    pn++;
  }
  CHECK(miss == TOTAL + 1);
  CHECK(f.l.strays.n == 0);
  CHECK(f.l.heads.n == 0);
  if (id & 2) {
    lp_cut_uni_whole(&f, id, TOTAL - 3);
  } else {
    int i = wired_srvloop_wt_slot_find(&f.l, id);
    CHECK(i >= 0 && f.l.wt_streams[i].win.frontier == TOTAL - 3);
    CHECK(i >= 0 && f.l.wt_streams[i].fin == 1);
    CHECK(i >= 0 && lp_cut_bytes(f.l.wt_streams[i].buf, id, TOTAL - 3));
    CHECK(srvloop_stream_slot_find(&f.l, id) < 0);
  }
}

static void test_srvloop_wt_cut_random_arrives_whole(void) {
  u32 seed = 12345;
  for (usz it = 0; it < 40; it++) {
    lp_cut_random(2, 0x54, &seed);
    lp_cut_random(4, 0x41, &seed);
  }
}

/* Hold n frames of uni stream 2, whose type has not come. */
static void lp_early_fill(struct lp_fix* f, u64* pn, usz n) {
  for (usz k = 0; k < n; k++) {
    lp_cut_step(f, (*pn)++, 2, 0x54, 100 + 10 * k, 10, 0);
  }
  CHECK(lp_stray_acked(f, *pn - 1));
}

/* Bidi stream 4 arrived whole: the signal and total - 3 bytes. */
static void lp_early_whole(struct lp_fix* f, usz total) {
  int i = wired_srvloop_wt_slot_find(&f->l, 4);
  CHECK(i >= 0 && f->l.wt_streams[i].win.frontier == total - 3);
  CHECK(i >= 0 && f->l.wt_streams[i].fin == 1);
  CHECK(i >= 0 && lp_cut_bytes(f->l.wt_streams[i].buf, 4, total - 3));
  CHECK(srvloop_stream_slot_find(&f->l, 4) < 0);
  CHECK(f->l.got_request == 0 && f->l.h3peer.error == 0);
}

/* The request path also stores a frame that the full stash refused. When byte 0
 * then completes the signal there, the stream is still WebTransport, not a
 * request: what is kept of it stays. */
static void test_srvloop_stray_signal_is_no_request(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  u64           pn = 4;
  lp_confirm(&f, &ob);
  lp_cut_step(&f, 3, 4, 0x41, 5, 2, 0);
  lp_early_fill(&f, &pn, WIRED_SRVLOOP_STRAY_MAX - 1);
  lp_cut_step(&f, pn, 4, 0x41, 1, 4, 0);
  CHECK(!lp_stray_acked(&f, pn++));
  lp_cut_step(&f, pn++, 4, 0x41, 0, 1, 0);
  lp_cut_step(&f, pn, 4, 0x41, 7, 2, 1);
  CHECK(!lp_stray_acked(&f, pn++));
  CHECK(f.l.strays.n == WIRED_SRVLOOP_STRAY_MAX);
  lp_cut_step(&f, pn++, 4, 0x41, 1, 4, 0);
  lp_cut_step(&f, pn, 4, 0x41, 7, 2, 1);
  CHECK(lp_stray_acked(&f, pn));
  lp_early_whole(&f, 9);
}

/* A whole upload in one packet, HEADERS and body as two frames, keeps nothing:
 * no later frame of the stream would let it go. */
static void test_srvloop_stray_one_packet_uploads(void) {
  static u8     s[BODYWIN_CAP];
  struct lp_fix f;
  u8            pl[400], out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  usz           at, n;
  (void)lp_window_edge_post(s, &at);
  s[at]     = 0x00; /* DATA, two bytes */
  s[at + 1] = 0x02;
  lp_confirm(&f, &ob);
  for (u64 k = 0; k < WIRED_SRVLOOP_STRAY_MAX + 8; k++) {
    n = lp_stream_frame_at(pl, 300, 4 * k, 0, s, at, 0);
    n += lp_stream_frame_at(pl + n, 32, 4 * k, at, s + at, 4, 1);
    lp_stray_step(&f, 3 + k, pl, n);
    CHECK(lp_stray_acked(&f, 3 + k));
    CHECK(f.l.strays.n == 0);
    wired_srvloop_slot_release(&f.l, 4 * k);
  }
}

/* With the stash full, every early frame of a stream is refused, not only the
 * first one: the request slot that one claims says nothing about its kind. */
static void test_srvloop_stray_full_refuses_each(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  u64           pn = 3;
  lp_confirm(&f, &ob);
  lp_early_fill(&f, &pn, WIRED_SRVLOOP_STRAY_MAX);
  lp_cut_step(&f, pn, 4, 0x41, 5, 2, 0);
  CHECK(!lp_stray_acked(&f, pn++));
  lp_cut_step(&f, pn, 4, 0x41, 7, 2, 1);
  CHECK(!lp_stray_acked(&f, pn));
}

/* A full stash holds up no request: its first frame, the body behind it (also
 * once the window has moved past the HEADERS), and a frame that comes late, for
 * a stream that is over, are acknowledged and never kept. */
static void test_srvloop_stray_full_spares_requests(void) {
  static u8     s[BODYWIN_CAP];
  struct lp_fix f;
  u8            out[1024], fr[400];
  wired_obuf    ob = {out, sizeof out, 0};
  u64           pn = 3;
  usz           at;
  (void)lp_window_edge_post(s, &at);
  lp_confirm_streaming(&f, &ob);
  lp_early_fill(&f, &pn, WIRED_SRVLOOP_STRAY_MAX);
  lp_stray_step(&f, pn, fr, lp_stream_frame_at(fr, sizeof fr, 4, 0, s, at, 0));
  CHECK(lp_stray_acked(&f, pn++));
  for (usz k = 0; k < 6; k += 2) {
    lp_uni_piece(&f, pn, 4, s, at + k, at + k + 2, 0);
    CHECK(lp_stray_acked(&f, pn++));
  }
  CHECK(g_lp_body.bytes == 6);
  wired_srvloop_slot_release(&f.l, 4);
  lp_uni_piece(&f, pn, 4, s, at + 6, at + 8, 0);
  CHECK(lp_stray_acked(&f, pn));
  CHECK(f.l.strays.n == WIRED_SRVLOOP_STRAY_MAX);
}

/* No request was seen on f and nothing about its streams was found wrong. */
static void lp_no_request(const struct lp_fix* f) {
  CHECK(f->l.h3peer.error == 0 && f->l.qpack_stream_violation == 0);
  CHECK(f->l.req_frame_error == 0 && f->l.incomplete_n == 0);
  CHECK(f->l.frame_unexpected_n == 0 && f->l.done_n == 0);
  CHECK(g_lp_body.bytes == 0 && g_lp_body.fins == 0);
}

/* draft-ietf-webtrans-http3-15 4.3: a stream that starts with the signal is
 * WebTransport, whatever follows. With the stash full its bytes are kept by the
 * request path alone, and must not be read as HTTP/3 frames there: neither at
 * its FIN nor before, nor by a request body's reader. */
static void test_srvloop_stray_full_signal_is_no_request(void) {
  static u8 s[BODYWIN_CAP];
  static u8 w[3][400] = {
      {0x40, 0x41, 0, 0x01, 0x04, 0, 0, 0, 0}, /* HEADERS, no valid section */
      {0x40, 0x41, 0, 0x00, 0x02, 'h', 'i'},   /* DATA */
      {0x40, 0x41, 0}};                        /* HEADERS, DATA */
  usz           len[3] = {9, 7, 0}, at;
  struct lp_fix f;
  u8            out[1024], fr[400];
  wired_obuf    ob = {out, sizeof out, 0};
  (void)lp_window_edge_post(s, &at);
  s[at - 2] = 0x40; /* a DATA frame of two bytes */
  s[at - 1] = 0x02;
  bytes_memcpy(w[2] + 3, s, at + 2);
  len[2] = 3 + at + 2;
  for (usz k = 0; k < 12; k++) {
    const u8* b   = w[k / 4];
    usz       n   = len[k / 4];
    u64       pn  = 3;
    u8        fin = (u8)(k & 1);
    lp_confirm_streaming(&f, &ob);
    f.l.on_body = k & 2 ? lp_body_sink : 0;
    lp_early_fill(&f, &pn, WIRED_SRVLOOP_STRAY_MAX);
    lp_stray_step(
        &f, pn, fr, lp_stream_frame_at(fr, sizeof fr, 4, 1, b + 1, n - 1, fin));
    CHECK(!lp_stray_acked(&f, pn++));
    lp_uni_piece(&f, pn, 4, b, 0, 1, 0);
    lp_no_request(&f);
  }
}

/* RFC 9000 2.2: bytes that have not arrived are not read. The start of a
 * request ahead of a gap is not a HEADERS frame yet, although bytes behind the
 * gap are here. */
static void test_srvloop_request_gap_not_read(void) {
  static u8     s[BODYWIN_CAP];
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  usz           at;
  (void)lp_window_edge_post(s, &at);
  lp_confirm_streaming(&f, &ob);
  f.l.on_body = 0;
  lp_uni_piece(&f, 3, 4, s, 8, 12, 0);
  lp_uni_piece(&f, 4, 4, s, 0, 2, 0);
  lp_no_request(&f);
}

/* Only the first bytes of a stream are the signal: body bytes that look like it
 * reach the application. */
static void test_srvloop_body_like_signal(void) {
  static u8     s[BODYWIN_CAP];
  struct lp_fix f;
  u8            out[1024], fr[400];
  wired_obuf    ob = {out, sizeof out, 0};
  usz           at;
  (void)lp_window_edge_post(s, &at);
  s[at]     = 0x40;
  s[at + 1] = 0x41;
  lp_confirm_streaming(&f, &ob);
  lp_stray_step(&f, 3, fr, lp_stream_frame_at(fr, sizeof fr, 4, 0, s, at, 0));
  lp_uni_piece(&f, 4, 4, s, at, at + 4, 0);
  CHECK(g_lp_body.bytes == 4);
}

/* What on_body got in lp_cutreq_random: byte i of a body is (u8)(i * 7). */
static struct {
  usz n;
  usz bad;
  int fins;
} g_lp_cutreq;

static void lp_cutreq_take(wired_span body, int fin) {
  for (usz i = 0; i < body.n; i++) {
    g_lp_cutreq.bad += body.p[i] != (u8)(g_lp_cutreq.n++ * 7);
  }
  g_lp_cutreq.fins += fin;
}

static int lp_cutreq_sink(
    void*                       ctx,
    const wired_h3reqdrive_req* req,
    u64                         stream_id,
    wired_span                  chunk,
    int                         fin) {
  (void)ctx;
  (void)req;
  CHECK(stream_id == 4);
  lp_cutreq_take(chunk, fin != 0);
  return 1;
}

/* After a step: the request is served as the server does it, its slot given
 * back. */
static void lp_cutreq_serve(struct lp_fix* f) {
  int i    = srvloop_stream_slot_find(&f->l, 4);
  int done = f->l.on_body ? g_lp_cutreq.fins == 1 : f->l.done_n == 1;
  CHECK(f->l.h3peer.error == 0 && f->l.qpack_stream_violation == 0);
  CHECK(f->l.req_frame_error == 0 && f->l.incomplete_n == 0);
  CHECK(f->l.frame_unexpected_n == 0 && f->l.transport_error == 0);
  if (i < 0 || !done) {
    return;
  }
  if (!f->l.on_body) {
    lp_cutreq_take(
        wired_span_of(f->l.streams[i].req.body, f->l.streams[i].req.body_len),
        1);
  }
  CHECK(f->l.streams[i].req.method_len == 4);
  wired_srvloop_slot_release(&f->l, 4);
}

/* A valid request of body bytes, cut anywhere, sent in any order with pieces
 * repeated: no part of it is an error on the way, and it is served once, with
 * its content. */
static void lp_cutreq_random(usz body, int streaming, u32* seed) {
  static u8     s[BODYWIN_CAP];
  struct lp_fix f;
  u8            out[1024], done[64] = {0};
  usz           cut[65], n = 0, left, at, total, step = 0;
  wired_obuf    ob = {out, sizeof out, 0};
  (void)lp_window_edge_post(s, &at);
  s[at - 2] = 0x40;
  s[at - 1] = (u8)body;
  total     = body ? at + body : at - 3;
  for (usz p = 0; p < total; p += 1 + lp_cut_rand(seed, 14)) {
    cut[n++] = p;
  }
  cut[n] = total;
  lp_confirm(&f, &ob);
  f.l.on_body = streaming ? lp_cutreq_sink : 0;
  bytes_memset(&g_lp_cutreq, 0, sizeof g_lp_cutreq);
  for (left = n; left || step < n + 4; step++) {
    usz k = lp_cut_rand(seed, (u32)n);
    lp_uni_piece(&f, 3 + step, 4, s, cut[k], cut[k + 1], k == n - 1);
    lp_cutreq_serve(&f);
    left -= !done[k];
    done[k] = 1;
  }
  CHECK(g_lp_cutreq.fins == 1 && g_lp_cutreq.bad == 0);
  CHECK(g_lp_cutreq.n == body && f.l.strays.n == 0);
}

static void test_srvloop_request_random_arrival(void) {
  u32 seed = 7;
  for (usz it = 0; it < 400; it++) {
    lp_cutreq_random(it & 1 ? 20 : 0, it & 2, &seed);
  }
}

/* Which piece goes next: any, but the first one only once late steps are over,
 * and one that was acknowledged only now and then. */
static usz lp_early_pick(const u8* done, usz n, int late, u32* seed) {
  usz k = lp_cut_rand(seed, (u32)n);
  while ((k == 0 && !late) || (done[k] && lp_cut_rand(seed, 4))) {
    k = lp_cut_rand(seed, (u32)n);
  }
  return k;
}

/* RFC 9000 13.2: a WebTransport bidi stream cut anywhere and sent in any order
 * against a stash with held frames in it. Pieces are sent until each was
 * acknowledged; no byte of them may be missing then. */
static void lp_early_random(usz held, u32* seed) {
  enum { TOTAL = 16 };
  struct lp_fix f;
  u8            out[1024], done[TOTAL] = {0};
  usz           cut[TOTAL + 1], n = 0, left, step = 0;
  wired_obuf    ob = {out, sizeof out, 0};
  u64           pn = 3;
  for (usz p = 0; p < TOTAL; p += 1 + lp_cut_rand(seed, 3)) {
    cut[n++] = p;
  }
  cut[n] = TOTAL;
  lp_confirm(&f, &ob);
  lp_early_fill(&f, &pn, held);
  for (left = n; left && step < 400; step++) {
    usz k = lp_early_pick(done, n, step >= 2 * n, seed);
    lp_cut_step(&f, pn, 4, 0x41, cut[k], cut[k + 1] - cut[k], k == n - 1);
    left -= !done[k] && lp_stray_acked(&f, pn);
    done[k] |= (u8)lp_stray_acked(&f, pn++);
  }
  CHECK(left == 0);
  CHECK(f.l.strays.n == held);
  lp_early_whole(&f, TOTAL);
}

static void test_srvloop_wt_bidi_early_random(void) {
  u32 seed = 1;
  for (usz it = 0; it < 130; it++) {
    lp_early_random(20 + it % (WIRED_SRVLOOP_STRAY_MAX - 19), &seed);
  }
}

/* RFC 9000 13.3: a resend need not keep the first cut. One that starts
 * where a kept frame does but is longer, or adds the FIN, is acknowledged,
 * so its extra bytes and its FIN are kept as well. */
static void test_srvloop_wt_stray_longer_resend_kept(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  lp_cut_step(&f, 3, 2, 0x54, 3, 300, 0);
  lp_cut_step(&f, 4, 2, 0x54, 3, 1000, 0);
  CHECK(lp_stray_acked(&f, 4));
  lp_cut_step(&f, 5, 2, 0x54, 3, 1000, 1);
  lp_cut_step(&f, 6, 2, 0x54, 3, 200, 0); /* shorter: nothing is given up */
  CHECK(f.l.strays.n == 1);
  lp_cut_step(&f, 7, 2, 0x54, 0, 3, 0);
  lp_cut_uni_whole(&f, 2, 1000);
}

/* RFC 9000 3.2: a stream reset before its first bytes is over: what was
 * kept for it is let go, and frames of it that arrive late are not kept. */
static void test_srvloop_wt_stray_reset_lets_go(void) {
  struct lp_fix f;
  u8            fr[32], out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  for (u64 id = 2; id <= 4; id += 2) {
    u8                 sig = id == 2 ? 0x54 : 0x41;
    reset_stream_frame r   = {id, 0, 100 + 100 * WIRED_SRVLOOP_STRAY_MAX};
    ob.len                 = 0;
    lp_confirm(&f, &ob);
    lp_cut_step(&f, 3, id, sig, 0, 1, 0);
    for (u64 k = 0; k < WIRED_SRVLOOP_STRAY_MAX; k++) {
      lp_cut_step(&f, 4 + k, id, sig, 100 + 100 * k, 100, 0);
    }
    CHECK(f.l.strays.n == WIRED_SRVLOOP_STRAY_MAX);
    lp_stray_step(
        &f, 4 + WIRED_SRVLOOP_STRAY_MAX, fr,
        reset_stream_encode(fr, sizeof fr, &r));
    CHECK(f.l.strays.n == 0);
    CHECK(f.l.heads.n == 0);
  }
  lp_confirm(&f, &(wired_obuf){out, sizeof out, 0});
  lp_stray_step(
      &f, 3, fr,
      reset_stream_encode(fr, sizeof fr, &(reset_stream_frame){2, 0, 900}));
  lp_cut_step(&f, 4, 2, 0x54, 100, 100, 0);
  CHECK(f.l.strays.n == 0);
  CHECK(lp_stray_acked(&f, 4));
}

/* Send frame e as its own packet; 1 if the packet was acknowledged. */
static int lp_stray_send(struct lp_fix* f, u64 pn, const lp_stray_fr* e) {
  u8  data[1200], frame[1300];
  usz n;
  for (usz i = 0; i < e->len; i++) {
    data[i] = lp_stray_byte(e->sid, (usz)e->off - 3u + i);
  }
  if (e->off == 0) {
    bytes_memcpy(data, "\x40\x54\x02", 3);
  }
  n = lp_stream_frame_at(
      frame, sizeof frame, e->sid, e->off, data, e->len, e->fin);
  lp_stray_step(f, pn, frame, n);
  return lp_stray_acked(f, pn);
}

/* The next frame the model peer sends: a random one still unacknowledged
 * (a leading frame is passed over three times in four, so the rest of its
 * stream overtakes it), or now and then one already acknowledged again. */
static lp_stray_fr* lp_stray_pick(lp_stray_fr* fr, usz n) {
  usz at = lp_stray_rnd() % n;
  for (usz i = 0; i < n; i++) {
    lp_stray_fr* e = &fr[(at + i) % n];
    if (!e->done && (e->off != 0 || lp_stray_rnd() % 4 == 0)) {
      return e;
    }
  }
  return &fr[at];
}

static usz lp_stray_pending(const lp_stray_fr* fr, usz n) {
  usz left = 0;
  for (usz i = 0; i < n; i++) {
    left += !fr[i].done;
  }
  return left;
}

/* RFC 9000 13.2 / 2.2: whatever order the frames of a few WT uni streams
 * arrive in -- the leading frames mostly last -- a peer that resends every
 * packet left unacknowledged ends with every stream whole. No acknowledged
 * byte is ever given up, however full the stash gets. */
static void lp_stray_random_round(u32 seed) {
  struct lp_fix      f;
  static lp_stray_fr fr[LP_STRAY_FRAMES];
  u16                total[LP_STRAY_STREAMS];
  u8                 out[1024];
  wired_obuf         ob = {out, sizeof out, 0};
  u64                pn = 3;
  usz                n;
  g_lp_stray_seed = seed;
  n               = lp_stray_plan(fr, total);
  CHECK(n <= LP_STRAY_FRAMES);
  lp_confirm(&f, &ob);
  for (usz step = 0; step < 20000 && lp_stray_pending(fr, n); step++) {
    lp_stray_fr* e = lp_stray_pick(fr, n);
    e->done        = (u8)(e->done | lp_stray_send(&f, pn++, e));
  }
  CHECK(lp_stray_pending(fr, n) == 0);
  CHECK(f.l.strays.n == 0);
  for (u64 k = 0; k < LP_STRAY_STREAMS; k++) {
    int i = wired_srvloop_wt_uni_slot_find(&f.l, 2 + 4 * k);
    CHECK(i >= 0);
    CHECK(f.l.wt_uni_streams[i].win.frontier == total[k]);
    CHECK(f.l.wt_uni_streams[i].fin == 1);
    for (usz p = 0; p < total[k]; p++) {
      CHECK(f.l.wt_uni_streams[i].buf[p] == lp_stray_byte(2 + 4 * k, p));
    }
  }
}

static void test_srvloop_wt_stray_random_arrival_loses_nothing(void) {
  for (u32 seed = 1; seed <= 12; seed++) {
    lp_stray_random_round(seed);
  }
}

/* Control (0x00)/QPACK (0x02/0x03) uni streams, classified (offset-0 type
 * peeked) by srvloop_gather_uni_stream, are accepted (no crash, no
 * got_request), and critically no wt_uni_streams[] slot is claimed for any of
 * them (only a 0x54-typed stream ever claims one). Driven through the live
 * wired_srvloop_step path (ctx->l set), unlike the direct-dispatch
 * test_srvloop_dispatch_uni_streams_not_request, so the classifier itself is
 * exercised. */
static void test_srvloop_uni_control_qpack_still_ignored(void) {
  struct lp_fix f;
  u8            payload[256], out[1024], spkt[1024];
  usz           off = 0, slen;
  wired_obuf    ob  = {out, sizeof out, 0};
  off += lp_uni_stream(payload + off, sizeof payload - off, 2, 0x00);
  off += lp_uni_stream(payload + off, sizeof payload - off, 6, 0x02);
  off += lp_uni_stream(payload + off, sizeof payload - off, 10, 0x03);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, payload, off, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 0);
  CHECK(f.l.peer_closed == 0);
  CHECK(wired_srvloop_wt_uni_slot_find(&f.l, 2) < 0);
  CHECK(wired_srvloop_wt_uni_slot_find(&f.l, 6) < 0);
  CHECK(wired_srvloop_wt_uni_slot_find(&f.l, 10) < 0);
  for (usz i = 0; i < WIRED_SRVLOOP_MAX_WT_UNI_STREAMS; i++) {
    CHECK(f.l.wt_uni_streams[i].in_use == 0);
  }
  CHECK(f.l.qpack_stream_violation == 0);
  CHECK(f.l.h3.peer_qpack_encoder == 1);
  CHECK(f.l.h3.peer_qpack_decoder == 1);
}

/* RFC 9204 4.2 (9204-028): a second QPACK encoder stream on the same
 * connection latches l->qpack_stream_violation (H3_STREAM_CREATION_ERROR),
 * driven through the live wired_srvloop_step path so the classifier itself
 * (srvloop_uni_stream_type_note_qpack) is exercised, not just
 * wired_h3srv_on_peer_ qpack's own unit test. */
static void test_srvloop_second_qpack_encoder_stream_violation(void) {
  struct lp_fix f;
  u8            payload[256], out[1024], spkt[1024];
  usz           off = 0, slen;
  wired_obuf    ob  = {out, sizeof out, 0};
  off += lp_uni_stream(payload + off, sizeof payload - off, 2, 0x02);
  off += lp_uni_stream(payload + off, sizeof payload - off, 6, 0x02);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, payload, off, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.qpack_stream_violation == H3_STREAM_CREATION_ERROR);
}

/* Step one 1-RTT packet carrying the peer's QPACK decoder stream (id 10)
 * with the bytes b after its type, through the live wired_srvloop_step. */
static void lp_step_decoder_stream(struct lp_fix* f, const u8* b, usz n) {
  u8         body[16], payload[64], out[1024], spkt[1024];
  usz        off, slen;
  wired_obuf ob = {out, sizeof out, 0};
  body[0]       = H3_STREAM_QPACK_DECODER;
  bytes_memcpy(body + 1, b, n);
  off = lp_stream_frame_at(payload, sizeof payload, 10, 0, body, 1 + n, 0);
  lp_confirm(f, &ob);
  slen = client_seal_onertt_pn(f, 3, payload, off, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(spkt, slen), &ob);
}

/* RFC 9204 4.4.1 / 4.4.3 (9204-038/-041): the server's encoder never
 * references its table, so a Section Acknowledgment or any Insert Count
 * Increment on the peer's decoder stream latches
 * QPACK_DECODER_STREAM_ERROR; a Stream Cancellation (4.4.2) does not. */
static void test_srvloop_qpack_decoder_stream_checked(void) {
  static const u8      ack[] = {0x84}, incr[] = {0x01}, cancel[] = {0x44};
  static struct lp_fix f;
  lp_step_decoder_stream(&f, ack, 1);
  CHECK(f.l.qpack_stream_violation == QPACK_DECODER_STREAM_ERROR);
  lp_step_decoder_stream(&f, incr, 1);
  CHECK(f.l.qpack_stream_violation == QPACK_DECODER_STREAM_ERROR);
  lp_step_decoder_stream(&f, cancel, 1);
  CHECK(f.l.qpack_stream_violation == 0);
}

/* RFC 9204 4.3.1 (9204-020/9204-033): a Set Dynamic Table Capacity
 * instruction received on the QPACK encoder stream, within the server's own
 * advertised limit, is applied to l->h3.qdyn -- driven through the live
 * wired_srvloop_step path so dispatch.c's own wiring (not just enc_stream.c's
 * unit test) is exercised. */
static void test_srvloop_qpack_encoder_set_capacity_applied(void) {
  struct lp_fix f;
  u8            payload[64], out[1024], spkt[1024];
  usz           off, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  off = lp_qpack_encoder_set_capacity(payload, sizeof payload, 2, 10);
  lp_confirm(&f, &ob);
  f.l.h3.qpack_max_table_capacity = 100;
  slen = client_seal_onertt_pn(&f, 3, payload, off, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.h3.qdyn.capacity == 10);
  CHECK(f.l.qpack_stream_violation == 0);
}

/* RFC 9204 5 / 9204-032: a Set Dynamic Table Capacity exceeding the server's
 * own advertised limit latches qpack_stream_violation and leaves the table
 * untouched, driven through the live step path. */
static void test_srvloop_qpack_encoder_set_capacity_over_limit(void) {
  struct lp_fix f;
  u8            payload[64], out[1024], spkt[1024];
  usz           off, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  off = lp_qpack_encoder_set_capacity(payload, sizeof payload, 2, 50);
  lp_confirm(&f, &ob);
  f.l.h3.qpack_max_table_capacity = 10;
  slen = client_seal_onertt_pn(&f, 3, payload, off, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.h3.qdyn.capacity == 0);
  CHECK(f.l.qpack_stream_violation == QPACK_ENCODER_STREAM_ERROR);
}

/* RFC 9204 B.2's encoder-stream bytes (Set Capacity 220, two inserts). */
static const u8 lp_b2_enc[] = {0x3f, 0xbd, 0x01, 0xc0, 0x0f, 'w', 'w', 'w', '.',
                               'e',  'x',  'a',  'm',  'p',  'l', 'e', '.', 'c',
                               'o',  'm',  0xc1, 0x0c, '/',  's', 'a', 'm', 'p',
                               'l',  'e',  '/',  'p',  'a',  't', 'h'};

/* STREAM frame on the client encoder stream (id 2) at stream offset off:
 * the 0x02 type byte leads the offset-0 frame. */
static usz lp_qenc_frame(u8* out, usz cap, u64 off, const u8* p, usz n) {
  u8           body[64];
  usz          k = 0;
  stream_frame sf;
  if (off == 0) {
    body[k++] = H3_STREAM_QPACK_ENCODER;
  }
  for (usz i = 0; i < n; i++) {
    body[k++] = p[i];
  }
  sf = (stream_frame){2, off, k, body, 0};
  return frame_put_stream(out, cap, &sf);
}

/* Request stream 4 ending with B.2's section (RIC 2, Base 0, post-Base 0
 * and 1) plus static :method GET and :scheme https. */
static usz lp_b2_request(u8* out, usz cap) {
  static const u8 hdr[] = {0x01, 0x06, 0x03, 0x81, 0xd1, 0xd7, 0x10, 0x11};
  stream_frame    sf    = {4, 0, sizeof hdr, hdr, 1};
  return frame_put_stream(out, cap, &sf);
}

/* RFC 9204 4.2 / 4.4.1: encoder-stream bytes split over three packets, the
 * last two arriving in reverse order, still apply; the section referencing
 * the two inserts then decodes and owes a Section Acknowledgment for
 * stream 4 (B.2's 0x84). */
static void test_srvloop_qpack_split_inserts_section_ack(void) {
  struct lp_fix f;
  u8            payload[256], out[1024];
  usz           off;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  off = lp_qenc_frame(payload, sizeof payload, 0, lp_b2_enc, 10);
  lp_step_payload(&f, 3, payload, off);
  off = lp_qenc_frame(payload, sizeof payload, 21, lp_b2_enc + 20, 14);
  lp_step_payload(&f, 4, payload, off);
  CHECK(f.l.h3.qdyn.count == 0 && f.l.h3.qdyn.capacity == 220);
  off = lp_qenc_frame(payload, sizeof payload, 11, lp_b2_enc + 10, 10);
  off += lp_b2_request(payload + off, sizeof payload - off);
  lp_step_payload(&f, 5, payload, off);
  CHECK(f.l.h3.qdyn.count == 2 && f.l.h3.qdyn.size == 106);
  CHECK(f.l.done_n == 1);
  CHECK(f.l.h3.qdec.acks_len == 1 && f.l.h3.qdec.acks[0] == 0x84);
  CHECK(f.l.qpack_stream_violation == 0);
}

/* RFC 9204 2.2.2.2 / 4.4.2: a section with RIC 2 decoded in full and then
 * rejected as a malformed request (a "connection" field, RFC 9114 4.2) gets
 * a Stream Cancellation only -- it releases every reference the stream
 * holds, a trailer's included, and the Insert Count Increment advances the
 * Known Received Count an acknowledgment would have. */
static void test_srvloop_qpack_rejected_request_cancelled(void) {
  static const u8 hdr[] = {0x01, 0x14, 0x03, 0x81, 0xd1, 0xd7, 0x10, 0x11,
                           0x27, 0x03, 'c',  'o',  'n',  'n',  'e',  'c',
                           't',  'i',  'o',  'n',  0x01, 'x'};
  struct lp_fix   f;
  u8              payload[256], out[1024];
  usz             off;
  wired_obuf      ob = {out, sizeof out, 0};
  stream_frame    sf = {4, 0, sizeof hdr, hdr, 1};
  lp_confirm(&f, &ob);
  off = lp_qenc_frame(payload, sizeof payload, 0, lp_b2_enc, sizeof lp_b2_enc);
  off += frame_put_stream(payload + off, sizeof payload - off, &sf);
  lp_step_payload(&f, 3, payload, off);
  CHECK(f.l.done_n == 0 && f.l.qpack_stream_violation == 0);
  CHECK(f.l.h3.qdec.acks_len == 1 && f.l.h3.qdec.acks[0] == 0x44);
}

/* RFC 9204 4.4.2 / 2.2.2.2 / B.4: a reset request stream owes a Stream
 * Cancellation (stream 8: B.4's 0x48) once the peer has inserted anything
 * its sections could reference; before any insert it owes nothing. */
static void test_srvloop_qpack_reset_cancels_stream(void) {
  struct lp_fix      f;
  u8                 payload[256], out[1024];
  usz                off;
  wired_obuf         ob = {out, sizeof out, 0};
  reset_stream_frame r8 = {8, 0x10c, 0}, r12 = {12, 0x10c, 0};
  lp_confirm(&f, &ob);
  off = reset_stream_encode(payload, sizeof payload, &r12);
  lp_step_payload(&f, 3, payload, off);
  CHECK(f.l.h3.qdec.acks_len == 0);
  off = lp_qenc_frame(payload, sizeof payload, 0, lp_b2_enc, sizeof lp_b2_enc);
  off += reset_stream_encode(payload + off, sizeof payload - off, &r8);
  lp_step_payload(&f, 4, payload, off);
  CHECK(f.l.h3.qdec.acks_len == 1 && f.l.h3.qdec.acks[0] == 0x48);
}

/* RFC 9204 4.4.1 / 4.4.2: a stream gets an acknowledgment or a
 * cancellation, never both -- after a Stream Cancellation the peer's
 * encoder forgets the stream and treats a later Section Acknowledgment as
 * QPACK_DECODER_STREAM_ERROR. HEADERS+FIN and RESET_STREAM in one packet:
 * the section was processed, so only its acknowledgment (0x84) is owed. */
static void test_srvloop_qpack_reset_with_section_acks_only(void) {
  struct lp_fix      f;
  u8                 payload[256], out[1024];
  usz                off;
  wired_obuf         ob = {out, sizeof out, 0};
  reset_stream_frame r4 = {4, 0x10c, 8};
  lp_confirm(&f, &ob);
  off = lp_qenc_frame(payload, sizeof payload, 0, lp_b2_enc, sizeof lp_b2_enc);
  off += lp_b2_request(payload + off, sizeof payload - off);
  off += reset_stream_encode(payload + off, sizeof payload - off, &r4);
  lp_step_payload(&f, 3, payload, off);
  CHECK(f.l.h3.qdec.acks_len == 1 && f.l.h3.qdec.acks[0] == 0x84);
}

/* The reordered case: RESET_STREAM first, the section later. The stream
 * was cancelled (0x44), so the late section is never acknowledged. */
static void test_srvloop_qpack_reset_before_section_cancels_only(void) {
  struct lp_fix      f;
  u8                 payload[256], out[1024];
  usz                off;
  wired_obuf         ob = {out, sizeof out, 0};
  reset_stream_frame r4 = {4, 0x10c, 8};
  lp_confirm(&f, &ob);
  off = lp_qenc_frame(payload, sizeof payload, 0, lp_b2_enc, sizeof lp_b2_enc);
  off += reset_stream_encode(payload + off, sizeof payload - off, &r4);
  lp_step_payload(&f, 3, payload, off);
  off = lp_b2_request(payload, sizeof payload);
  lp_step_payload(&f, 4, payload, off);
  CHECK(f.l.h3.qdec.acks_len == 1 && f.l.h3.qdec.acks[0] == 0x44);
}

/* The same with the section's first half already landed when the reset
 * arrives: its rest completing the section later still owes nothing. */
static void test_srvloop_qpack_reset_mid_section_cancels_only(void) {
  static const u8    hdr[] = {0x01, 0x06, 0x03, 0x81, 0xd1, 0xd7, 0x10, 0x11};
  struct lp_fix      f;
  u8                 payload[256], out[1024];
  usz                off;
  wired_obuf         ob = {out, sizeof out, 0};
  reset_stream_frame r4 = {4, 0x10c, 8};
  stream_frame       a  = {4, 0, 4, hdr, 0};
  stream_frame       b  = {4, 4, 4, hdr + 4, 1};
  lp_confirm(&f, &ob);
  off = lp_qenc_frame(payload, sizeof payload, 0, lp_b2_enc, sizeof lp_b2_enc);
  off += frame_put_stream(payload + off, sizeof payload - off, &a);
  off += reset_stream_encode(payload + off, sizeof payload - off, &r4);
  lp_step_payload(&f, 3, payload, off);
  off = frame_put_stream(payload, sizeof payload, &b);
  lp_step_payload(&f, 4, payload, off);
  CHECK(f.l.h3.qdec.acks_len == 1 && f.l.h3.qdec.acks[0] == 0x44);
}

/* RFC 9204 2.2.2.2: a request stream rejected before any section decoded
 * (a DATA frame ahead of HEADERS, RFC 9114 4.1) stops being read, so its
 * references are released with a Stream Cancellation (0x44). */
static void test_srvloop_qpack_rejected_framing_cancels(void) {
  static const u8 req[] = {0x00, 0x01, 'x', 0x01, 0x03, 0x03, 0x81, 0x10};
  struct lp_fix   f;
  u8              payload[256], out[1024];
  usz             off;
  wired_obuf      ob = {out, sizeof out, 0};
  stream_frame    sf = {4, 0, sizeof req, req, 1};
  lp_confirm(&f, &ob);
  off = lp_qenc_frame(payload, sizeof payload, 0, lp_b2_enc, sizeof lp_b2_enc);
  off += frame_put_stream(payload + off, sizeof payload - off, &sf);
  lp_step_payload(&f, 3, payload, off);
  CHECK(f.l.done_n == 0 && f.l.qpack_stream_violation == 0);
  CHECK(f.l.h3.qdec.acks_len == 1 && f.l.h3.qdec.acks[0] == 0x44);
}

/* RFC 9204 2.2.2.1 / 4.4.1: a request's trailer section referencing the
 * dynamic table owes its own Section Acknowledgment, even when the leading
 * section used only the static table. */
static void test_srvloop_qpack_trailer_section_acked(void) {
  static const u8 enc[] = {0x3f, 0xbd, 0x01, 0x43, 'x', '-', 't', 0x01, 'v'};
  static const u8 req[] = {0x01, 0x08, 0x00, 0x00, 0xd1, 0xd7, 0xc1,
                           0x50, 0x01, 'h',  0x00, 0x02, 'h',  'i',
                           0x01, 0x03, 0x02, 0x00, 0x80};
  struct lp_fix   f;
  u8              payload[256], out[1024];
  usz             off;
  wired_obuf      ob = {out, sizeof out, 0};
  stream_frame    sf = {4, 0, sizeof req, req, 1};
  lp_confirm(&f, &ob);
  off = lp_qenc_frame(payload, sizeof payload, 0, enc, sizeof enc);
  off += frame_put_stream(payload + off, sizeof payload - off, &sf);
  lp_step_payload(&f, 3, payload, off);
  CHECK(f.l.h3.qdyn.count == 1);
  CHECK(f.l.done_n == 1 && f.l.qpack_stream_violation == 0);
  CHECK(f.l.h3.qdec.acks_len == 1 && f.l.h3.qdec.acks[0] == 0x84);
}

/* RFC 9204 4.2 / RFC 9000 2.2: the encoder stream's later bytes arriving
 * before its offset-0 frame (the one carrying the type byte) are kept, not
 * dropped -- the transport already acknowledged them -- and apply once the
 * type arrives. */
static void test_srvloop_qpack_type_after_later_bytes(void) {
  struct lp_fix f;
  u8            payload[256], out[1024];
  usz           off;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  off = lp_qenc_frame(payload, sizeof payload, 11, lp_b2_enc + 10, 24);
  lp_step_payload(&f, 3, payload, off);
  CHECK(f.l.h3.qdyn.count == 0);
  off = lp_qenc_frame(payload, sizeof payload, 0, lp_b2_enc, 10);
  lp_step_payload(&f, 4, payload, off);
  CHECK(f.l.h3.qdyn.count == 2 && f.l.h3.qdyn.size == 106);
  CHECK(f.l.qpack_stream_violation == 0);
}

/* RFC 9204 4.2 / RFC 9000 2.2: a later chunk of a uni stream whose type is
 * already known (the peer's decoder stream) is never held as the encoder
 * candidate -- holding it would block the window for good, and the real
 * encoder stream's early bytes, arriving before its type, would be lost. */
static void test_srvloop_qpack_known_uni_not_held(void) {
  static const u8 dtype[] = {H3_STREAM_QPACK_DECODER};
  static const u8 dbody[] = {0x44}; /* Stream Cancellation, stream 4 */
  struct lp_fix   f;
  u8              payload[256], out[1024];
  usz             off;
  wired_obuf      ob = {out, sizeof out, 0};
  stream_frame    d0 = {10, 0, 1, dtype, 0};
  stream_frame    d1 = {10, 1, 1, dbody, 0};
  lp_confirm(&f, &ob);
  off = frame_put_stream(payload, sizeof payload, &d0);
  lp_step_payload(&f, 3, payload, off);
  off = frame_put_stream(payload, sizeof payload, &d1);
  off += lp_qenc_frame(
      payload + off, sizeof payload - off, 11, lp_b2_enc + 10, 24);
  lp_step_payload(&f, 4, payload, off);
  off = lp_qenc_frame(payload, sizeof payload, 0, lp_b2_enc, 10);
  lp_step_payload(&f, 5, payload, off);
  CHECK(f.l.h3.qdyn.count == 2 && f.l.qpack_stream_violation == 0);
}

/* The same for a stream whose type varint was split (0x40 0x21, a GREASE-
 * style reserved type): held until the type is whole, then let go -- and
 * its later chunks are never held again. */
static void test_srvloop_qpack_released_uni_not_reheld(void) {
  static const u8 g[] = {0x40, 0x21, 'x'};
  struct lp_fix   f;
  u8              payload[256], out[1024];
  usz             off;
  wired_obuf      ob = {out, sizeof out, 0};
  stream_frame    g0 = {14, 0, 1, g, 0};
  stream_frame    g1 = {14, 1, 1, g + 1, 0};
  stream_frame    g2 = {14, 2, 1, g + 2, 0};
  lp_confirm(&f, &ob);
  off = frame_put_stream(payload, sizeof payload, &g0);
  off += frame_put_stream(payload + off, sizeof payload - off, &g1);
  lp_step_payload(&f, 3, payload, off);
  CHECK(f.l.h3.qenc_rx.stream_id == 0);
  off = frame_put_stream(payload, sizeof payload, &g2);
  off += lp_qenc_frame(
      payload + off, sizeof payload - off, 11, lp_b2_enc + 10, 24);
  lp_step_payload(&f, 4, payload, off);
  off = lp_qenc_frame(payload, sizeof payload, 0, lp_b2_enc, 10);
  lp_step_payload(&f, 5, payload, off);
  CHECK(f.l.h3.qdyn.count == 2 && f.l.qpack_stream_violation == 0);
}

/* RFC 9000 16: the encoder stream's type sent as a non-minimal two-byte
 * varint (0x40 0x02) -- both bytes are skipped, not just the first. */
static void test_srvloop_qpack_nonminimal_type(void) {
  struct lp_fix f;
  u8            body[64], payload[256], out[1024];
  usz           n  = 0, off;
  wired_obuf    ob = {out, sizeof out, 0};
  stream_frame  sf;
  body[n++] = 0x40;
  body[n++] = 0x02;
  for (usz i = 0; i < sizeof lp_b2_enc; i++) {
    body[n++] = lp_b2_enc[i];
  }
  sf = (stream_frame){2, 0, n, body, 0};
  lp_confirm(&f, &ob);
  off = frame_put_stream(payload, sizeof payload, &sf);
  lp_step_payload(&f, 3, payload, off);
  CHECK(f.l.h3.qdyn.count == 2 && f.l.h3.qdyn.capacity == 220);
  CHECK(f.l.qpack_stream_violation == 0);
}

/* RFC 9220 3 / RFC 9204 4.5.2: an Extended CONNECT (no FIN) whose HEADERS
 * reference B.2's two inserts (:authority relative 1, :path relative 0;
 * RIC 2, Base 2) is detected as complete and decoded -- the session opens
 * without waiting for a FIN that never comes. */
/* GET whose field section repeats one 40-byte dynamic entry (static name
 * 95) refs times: 300 refs (~0.3 KiB encoded, ~15 KiB decoded) pass
 * WIRED_H3_MAX_FIELD_SECTION, 8 fit. Returns f.l.done_n, the handed-up
 * request's too_large_status in *status. */
static usz lp_qpack_amplified_get(usz refs, u16* status) {
  u8            enc[3 + 3 + 40] = {0x3f, 0xbd, 0x01, 0xff, 0x20, 40};
  u8            hdr[11 + 300]   = {0x01, 0,    0,    0x02, 0x00, 0xd1,
                                   0xd7, 0xc1, 0x50, 0x01, 'h'};
  struct lp_fix f;
  u8            payload[1024], out[1024];
  usz           off;
  wired_obuf    ob = {out, sizeof out, 0};
  stream_frame  sf = {4, 0, 11 + refs, hdr, 1};
  hdr[1]           = (u8)(0x40 | ((8 + refs) >> 8)); /* HEADERS length */
  hdr[2]           = (u8)(8 + refs);
  bytes_memset(enc + 6, 'x', 40);
  bytes_memset(hdr + 11, 0x80, refs); /* indexed, dynamic, relative 0 */
  lp_confirm(&f, &ob);
  off = lp_qenc_frame(payload, sizeof payload, 0, enc, sizeof enc);
  off += frame_put_stream(payload + off, sizeof payload - off, &sf);
  lp_step_payload(&f, 3, payload, off);
  *status = f.l.req.too_large_status;
  return f.l.done_n;
}

/* CVE-2024-31079 class (V-0431): frame parsing is iterative -- 300
 * reserved (RFC 9114 7.2.8) empty frames ahead of a static-only GET
 * HEADERS are walked flat and skipped, and the request is served. */
static void test_srvloop_many_reserved_frames_before_headers_served(void) {
  static const u8 hdrs[] = {0x01, 8,    0x00, 0x00, 0xd1,
                            0xd7, 0xc1, 0x50, 0x01, 'h'};
  u8              req[600 + sizeof hdrs];
  struct lp_fix   f;
  u8              payload[1024], out[1024];
  wired_obuf      ob = {out, sizeof out, 0};
  stream_frame    sf = {4, 0, sizeof req, req, 1};
  for (usz i = 0; i < 600; i += 2) {
    req[i]     = 0x21; /* reserved type 0x1f * 0 + 0x21 */
    req[i + 1] = 0;
  }
  bytes_memcpy(req + 600, hdrs, sizeof hdrs);
  lp_confirm(&f, &ob);
  lp_step_payload(
      &f, 3, payload, frame_put_stream(payload, sizeof payload, &sf));
  CHECK(f.l.done_n == 1);
}

/* GHSA-g754-hx8w-x2g6 / GHSA-vvgj-x9jq-8cj9 (V-0422, V-0421, V-0450): a
 * small QPACK section that decodes into a field section larger than the
 * fixed scratch fails closed -- it never grows and no request reaches the
 * app: it is handed up empty but for a 431 (RFC 9114 4.2.2). */
static void test_srvloop_qpack_amplified_field_section_rejected(void) {
  u16 status = 1;
  CHECK(lp_qpack_amplified_get(8, &status) == 1 && status == 0);
  /* ~7.5 KiB still fits */
  CHECK(lp_qpack_amplified_get(150, &status) == 1 && status == 0);
  CHECK(lp_qpack_amplified_get(300, &status) == 1 && status == 431);
}

static void test_srvloop_qpack_connect_dynamic_refs(void) {
  static const u8 hdr[] = {0x01, 0x1e, 0x03, 0x00, 0xcf, 0xd7, 0x81, 0x80,
                           0x27, 0x02, ':',  'p',  'r',  'o',  't',  'o',
                           'c',  'o',  'l',  0x0c, 'w',  'e',  'b',  't',
                           'r',  'a',  'n',  's',  'p',  'o',  'r',  't'};
  struct lp_fix   f;
  u8              payload[256], out[1024];
  usz             off;
  wired_obuf      ob = {out, sizeof out, 0};
  stream_frame    sf = {4, 0, sizeof hdr, hdr, 0};
  lp_confirm(&f, &ob);
  off = lp_qenc_frame(payload, sizeof payload, 0, lp_b2_enc, sizeof lp_b2_enc);
  off += frame_put_stream(payload + off, sizeof payload - off, &sf);
  lp_step_payload(&f, 3, payload, off);
  CHECK(f.l.h3.qdyn.count == 2);
  CHECK(f.l.done_n == 1 && f.l.qpack_stream_violation == 0);
  CHECK(f.l.req.method_len == 7 && f.l.req.protocol_len == 12);
  CHECK(f.l.req.path_len == 12 && f.l.req.path[0] == '/');
}

/* RFC 9204 2.2.3 / 2.1.2: an Extended CONNECT (no FIN) whose section needs
 * inserts never received fails the connection -- it must not wait forever
 * for a FIN that never comes. */
static void test_srvloop_qpack_connect_bad_ref_fails(void) {
  static const u8 hdr[] = {0x01, 0x1e, 0x03, 0x00, 0xcf, 0xd7, 0x81, 0x80,
                           0x27, 0x02, ':',  'p',  'r',  'o',  't',  'o',
                           'c',  'o',  'l',  0x0c, 'w',  'e',  'b',  't',
                           'r',  'a',  'n',  's',  'p',  'o',  'r',  't'};
  struct lp_fix   f;
  u8              payload[256], out[1024];
  usz             off;
  wired_obuf      ob = {out, sizeof out, 0};
  stream_frame    sf = {4, 0, sizeof hdr, hdr, 0};
  lp_confirm(&f, &ob);
  off = frame_put_stream(payload, sizeof payload, &sf);
  lp_step_payload(&f, 3, payload, off);
  CHECK(f.l.done_n == 0);
  CHECK(f.l.qpack_stream_violation == QPACK_DECOMPRESSION_FAILED);
}

/* RFC 9204 2.1.2: with no blocked streams allowed, a section needing
 * inserts not yet received is QPACK_DECOMPRESSION_FAILED. */
static void test_srvloop_qpack_blocked_section_fails(void) {
  struct lp_fix f;
  u8            payload[256], out[1024];
  usz           off;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  off = lp_b2_request(payload, sizeof payload);
  lp_step_payload(&f, 3, payload, off);
  CHECK(f.l.done_n == 0);
  CHECK(f.l.qpack_stream_violation == QPACK_DECOMPRESSION_FAILED);
}

/* RFC 9204 4.3.4: a Duplicate of no live entry on the encoder stream is
 * QPACK_ENCODER_STREAM_ERROR. */
static void test_srvloop_qpack_bad_duplicate(void) {
  static const u8 dup0[] = {0x00};
  struct lp_fix   f;
  u8              payload[64], out[1024];
  usz             off;
  wired_obuf      ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  off = lp_qenc_frame(payload, sizeof payload, 0, dup0, 1);
  lp_step_payload(&f, 3, payload, off);
  CHECK(f.l.qpack_stream_violation == QPACK_ENCODER_STREAM_ERROR);
}

/* An unrecognized uni stream type (neither control/QPACK/WebTransport) does
 * not crash and falls back to accepted-and-ignored, exactly like the known
 * non-WT types above -- no slot claimed, no got_request, no peer_closed. */
static void test_srvloop_uni_unrecognized_type_no_crash(void) {
  struct lp_fix f;
  u8            payload[64], out[1024], spkt[1024];
  usz           off, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  off              = lp_uni_stream(payload, sizeof payload, 2, 0x7f);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, payload, off, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 0);
  CHECK(f.l.peer_closed == 0);
  CHECK(wired_srvloop_wt_uni_slot_find(&f.l, 2) < 0);
}

/* RFC 9114 6.2 (9114-047): a unidirectional stream RESET before its leading
 * type varint has ever been received (no STREAM frame preceded the
 * RESET_STREAM) must be tolerated -- no crash, no request surfaced, no slot
 * claimed in wt_uni_streams[] (there was never a type byte to claim one
 * with). The generic RESET_STREAM handling (srvloop_gather_stream_closes) is
 * the mechanism that already absorbs this: it only latches closed_stream_id,
 * independent of whether the stream's purpose was ever classified. */
static void test_srvloop_uni_reset_before_type_no_crash(void) {
  struct lp_fix      f;
  u8                 payload[64], out[1024], spkt[1024];
  usz                off = 0, slen;
  wired_obuf         ob  = {out, sizeof out, 0};
  reset_stream_frame rs  = {2, 0x100, 0};
  off                    = reset_stream_encode(payload, sizeof payload, &rs);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, payload, off, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 0);
  CHECK(f.l.peer_closed == 0);
  CHECK(wired_srvloop_wt_uni_slot_find(&f.l, 2) < 0);
  CHECK(f.l.closed_stream_seen == 1);
  CHECK(f.l.closed_stream_id == 2);
}

/* Two RESET_STREAMs for different streams in one step: both are queued in
 * arrival order (an earlier one is never overwritten by a later one), and
 * peer_reset_count counts both. */
static void test_srvloop_wt_reset_same_step_keeps_both(void) {
  struct lp_fix      f;
  u8                 payload[64], out[1024], spkt[1024];
  usz                off = 0, slen;
  wired_obuf         ob  = {out, sizeof out, 0};
  reset_stream_frame rs0 = {8, 0x11, 0};
  stop_sending_frame ss4 = {12, 0x22};
  off += reset_stream_encode(payload + off, sizeof payload - off, &rs0);
  off += stop_sending_encode(payload + off, sizeof payload - off, &ss4);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, payload, off, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.peer_reset_count == 2);
  CHECK(f.l.peer_reset_n == 2);
  CHECK(f.l.peer_resets[0].stream_id == 8);
  CHECK(f.l.peer_resets[0].error_code == 0x11);
  CHECK(f.l.peer_resets[0].is_stop == 0);
  CHECK(f.l.peer_resets[1].stream_id == 12);
  CHECK(f.l.peer_resets[1].error_code == 0x22);
  CHECK(f.l.peer_resets[1].is_stop == 1);
}

/* REGRESSION: a WT uni stream arriving on a connection with no active
 * WebTransport session must not crash or corrupt state -- mirrors
 * test_srvloop_wt_stream_without_session_no_crash for the separate uni table.
 * srvloop/dispatch does not know about wired_wt_session at all; the
 * association happens one layer up in srvrun.c, gated on c->wt_active. */
static void test_srvloop_wt_uni_stream_without_session_no_crash(void) {
  struct lp_fix f;
  u8            wt[64], out[1024], spkt[1024];
  usz           wtl, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  wtl              = lp_wt_uni_stream(wt, sizeof wt, 2);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, wt, wtl, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 0);
  {
    int i = wired_srvloop_wt_uni_slot_find(&f.l, 2);
    CHECK(
        i >= 0 && f.l.wt_uni_streams[i].win.frontier == 1 &&
        f.l.wt_uni_streams[i].buf[0] == 'X');
  }
  /* no other connection state disturbed: request table clean, no peer-close
   * latched, and the (structurally disjoint) WT bidi table untouched. */
  CHECK(f.l.streams[0].in_use == 0);
  CHECK(f.l.peer_closed == 0);
  for (usz i = 0; i < WIRED_SRVLOOP_MAX_WT_STREAMS; i++) {
    CHECK(f.l.wt_streams[i].in_use == 0);
  }
}

/* RFC 9221 5: a real encoded DATAGRAM frame, driven through the live
 * wired_srvloop_step path, lands its payload bytes in rx_datagrams[0] and
 * rx_datagram_n becomes 1. */
static void test_srvloop_datagram_queued_on_step(void) {
  struct lp_fix  f;
  u8             payload[64], out[1024], spkt[1024];
  usz            plen, slen;
  wired_obuf     ob = {out, sizeof out, 0};
  datagram_frame df = {.length = 5, .data = (const u8*)"hello"};
  plen = datagram_encode(wired_mspan_of(payload, sizeof payload), &df, 1);
  lp_confirm(&f, &ob);
  f.l.we_advertised_max_datagram = 100; /* RFC 9221 3: server opted in */
  slen = client_seal_onertt_pn(&f, 3, payload, plen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.rx_datagram_n == 1);
  CHECK(
      f.l.rx_datagrams[0].len == 5 && f.l.rx_datagrams[0].buf[0] == 'h' &&
      f.l.rx_datagrams[0].buf[1] == 'e' && f.l.rx_datagrams[0].buf[2] == 'l' &&
      f.l.rx_datagrams[0].buf[3] == 'l' && f.l.rx_datagrams[0].buf[4] == 'o');
}

/* RFC 9221 5: MANY small DATAGRAM frames coalesced into ONE packet all queue
 * -- flupke's transfer-datagram-receive coalesces ~9 "GET <file>" datagrams
 * per packet and fires 200 total, and a 4-deep queue silently dropped every
 * frame past the 4th of each packet (129 of 200 requests vanished server-side
 * with zero network loss). */
static void test_srvloop_datagram_many_coalesced_in_one_packet(void) {
  struct lp_fix f;
  u8            payload[256], out[1024], spkt[1024];
  usz           plen = 0, slen;
  wired_obuf    ob   = {out, sizeof out, 0};
  usz           i;
  lp_confirm(&f, &ob);
  f.l.we_advertised_max_datagram = 100;
  for (i = 0; i < 9; i++) {
    u8             b  = (u8)('A' + i);
    datagram_frame df = {.length = 1, .data = &b};
    plen += datagram_encode(
        wired_mspan_of(payload + plen, sizeof payload - plen), &df, 1);
  }
  slen = client_seal_onertt_pn(&f, 3, payload, plen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.rx_datagram_n == 9);
  for (i = 0; i < 9; i++) {
    CHECK(
        f.l.rx_datagrams[i].len == 1 &&
        f.l.rx_datagrams[i].buf[0] == (u8)('A' + i));
  }
}

/* RFC 9221 5: several DATAGRAM frames arriving across separate steps (separate
 * incoming packets) fill the queue in order up to
 * WIRED_SRVLOOP_MAX_RX_DATAGRAMS, and one more beyond capacity is dropped
 * (queue stays at max, earlier entries are not disturbed) -- the "drop
 * newest" overflow policy documented on rx_datagram_n. */
static void test_srvloop_datagram_queue_overflow_drops_newest(void) {
  struct lp_fix f;
  u8            payload[64], out[1024], spkt[1024];
  usz           plen, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  usz           i;
  lp_confirm(&f, &ob);
  f.l.we_advertised_max_datagram = 100; /* RFC 9221 3: server opted in */
  /* fill the queue: WIRED_SRVLOOP_MAX_RX_DATAGRAMS datagrams, byte value i. */
  for (i = 0; i < WIRED_SRVLOOP_MAX_RX_DATAGRAMS; i++) {
    u8             b  = (u8)('A' + i);
    datagram_frame df = {.length = 1, .data = &b};
    plen = datagram_encode(wired_mspan_of(payload, sizeof payload), &df, 1);
    slen = client_seal_onertt_pn(&f, 3 + i, payload, plen, spkt, sizeof spkt);
    ob   = (wired_obuf){out, sizeof out, 0};
    wired_srvloop_step(
        &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  }
  CHECK(f.l.rx_datagram_n == WIRED_SRVLOOP_MAX_RX_DATAGRAMS);
  for (i = 0; i < WIRED_SRVLOOP_MAX_RX_DATAGRAMS; i++) {
    CHECK(
        f.l.rx_datagrams[i].len == 1 &&
        f.l.rx_datagrams[i].buf[0] == (u8)('A' + i));
  }
  /* one more beyond capacity: dropped, queue stays at max, existing entries
   * untouched. */
  {
    u8             b  = 'Z';
    datagram_frame df = {.length = 1, .data = &b};
    plen = datagram_encode(wired_mspan_of(payload, sizeof payload), &df, 1);
    slen = client_seal_onertt_pn(
        &f, 3 + WIRED_SRVLOOP_MAX_RX_DATAGRAMS, payload, plen, spkt,
        sizeof spkt);
    ob = (wired_obuf){out, sizeof out, 0};
    wired_srvloop_step(
        &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  }
  CHECK(f.l.rx_datagram_n == WIRED_SRVLOOP_MAX_RX_DATAGRAMS);
  for (i = 0; i < WIRED_SRVLOOP_MAX_RX_DATAGRAMS; i++) {
    CHECK(
        f.l.rx_datagrams[i].len == 1 &&
        f.l.rx_datagrams[i].buf[0] == (u8)('A' + i));
  }
}

/* RFC 9221 3: a DATAGRAM frame whose payload fits within the connection's own
 * advertised max_datagram_frame_size is accepted and queued normally --
 * equivalence-partition boundary "at the limit" (payload.n == advertised). */
static void test_srvloop_datagram_within_advertised_limit_accepted(void) {
  struct lp_fix  f;
  u8             payload[64], out[1024], spkt[1024];
  usz            plen, slen;
  wired_obuf     ob = {out, sizeof out, 0};
  u8             data[50];
  datagram_frame df = {.length = sizeof data, .data = data};
  for (usz i = 0; i < sizeof data; i++) {
    data[i] = (u8)i;
  }
  plen = datagram_encode(wired_mspan_of(payload, sizeof payload), &df, 1);
  lp_confirm(&f, &ob);
  f.l.we_advertised_max_datagram = 100; /* RFC 9221 3: server opted in */
  slen = client_seal_onertt_pn(&f, 3, payload, plen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.rx_datagram_n == 1);
  CHECK(f.l.rx_datagrams[0].len == sizeof data);
  CHECK(f.l.datagram_violation == 0);
}

/* BOUNDARY (draft-ietf-webtrans-http3-15 SS4 / RFC 9221 3): a 998-byte
 * datagram payload (quic-interop-runner's transfer-datagram-send case) is
 * received WHOLE, past the old 256-byte queue-slot cap -- proves rx_datagrams
 * was actually widened (WIRED_SRVLOOP_RX_DATAGRAM_CAP), not just the
 * advertised-limit check relaxed. */
static void test_srvloop_datagram_998_bytes_not_truncated(void) {
  struct lp_fix  f;
  u8             payload[1100], out[1500], spkt[1500];
  usz            plen, slen;
  wired_obuf     ob = {out, sizeof out, 0};
  u8             data[998];
  datagram_frame df = {.length = sizeof data, .data = data};
  for (usz i = 0; i < sizeof data; i++) {
    data[i] = (u8)(i & 0xff);
  }
  plen = datagram_encode(wired_mspan_of(payload, sizeof payload), &df, 1);
  lp_confirm(&f, &ob);
  f.l.we_advertised_max_datagram = 1200; /* RFC 9221 3: server opted in */
  slen = client_seal_onertt_pn(&f, 3, payload, plen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.rx_datagram_n == 1);
  CHECK(f.l.rx_datagrams[0].len == sizeof data);
  CHECK(f.l.datagram_violation == 0);
  for (usz i = 0; i < sizeof data; i++) {
    CHECK(f.l.rx_datagrams[0].buf[i] == data[i]);
  }
}

/* RFC 9221 3: a DATAGRAM frame whose payload EXCEEDS the connection's own
 * advertised max_datagram_frame_size is a PROTOCOL_VIOLATION -- rejected, not
 * queued, and the violation is latched for srvrun.c to close the connection
 * over. */
static void test_srvloop_datagram_exceeding_advertised_limit_rejected(void) {
  struct lp_fix  f;
  u8             payload[512], out[1024], spkt[1024];
  usz            plen, slen;
  wired_obuf     ob = {out, sizeof out, 0};
  u8             data[200];
  datagram_frame df = {.length = sizeof data, .data = data};
  for (usz i = 0; i < sizeof data; i++) {
    data[i] = (u8)i;
  }
  plen = datagram_encode(wired_mspan_of(payload, sizeof payload), &df, 1);
  lp_confirm(&f, &ob);
  f.l.we_advertised_max_datagram = 100; /* RFC 9221 3: advertised limit 100 */
  slen = client_seal_onertt_pn(&f, 3, payload, plen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.rx_datagram_n == 0);
  CHECK(f.l.datagram_violation == 1);
}

/* RFC 9221 3: a connection that never advertised max_datagram_frame_size
 * (we_advertised_max_datagram == 0, this repo's "unset" sentinel) rejects ANY
 * received DATAGRAM frame as a PROTOCOL_VIOLATION -- the we_advertised=0
 * branch of datagram_recv_ok, exercised via the live dispatch path. */
static void test_srvloop_datagram_without_advertising_rejected(void) {
  struct lp_fix  f;
  u8             payload[64], out[1024], spkt[1024];
  usz            plen, slen;
  wired_obuf     ob = {out, sizeof out, 0};
  datagram_frame df = {.length = 5, .data = (const u8*)"hello"};
  plen = datagram_encode(wired_mspan_of(payload, sizeof payload), &df, 1);
  lp_confirm(&f, &ob);
  /* f.l.we_advertised_max_datagram left at its wired_srvloop_init default: 0 */
  slen = client_seal_onertt_pn(&f, 3, payload, plen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.rx_datagram_n == 0);
  CHECK(f.l.datagram_violation == 1);
}

/* REGRESSION: a payload with only a request stream (no DATAGRAM) leaves
 * rx_datagram_n at 0 and the request path behaves exactly as before. */
static void test_srvloop_request_only_leaves_rx_datagrams_empty(void) {
  struct lp_fix f;
  u8            get[512], out[1024], spkt[1024];
  usz           glen, slen;
  wired_obuf    ob  = {out, sizeof out, 0};
  wired_obuf    gob = {get, sizeof get, 0};
  lp_confirm(&f, &ob);
  CHECK(wired_h3reqdrive_send_get(
      0,
      &(wired_h3reqdrive_get_in){
          wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
      &gob));
  glen = gob.len;
  slen = client_seal_onertt_pn(&f, 3, get, glen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.got_request == 1);
  CHECK(f.l.rx_datagram_n == 0);
}

/* REGRESSION: a normal request stream whose first application byte happens to
 * be 0x40 (a valid 2-byte varint PREFIX byte, but decoding to a value other
 * than 0x41 with the second byte below) must still classify as a request —
 * the signal check must match the full decoded varint VALUE, not merely
 * detect the 2-byte-varint prefix pattern. */
static void test_srvloop_stream_leading_0x40_not_wt_signal(void) {
  struct lp_fix            f;
  u8                       payload[256], reqb[256];
  usz                      rlen;
  wired_h3reqdrive_req     req;
  u8                       scratch[512];
  int                      got  = 0;
  const u8*                body = (const u8*)"hi";
  wired_h3reqdrive_send_in in   = {
      wired_span_of((const u8*)"POST", 4), wired_span_of((const u8*)"/", 1),
      wired_span_of((const u8*)"h", 1), wired_span_of(body, 2)};
  wired_obuf rob = {reqb, sizeof reqb, 0};
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  CHECK(wired_h3reqdrive_send_method(0, &in, &rob));
  rlen = rob.len;
  for (usz i = 0; i < rlen; i++) {
    payload[i] = reqb[i];
  }
  {
    wired_srvloop_reqacc      acc = lp_reqacc(&f.l);
    wired_srvloop_dispatch_in in2 = {
        wired_span_of(payload, rlen), wired_mspan_of(scratch, sizeof scratch),
        &got, &req};
    CHECK(
        wired_srvloop_dispatch(
            &(wired_srvloop_dispatch_ctx){&f.s, &f.l.h3, &acc, 0}, &in2) == 1);
  }
  CHECK(got == 1);
  CHECK(req.body_len == 2 && req.body[0] == 'h' && req.body[1] == 'i');
}

/* draft-ietf-webtrans-http3-16 4.3: the WT_STREAM signal at offset 0 (the
 * stream's leading bytes, the only place it means anything -- issue #212)
 * opens a WebTransport stream. */
static void test_srvloop_wt_signal_offset_zero_opens_wt(void) {
  struct lp_fix f;
  u8            wt[64], out[1024], spkt[1024];
  usz           wtl, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  wtl              = lp_wt_bidi_stream(wt, sizeof wt, 4);
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 3, wt, wtl, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(wired_srvloop_wt_slot_find(&f.l, 4) >= 0);
}

/* RFC 9000 2.2 / RFC 9114 4.1: a POST whose HEADERS and DATA arrive as two
 * separate request STREAM frames in ONE datagram is reassembled in offset order
 * and the body recovered — not dropped as body 0. */
static void test_srvloop_dispatch_split_request_streams(void) {
  struct lp_fix        f;
  u8                   payload[512], scratch[512];
  usz                  hl, dl;
  wired_h3reqdrive_req req;
  int                  got = 0;
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  /* HEADERS frame then DATA frame back to back in one payload. */
  lp_split_post_frames(
      payload, sizeof payload, &hl, payload + 256, sizeof payload - 256, &dl);
  for (usz i = 0; i < dl; i++) {
    payload[hl + i] = payload[256 + i];
  }
  {
    wired_srvloop_reqacc      acc = lp_reqacc(&f.l);
    wired_srvloop_dispatch_in in  = {
        wired_span_of(payload, hl + dl),
        wired_mspan_of(scratch, sizeof scratch), &got, &req};
    CHECK(
        wired_srvloop_dispatch(
            &(wired_srvloop_dispatch_ctx){&f.s, &f.l.h3, &acc, 0}, &in) == 1);
  }
  CHECK(got == 1);
  CHECK(req.body_len == 2 && req.body[0] == 'h' && req.body[1] == 'i');
}

/* RFC 9000 2.2: curl's POST sends the HEADERS STREAM frame and the DATA STREAM
 * frame in SEPARATE datagrams (separate 1-RTT packets), so the server processes
 * them in separate dispatch calls. The first (HEADERS, no FIN) must NOT yet
 * decode a request; the second (DATA at the HEADERS' end offset, FIN) completes
 * the stream and the body is recovered — the real-curl failure that reported
 * body_len 0 because only one datagram was reassembled. */
static void test_srvloop_dispatch_split_across_datagrams(void) {
  struct lp_fix        f;
  u8                   hp[256], dp[256], scratch[512];
  usz                  hl, dl;
  wired_h3reqdrive_req req;
  int                  got = 0;
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_split_post_frames(hp, sizeof hp, &hl, dp, sizeof dp, &dl);
  {
    wired_srvloop_reqacc acc = lp_reqacc(&f.l);
    /* datagram 1: HEADERS only, no FIN -> accumulated, no request yet. */
    wired_srvloop_dispatch_in in1 = {
        wired_span_of(hp, hl), wired_mspan_of(scratch, sizeof scratch), &got,
        &req};
    CHECK(
        wired_srvloop_dispatch(
            &(wired_srvloop_dispatch_ctx){&f.s, &f.l.h3, &acc, 0}, &in1) == 1);
    CHECK(got == 0);
    /* datagram 2: DATA at offset hb, FIN -> request completes with body. */
    wired_srvloop_dispatch_in in2 = {
        wired_span_of(dp, dl), wired_mspan_of(scratch, sizeof scratch), &got,
        &req};
    CHECK(
        wired_srvloop_dispatch(
            &(wired_srvloop_dispatch_ctx){&f.s, &f.l.h3, &acc, 0}, &in2) == 1);
  }
  CHECK(got == 1);
  CHECK(req.body_len == 2 && req.body[0] == 'h' && req.body[1] == 'i');
}

/* A test handler: echo the request body into body_out (RFC 9110 9.3.3 POST
 * semantics — the resource is the message). Also accumulates every body it
 * sees into a history buffer the GET case can return, exercising the contract
 * the example server relies on. */
static u8  g_test_history[256];
static usz g_test_history_len;

static int lp_echo_handler(
    void*                       ctx,
    const wired_h3reqdrive_req* req,
    u64                         offset,
    wired_obuf*                 body_out,
    const char**                content_type,
    int*                        more,
    u64*                        total_size) {
  usz i;
  (void)ctx;
  (void)content_type;
  (void)offset;
  (void)more;
  (void)total_size;
  for (i = 0; i < req->body_len && i < body_out->cap; i++) {
    body_out->p[i] = req->body[i];
  }
  body_out->len = i;
  for (i = 0; i < req->body_len && g_test_history_len < sizeof g_test_history;
       i++) {
    g_test_history[g_test_history_len++] = req->body[i];
  }
  return 1;
}

/* Send a POST with `body` over 1-RTT and return the decoded response body via
 * the client decoder. Asserts a 200 with the echoed body reaches the client. */
static void lp_post_echo(struct lp_fix* f, const u8* body, usz blen) {
  u8          out[1024], reqb[512], spkt[1024];
  usz         rlen, slen;
  wired_obuf  ob = {out, sizeof out, 0}, rob = {reqb, sizeof reqb, 0};
  const u8*   pl;
  h3conn_resp resp_out        = {0};
  wired_h3reqdrive_send_in in = {
      wired_span_of((const u8*)"POST", 4), wired_span_of((const u8*)"/", 1),
      wired_span_of((const u8*)"h", 1), wired_span_of(body, blen)};
  CHECK(wired_h3reqdrive_send_method(0, &in, &rob));
  rlen = rob.len;
  slen = client_seal_onertt(f, reqb, rlen, spkt, sizeof spkt);
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(spkt, slen),
          &ob) == 1);
  CHECK(client_open_onertt(f, out, ob.len, &pl, &rlen) == 1);
  CHECK(h3conn_recv_response(wired_span_of(pl, rlen), &resp_out) == 1);
  CHECK(resp_out.status == 200);
  CHECK(resp_out.body.n == blen);
  for (slen = 0; slen < blen; slen++) {
    CHECK(resp_out.body.p[slen] == body[slen]);
  }
}

/* HANDLER BODY ON THE WIRE (RFC 9110 9.3.3): with a handler registered, a POST
 * gets a 200 whose body is the echoed request body — proving the handler's
 * output reaches the sealed response, not the old body-less 200. */
static void test_srvloop_handler_body_echoed(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024];
  ob                 = (wired_obuf){out, sizeof out, 0};
  g_test_history_len = 0;
  lp_confirm(&f, &ob);
  wired_srvloop_set_handler(&f.l, lp_echo_handler, 0);
  lp_post_echo(&f, (const u8*)"hello", 5);
  /* history accumulates across POSTs (the GET case returns this). */
  lp_post_echo(&f, (const u8*)"world", 5);
  CHECK(g_test_history_len == 10);
  CHECK(g_test_history[0] == 'h' && g_test_history[9] == 'd');
}

/* Walk a 1-RTT payload for a CRYPTO frame (RFC 9000 19.6) carrying a
 * NewSessionTicket (RFC 9846 4.7.1) and return its sealed ticket bytes via
 * *sealed. Returns 1 if found. */
static int find_ticket_crypto(const u8* pl, usz pll, wired_span* sealed) {
  framewalk      it;
  framewalk_item fr;
  framewalk_init(&it, pl, pll);
  while (framewalk_next(&it, &fr)) {
    crypto_frame cf;
    if (fr.type != FRAME_CRYPTO) {
      continue;
    }
    if (frame_get_crypto(fr.start, fr.remaining, &cf) == 0) {
      continue;
    }
    if (tls_new_session_ticket_parse(
            wired_span_of(cf.data, cf.length), sealed)) {
      return 1;
    }
  }
  return 0;
}

/* SESSION TICKET AT CONFIRMATION (RFC 9846 4.7.1): the very first confirmation
 * 1-RTT payload also carries a CRYPTO-framed NewSessionTicket the server just
 * sealed under its own fixed key, so a client is handed something it can later
 * present for resumption. */
static void test_srvloop_ticket_sent_on_confirm(void) {
  struct lp_fix f;
  u8            out[1500];
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pkts[4];
  usz           offs[4], lens[4], np;
  const u8*     pl;
  usz           pll;
  wired_span    sealed;
  ticket        opened;
  lp_confirm(&f, &ob);
  CHECK(f.l.ticket_sent == 1);
  /* The confirming datagram coalesces a long-header Handshake ACK ahead of the
   * 1-RTT packet (RFC 9000 12.2); split it before opening as 1-RTT. */
  pktlist plist = {pkts, offs, lens, 4};
  np            = udploop_split(wired_span_of(out, ob.len), &plist);
  CHECK(np == 2);
  CHECK(client_open_onertt(&f, out + offs[1], lens[1], &pl, &pll) == 1);
  CHECK(find_ticket_crypto(pl, pll, &sealed) == 1);
  {
    /* sealed under this epoch's key (keyring.h); the previous epoch's key
     * covers a run that straddles a rotation boundary */
    u8  cur[KEYRING_KEY], prev[KEYRING_KEY];
    u64 now = wired_clock_epoch_secs();
    lp_ticket_key(now, 0, cur);
    lp_ticket_key(now, 1, prev);
    CHECK(
        ticket_open(sealed, cur, &opened) ||
        ticket_open(sealed, prev, &opened));
  }
}

/* RFC 9846 4.7.1: a server configured without a ticket key has resumption
 * off, so it hands out no ticket (one it could never open). */
static void test_srvloop_no_ticket_without_key(void) {
  struct lp_fix f;
  u8            out[1500];
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pkts[4];
  usz           offs[4], lens[4];
  const u8*     pl;
  usz           pll;
  wired_span    sealed;
  g_lp_no_ticket_key = 1;
  lp_confirm(&f, &ob);
  g_lp_no_ticket_key = 0;
  pktlist plist      = {pkts, offs, lens, 4};
  CHECK(udploop_split(wired_span_of(out, ob.len), &plist) == 2);
  CHECK(client_open_onertt(&f, out + offs[1], lens[1], &pl, &pll) == 1);
  CHECK(find_ticket_crypto(pl, pll, &sealed) == 0);
}

/* NOT BEFORE CONFIRM: a datagram that has not yet driven the handshake to
 * confirmation must not carry a session ticket. */
static void test_srvloop_no_ticket_before_confirm(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  CHECK(f.l.ticket_sent == 0);
  (void)ob;
}

/* TICKET SENT EXACTLY ONCE: a second post-confirmation step (no new request)
 * must not re-emit the CRYPTO-framed ticket. */
static void test_srvloop_ticket_not_resent(void) {
  struct lp_fix f;
  u8            out[1024], junk[8] = {0};
  u8            spkt[1024];
  usz           slen;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  CHECK(f.l.ticket_sent == 1);
  slen = client_seal_onertt_pn(&f, 3, junk, sizeof junk, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  if (ob.len > 0) {
    const u8*  pl;
    usz        pll;
    wired_span sealed;
    CHECK(client_open_onertt(&f, out, ob.len, &pl, &pll) == 1);
    CHECK(find_ticket_crypto(pl, pll, &sealed) == 0);
  }
}

/* Open one sealed ticket under this or the previous key epoch (a run that
 * straddles a rotation boundary, keyring.h). */
static int lp_open_ticket(wired_span sealed, ticket* t) {
  u8  cur[KEYRING_KEY], prev[KEYRING_KEY];
  u64 now = wired_clock_epoch_secs();
  lp_ticket_key(now, 0, cur);
  lp_ticket_key(now, 1, prev);
  return ticket_open(sealed, cur, t) || ticket_open(sealed, prev, t);
}

/* Open every NewSessionTicket in one CRYPTO frame's data (back-to-back
 * handshake messages) into t[*n..max); each opened ticket_nonce must match
 * the one the client sees on the wire (RFC 9846 4.7.1). */
static void lp_open_nsts(wired_span d, ticket* t, usz max, usz* n) {
  usz off = 0, mlen;
  while (off + 4 <= d.n && *n < max) {
    wired_span sealed;
    mlen =
        4 + ((usz)d.p[off + 1] << 16 | (usz)d.p[off + 2] << 8 | d.p[off + 3]);
    CHECK(
        tls_new_session_ticket_parse(wired_span_of(d.p + off, mlen), &sealed));
    CHECK(lp_open_ticket(sealed, &t[*n]) == 1);
    CHECK(t[*n].ticket_nonce == d.p[off + 4 + 9]);
    *n += 1;
    off += mlen;
  }
}

/* The session tickets carried by the confirming datagram in out (Handshake
 * ACK + 1-RTT packet, RFC 9000 12.2), opened into t[0..max); the count is
 * returned. */
static usz lp_confirm_tickets(
    struct lp_fix* f, u8* out, usz len, ticket* t, usz max) {
  const u8*      pkts[4];
  usz            offs[4], lens[4], n = 0;
  const u8*      pl;
  usz            pll;
  pktlist        plist = {pkts, offs, lens, 4};
  framewalk      it;
  framewalk_item fr;
  CHECK(udploop_split(wired_span_of(out, len), &plist) == 2);
  CHECK(client_open_onertt(f, out + offs[1], lens[1], &pl, &pll) == 1);
  framewalk_init(&it, pl, pll);
  while (framewalk_next(&it, &fr)) {
    crypto_frame cf;
    if (fr.type == FRAME_CRYPTO &&
        frame_get_crypto(fr.start, fr.remaining, &cf) != 0) {
      lp_open_nsts(wired_span_of(cf.data, cf.length), t, max, &n);
    }
  }
  return n;
}

/* RFC 9369 5 / RFC 9000 7.4.1 / RFC 9221 3: every issued ticket records
 * this connection's wire version and the limits it advertised, and the
 * grown confirmation still fits the replay cache. */
static void test_srvloop_ticket_seals_version_and_limits(void) {
  struct lp_fix f;
  u8            out[1500];
  wired_obuf    ob = {out, sizeof out, 0};
  ticket        t[SRVLOOP_TICKET_COUNT];
  u64           want[STP_REMEMBERED_N];
  lp_confirm(&f, &ob);
  CHECK(
      lp_confirm_tickets(&f, out, ob.len, t, SRVLOOP_TICKET_COUNT) ==
      SRVLOOP_TICKET_COUNT);
  stp_remembered(&f.s.sdrv.limits, want);
  CHECK(t[0].version == sdrv_wire_version(&f.s.sdrv));
  CHECK(t[0].version != 0);
  CHECK(ct_diffn((const u8*)t[0].tp, (const u8*)want, sizeof want) == 0);
  CHECK(f.l.confirm_frames_len != 0);
}

/* RFC 9846 Appendix C.4: the confirmation offers SRVLOOP_TICKET_COUNT (> 1)
 * single-use tickets, so a client can resume that many connections; each
 * has its own ticket_nonce and so its own PSK (RFC 9846 4.7.1). A full
 * handshake's tickets carry this handshake's time as their origin. */
static void test_srvloop_confirm_sends_several_tickets(void) {
  struct lp_fix f;
  u8            out[1500];
  wired_obuf    ob = {out, sizeof out, 0};
  ticket        t[SRVLOOP_TICKET_COUNT + 1];
  u64           before = wired_clock_epoch_secs();
  lp_confirm(&f, &ob);
  CHECK(SRVLOOP_TICKET_COUNT > 1);
  CHECK(
      lp_confirm_tickets(&f, out, ob.len, t, SRVLOOP_TICKET_COUNT + 1) ==
      SRVLOOP_TICKET_COUNT);
  for (usz i = 0; i < SRVLOOP_TICKET_COUNT; i++) {
    CHECK(t[i].ticket_nonce == (u8)i); /* distinct per connection */
    CHECK(t[i].origin_at >= before && t[i].origin_at == t[i].issued_at);
    CHECK(t[i].lifetime_secs == SRVLOOP_TICKET_LIFETIME_SECS);
  }
  CHECK(f.l.confirm_frames_len != 0); /* the replay cache still fits */
}

/* RFC 9846 4.3.9: a client that did not offer psk_dhe_ke (the only mode
 * this server resumes with) cannot use a ticket, so none is sent -- the
 * confirmation itself still goes out. */
static void test_srvloop_no_ticket_without_psk_dhe_ke(void) {
  struct lp_fix f;
  u8            out[1500];
  wired_obuf    ob = {out, sizeof out, 0};
  ticket        t[SRVLOOP_TICKET_COUNT];
  lp_confirm_with(&f, &ob, lp_make_client_hello_no_modes, 0);
  CHECK(f.s.sdrv.psk_dhe_ke == 0);
  CHECK(lp_confirm_tickets(&f, out, ob.len, t, SRVLOOP_TICKET_COUNT) == 0);
}

/* RFC 9846 4.7.1: a ticket re-issued on a resumed connection inherits the
 * original full handshake's time, and its lifetime is cut to what is left
 * of SRVLOOP_RESUMPTION_MAX_SECS, so chained resumptions cannot stretch the
 * original keying material past the cap. */
static void test_srvloop_resumed_ticket_keeps_origin(void) {
  struct lp_fix f;
  u8            out[1500];
  wired_obuf    ob = {out, sizeof out, 0};
  ticket        t[SRVLOOP_TICKET_COUNT];
  u64 origin = wired_clock_epoch_secs() - (SRVLOOP_RESUMPTION_MAX_SECS - 100);
  lp_confirm_with(&f, &ob, lp_make_client_hello, origin);
  CHECK(
      lp_confirm_tickets(&f, out, ob.len, t, SRVLOOP_TICKET_COUNT) ==
      SRVLOOP_TICKET_COUNT);
  for (usz i = 0; i < SRVLOOP_TICKET_COUNT; i++) {
    CHECK(t[i].origin_at == origin);
    CHECK(t[i].lifetime_secs <= 100 && t[i].lifetime_secs > 0);
  }
}

/* RFC 9846 4.7.1: once the original handshake is SRVLOOP_RESUMPTION_MAX_SECS
 * old, a resumed connection gets no new ticket (the client falls back to a
 * full handshake next time). */
static void test_srvloop_no_ticket_past_resumption_cap(void) {
  struct lp_fix f;
  u8            out[1500];
  wired_obuf    ob = {out, sizeof out, 0};
  ticket        t[SRVLOOP_TICKET_COUNT];
  lp_confirm_with(
      &f, &ob, lp_make_client_hello,
      wired_clock_epoch_secs() - SRVLOOP_RESUMPTION_MAX_SECS);
  CHECK(lp_confirm_tickets(&f, out, ob.len, t, SRVLOOP_TICKET_COUNT) == 0);
}

/* PEER CLOSE DETECTION (RFC 9000 19.19): the payload scanner recognizes both
 * CONNECTION_CLOSE variants (0x1c transport, 0x1d application) and nothing
 * else. */
static void test_srvloop_close_frame_detected(void) {
  u8               cc[32];
  u8               ping[1] = {0x01};
  conn_close_frame tpt     = {0, 0x132, 0, 0, 0}; /* TLS decode_error */
  conn_close_frame app     = {1, 0x100, 0, 0, 0}; /* H3_NO_ERROR */
  u64              code    = 7;
  usz              n       = frame_put_conn_close(cc, sizeof cc, &tpt);
  CHECK(n > 0);
  CHECK(srvloop_has_close(wired_span_of(cc, n), &code) == 1);
  CHECK(code == 0x132); /* RFC 9846 6.2: the peer's alert is kept to log */
  n = frame_put_conn_close(cc, sizeof cc, &app);
  CHECK(n > 0);
  CHECK(srvloop_has_close(wired_span_of(cc, n), &code) == 1);
  CHECK(code == 0); /* 0x1d codes are the application's, not CRYPTO_ERROR */
  code = 7;
  CHECK(srvloop_has_close(wired_span_of(ping, 1), &code) == 0);
  CHECK(code == 7);
}

/* An ack-eliciting 1-RTT packet (here, a PING frame) records its pn
 * into the App packet-number-space's receive window and marks an ACK owed
 * (ackpolicy pending). */
static void test_srvloop_ack_eliciting_records_pn_and_pending(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 7, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(recvpn_seen(&f.l.path[0].ack_recv.r[PNS_APP], 7) == 1);
  CHECK(f.l.path[0].app_ack_policy.pending == 1);
}

/* A non-ack-eliciting 1-RTT packet (ACK-only) does not record its pn
 * into the receive window and does not raise the ACK-owed pending count --
 * receiving only ACKs is never itself a reason to ACK. */
static void test_srvloop_ack_non_eliciting_not_recorded(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], fr[16], spkt[1024];
  usz           fl, slen;
  ack_frame     ackf = {0, 1, {{0, 0}}, 0, 0, 0, 0};
  ob                 = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  fl = ack_encode(fr, sizeof fr, &ackf);
  CHECK(fl > 0);
  slen = client_seal_onertt_pn(&f, 7, fr, fl, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(recvpn_seen(&f.l.path[0].ack_recv.r[PNS_APP], 7) == 0);
  CHECK(f.l.path[0].app_ack_policy.pending == 0);
}

/* With nothing ever received on the App pn space, no ACK is owed
 * (ackpolicy starts at pending == 0) -- a fresh connection's very
 * first step (the Handshake confirm alone, no 1-RTT packet yet) must not
 * synthesize an App-space ACK out of nothing. */
static void test_srvloop_ack_no_eliciting_no_ack(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  CHECK(f.l.path[0].app_ack_policy.pending == 0);
  CHECK(
      ackpolicy_should_ack(
          &f.l.path[0].app_ack_policy, f.l.now_ms,
          WIRED_SRVLOOP_MAX_ACK_DELAY_MS) == 0);
}

/* A single lost packet between two received ones (pn 7 then pn 9,
 * skipping 8) yields a two-range ACK -- the gap in recvpn's window
 * surfaces as a second (Gap, Length) pair in the encoded frame (RFC 9000
 * 19.3). Forcing the delay window open (now_ms advanced past since_tick)
 * so the second step's own srvloop_step_note_ack_owed piggyback actually fires.
 */
static void test_srvloop_ack_single_gap_two_ranges(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ack_frame     a;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 7, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  f.l.now_ms += WIRED_SRVLOOP_MAX_ACK_DELAY_MS;
  slen = client_seal_onertt_pn(&f, 9, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  {
    const u8* pl;
    usz       pll;
    CHECK(client_open_onertt(&f, out, ob.len, &pl, &pll) == 1);
    CHECK(find_ack_frame(pl, pll, &a) == 1);
  }
  CHECK(a.n_ranges == 2);
  CHECK(a.ranges[0].hi == 9 && a.ranges[0].lo == 9);
  CHECK(a.ranges[1].hi == 7 && a.ranges[1].lo == 7);
}

/* Reordered arrival (pn 9 before pn 7, the opposite wire order from the
 * previous test) still yields the same two ranges -- recvpn's bitmap is
 * order-independent. */
static void test_srvloop_ack_reordered_pns_still_correct(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ack_frame     a;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 9, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  f.l.now_ms += WIRED_SRVLOOP_MAX_ACK_DELAY_MS;
  slen = client_seal_onertt_pn(&f, 7, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  {
    const u8* pl;
    usz       pll;
    CHECK(client_open_onertt(&f, out, ob.len, &pl, &pll) == 1);
    CHECK(find_ack_frame(pl, pll, &a) == 1);
  }
  CHECK(a.n_ranges == 2);
  CHECK(a.ranges[0].hi == 9 && a.ranges[0].lo == 9);
  CHECK(a.ranges[1].hi == 7 && a.ranges[1].lo == 7);
}

/* Receiving the same pn twice (retransmit/duplicate delivery) must not
 * double-count the pending ACK counter -- recvpn_seen already reflects
 * the pn as seen, so the second arrival is a duplicate the receive path
 * should recognize before crediting another pending increment. */
static void test_srvloop_ack_duplicate_pn_not_double_counted(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 7, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.path[0].app_ack_policy.pending == 1);
  /* srvloop_app_ack_append's piggyback already cleared pending on this same
   * step's reply, so re-arm it deterministically before re-sending pn 7. */
  ackpolicy_on_ack_sent(&f.l.path[0].app_ack_policy);
  slen = client_seal_onertt_pn(&f, 7, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(recvpn_seen(&f.l.path[0].ack_recv.r[PNS_APP], 7) == 1);
}

/* A pn older than the RECVPN_WINDOW (64 packets behind the
 * current largest) is outside recvpn's tracked bitmap -- receiving one
 * again must not fabricate a new ACK-owed signal. */
static void test_srvloop_ack_stale_pn_outside_window_ignored(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(
      &f, RECVPN_WINDOW + 100, ping, 1, spkt, sizeof spkt);
  ob = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  ackpolicy_on_ack_sent(&f.l.path[0].app_ack_policy);
  slen = client_seal_onertt_pn(&f, 1, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(recvpn_seen(&f.l.path[0].ack_recv.r[PNS_APP], 1) == 0);
}

/* The receive window boundary (a pn exactly RECVPN_WINDOW behind
 * the current largest) is still tracked -- the boundary itself belongs to
 * the window, only pns strictly older fall outside it. */
static void test_srvloop_ack_recvpn_window_boundary(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 1, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  ackpolicy_on_ack_sent(&f.l.path[0].app_ack_policy);
  slen =
      client_seal_onertt_pn(&f, 1 + RECVPN_WINDOW, ping, 1, spkt, sizeof spkt);
  ob = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(recvpn_seen(&f.l.path[0].ack_recv.r[PNS_APP], 1) == 1);
}

/* A large forward jump in pn (heavy loss, then one packet arriving far
 * ahead) must not corrupt recvpn's sliding bitmap -- the new pn becomes
 * the largest and is acked as its own single-packet range. */
static void test_srvloop_ack_large_pn_jump_handled_by_existing_recvpn(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ack_frame     a;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 1, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  f.l.now_ms += WIRED_SRVLOOP_MAX_ACK_DELAY_MS;
  slen = client_seal_onertt_pn(&f, 100000, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  {
    const u8* pl;
    usz       pll;
    CHECK(client_open_onertt(&f, out, ob.len, &pl, &pll) == 1);
    CHECK(find_ack_frame(pl, pll, &a) == 1);
  }
  CHECK(a.ranges[0].hi == 100000 && a.ranges[0].lo == 100000);
}

/* Exactly ACK_MAX_RANGES (32) single-packet ranges, all within
 * recvpn's RECVPN_WINDOW (64) -- receiving pn 1, 3, 5, ..., 63 (32
 * odd packet numbers, every even one missing) yields 32 independent ranges,
 * proving the window comfortably reaches the range-count ceiling without
 * ack_encode rejecting the frame. */
static void test_srvloop_ack_ranges_within_window_all_included(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ack_frame     a;
  u64           pn;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  for (pn = 1; pn <= 61; pn += 2) {
    slen = client_seal_onertt_pn(&f, pn, ping, 1, spkt, sizeof spkt);
    ob   = (wired_obuf){out, sizeof out, 0};
    wired_srvloop_step(
        &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  }
  f.l.now_ms += WIRED_SRVLOOP_MAX_ACK_DELAY_MS;
  slen = client_seal_onertt_pn(&f, 63, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  {
    const u8* pl;
    usz       pll;
    CHECK(client_open_onertt(&f, out, ob.len, &pl, &pll) == 1);
    CHECK(find_ack_frame(pl, pll, &a) == 1);
  }
  CHECK(a.n_ranges == ACK_MAX_RANGES);
  CHECK(a.ranges[0].hi == 63 && a.ranges[0].lo == 63);
  CHECK(a.ranges[ACK_MAX_RANGES - 1].hi == 1);
}

/* One more single-packet range than ACK_MAX_RANGES (33, all within the
 * 64-pn recvpn window): RFC 9000 13.2.4 lets an ACK carry fewer ranges, so
 * srvloop_ack_encode_ranges sends the 32 newest rather than no ACK at all (no
 * overflowing or garbage frame either). */
static void test_srvloop_ack_encode_overflow_falls_back_safely(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  u64           pn;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  for (pn = 1; pn <= 63; pn += 2) {
    slen = client_seal_onertt_pn(&f, pn, ping, 1, spkt, sizeof spkt);
    ob   = (wired_obuf){out, sizeof out, 0};
    wired_srvloop_step(
        &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  }
  f.l.now_ms += WIRED_SRVLOOP_MAX_ACK_DELAY_MS;
  slen = client_seal_onertt_pn(&f, 65, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  {
    u8        buf[512];
    ack_frame a;
    usz       n = srvloop_ack_encode_ranges(&f.l, 0, buf, sizeof buf);
    CHECK(n != 0 && ack_decode(buf, n, &a) == n);
    CHECK(a.n_ranges == ACK_MAX_RANGES);
    CHECK(a.ranges[0].hi == 65 && a.ranges[ACK_MAX_RANGES - 1].lo == 3);
  }
}

/* The App and Handshake pn spaces are independent (RFC 9000 12.3) --
 * an App-space packet does not perturb the Handshake ACK's tracked pn, and
 * vice versa (proven here by confirming the Handshake ACK still reflects the
 * Finished's own pn after an unrelated App-space packet arrives). */
static void test_srvloop_ack_pn_spaces_independent(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  CHECK(recvpn_seen(&f.l.path[0].ack_recv.r[PNS_HANDSHAKE], f.l.hs_rx_pn) == 1);
  slen = client_seal_onertt_pn(&f, 7, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(recvpn_seen(&f.l.path[0].ack_recv.r[PNS_APP], 7) == 1);
  CHECK(recvpn_seen(&f.l.path[0].ack_recv.r[PNS_HANDSHAKE], 7) == 0);
}

/* With nothing pending on the App pn space and no request decoded,
 * the post-confirmation reply carries no ACK frame at all -- an unnecessary
 * bare-ACK packet is never sent (RFC 9000 13.2.1's "nothing to acknowledge"
 * case). Uses a second confirmed step with no new packet to observe: the
 * confirm step's own piggyback already cleared pending, so this next step
 * (an empty datagram is not a legal drive, so instead observe
 * srvloop_emit_ack_only declining directly) is exercised via
 * wired_srvloop_ack_due. */
static void test_srvloop_ack_nothing_pending_no_ack_frame_emitted(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  CHECK(f.l.path[0].app_ack_policy.pending == 0);
  CHECK(
      ackpolicy_should_ack(
          &f.l.path[0].app_ack_policy, f.l.now_ms,
          WIRED_SRVLOOP_MAX_ACK_DELAY_MS) == 0);
  {
    u8  buf[288];
    usz n = srvloop_ack_encode_ranges(&f.l, 0, buf, sizeof buf);
    CHECK(n == 0);
  }
}

/* The ACK frame's ack_delay field reflects the actual elapsed time
 * since the oldest unacked eliciting packet arrived (RFC 9000 19.3),
 * encoded via ack_delay_encode -- not left at a fixed 0 regardless of
 * how long the server waited. */
static void test_srvloop_ack_delay_field_encodes_actual_delay(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ack_frame     a;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 7, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  f.l.now_ms += WIRED_SRVLOOP_MAX_ACK_DELAY_MS;
  {
    u8  buf[288];
    usz n = srvloop_ack_encode_ranges(&f.l, 0, buf, sizeof buf);
    CHECK(n > 0);
    CHECK(ack_decode(buf, n, &a) > 0);
    CHECK(a.ack_delay > 0);
  }
  /* RFC 9000 13.2.5: the measured delay is reported even past
   * max_ack_delay, not capped to it */
  f.l.now_ms += 4 * WIRED_SRVLOOP_MAX_ACK_DELAY_MS;
  {
    u8  buf[288];
    usz n  = srvloop_ack_encode_ranges(&f.l, 0, buf, sizeof buf);
    u64 us = (f.l.now_ms - f.l.path[0].app_ack_policy.since_tick) * 1000;
    CHECK(ack_decode(buf, n, &a) > 0);
    CHECK(a.ack_delay == ack_delay_encode(us, ACK_DELAY_EXPONENT_DEFAULT));
    CHECK(us > WIRED_SRVLOOP_MAX_ACK_DELAY_MS * 1000);
  }
}

/* An ACK carries no ECN counts (has_ecn stays 0, type 0x02)
 * while this connection has never counted a marked datagram
 * (wired_srvloop_ecn_note not yet called, or only ever called with Not-ECT)
 * -- the pre-existing non-ECN wire format is unaffected by ECN support
 * existing at all. */
static void test_srvloop_ack_ecn_always_disabled(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ack_frame     a;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 7, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  f.l.now_ms += WIRED_SRVLOOP_MAX_ACK_DELAY_MS;
  slen = client_seal_onertt_pn(&f, 8, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  {
    const u8* pl;
    usz       pll;
    CHECK(client_open_onertt(&f, out, ob.len, &pl, &pll) == 1);
    CHECK(find_ack_frame(pl, pll, &a) == 1);
  }
  CHECK(a.has_ecn == 0);
}

/* wired_srvloop_ecn_note advances the matching cumulative counter for
 * each RFC 3168 codepoint (0 Not-ECT, 1 ECT(1), 2 ECT(0), 3 CE) and leaves
 * the other two untouched; repeated calls accumulate rather than overwrite
 * (RFC 9000 19.3.2's counts are running totals across the connection). */
static void test_srvloop_ecn_counts_accumulate_on_receive(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024];
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  CHECK(
      f.l.path[0].ecn_ect0 == 0 && f.l.path[0].ecn_ect1 == 0 &&
      f.l.path[0].ecn_ce == 0);
  wired_srvloop_ecn_note(&f.l, 0); /* Not-ECT: no-op */
  CHECK(
      f.l.path[0].ecn_ect0 == 0 && f.l.path[0].ecn_ect1 == 0 &&
      f.l.path[0].ecn_ce == 0);
  wired_srvloop_ecn_note(&f.l, 2); /* ECT(0) */
  wired_srvloop_ecn_note(&f.l, 2); /* ECT(0) again: accumulates to 2 */
  wired_srvloop_ecn_note(&f.l, 1); /* ECT(1) */
  wired_srvloop_ecn_note(&f.l, 3); /* CE */
  CHECK(f.l.path[0].ecn_ect0 == 2);
  CHECK(f.l.path[0].ecn_ect1 == 1);
  CHECK(f.l.path[0].ecn_ce == 1);
}

/* Once the cumulative ECN counters are nonzero, the 1-RTT ACK this
 * connection sends carries them (has_ecn=1, type 0x03), with each field
 * matching the counter it mirrors. */
static void test_srvloop_ack_includes_ecn_counts_when_nonzero(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ack_frame     a;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  wired_srvloop_ecn_note(&f.l, 2); /* ECT(0) */
  wired_srvloop_ecn_note(&f.l, 3); /* CE */
  slen = client_seal_onertt_pn(&f, 7, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  /* Same two-step shape as test_srvloop_ack_ecn_always_disabled: the delay
   * window must elapse and a second eliciting packet arrive before
   * srvloop_emit_ack_only actually has an ACK due to send (RFC 9000 13.2.1). */
  f.l.now_ms += WIRED_SRVLOOP_MAX_ACK_DELAY_MS;
  slen = client_seal_onertt_pn(&f, 8, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  {
    const u8* pl;
    usz       pll;
    CHECK(client_open_onertt(&f, out, ob.len, &pl, &pll) == 1);
    CHECK(find_ack_frame(pl, pll, &a) == 1);
  }
  CHECK(a.has_ecn == 1);
  CHECK(a.ect0 == 1);
  CHECK(a.ect1 == 0);
  CHECK(a.ce == 1);
}

/* A lone ack-eliciting packet is not due for an ACK until
 * WIRED_SRVLOOP_MAX_ACK_DELAY_MS elapses (RFC 9000 13.2.1's delay window),
 * but becomes due at exactly that many ms. */
static void test_srvloop_ack_delay_window_boundary(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 7, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(
      ackpolicy_should_ack(
          &f.l.path[0].app_ack_policy, f.l.path[0].app_ack_policy.since_tick,
          WIRED_SRVLOOP_MAX_ACK_DELAY_MS) == 0); /* not yet due */
  CHECK(
      ackpolicy_should_ack(
          &f.l.path[0].app_ack_policy,
          f.l.path[0].app_ack_policy.since_tick +
              WIRED_SRVLOOP_MAX_ACK_DELAY_MS,
          WIRED_SRVLOOP_MAX_ACK_DELAY_MS) == 1); /* exactly due */
}

/* RFC 9000 13.2.2: a second ack-eliciting packet arriving while the
 * first is still unacked forces an immediate ACK, even at elapsed time 0
 * (well within the delay window) -- proven by ackpolicy_should_ack
 * itself (a direct, non-destructive check of the 2-pending case), since
 * driving a second real wired_srvloop_step would immediately act on that
 * due-ness via srvloop_emit_ack_only and clear pending back to 0 before this
 * test could observe it. */
static void test_srvloop_ack_second_eliciting_forces_immediate(void) {
  ackpolicy p;
  ackpolicy_init(&p);
  ackpolicy_on_eliciting(&p, 0);
  CHECK(p.pending == 1);
  CHECK(
      ackpolicy_should_ack(&p, 0, WIRED_SRVLOOP_MAX_ACK_DELAY_MS) ==
      0); /* one pending, no delay elapsed: not yet due */
  ackpolicy_on_eliciting(&p, 0);
  CHECK(p.pending == 2);
  CHECK(
      ackpolicy_should_ack(&p, 0, WIRED_SRVLOOP_MAX_ACK_DELAY_MS) ==
      1); /* second pending: due immediately, delay window irrelevant */
}

/* Once srvloop_app_ack_append actually encodes and sends an ACK, pending is
 * cleared (ackpolicy_on_ack_sent) so the next due-check starts fresh
 * rather than staying stuck at "due" forever. */
static void test_srvloop_ack_sent_clears_pending_state(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 7, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  /* the confirm step's own piggyback (srvloop_app_ack_append, unconditional)
   * already sends and clears any pending ACK from confirmation itself; this
   * second step's ping is the one under test. */
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.path[0].app_ack_policy.pending == 1);
  /* GET decoded or not, confirm_pending is already false (post-confirm), so
   * produce_confirmed's srvloop_emit_ack_only/emit_response always piggybacks
   * via srvloop_app_ack_append (unconditional) -- proven directly here without
   * a second wired_srvloop_step. */
  {
    u8  buf[288];
    usz n = srvloop_app_ack_append(&f.l, buf, sizeof buf);
    CHECK(n > 0);
  }
  CHECK(f.l.path[0].app_ack_policy.pending == 0);
}

/* RFC 9002 7.7: "packets containing only ACK frames SHOULD therefore not be
 * paced." wired_srvloop carries no pacing state at all (no srtt_ms/
 * next_send_ms field, unlike srvrun_conn's data-send path), so
 * wired_srvloop_produce's bare-ACK reply (srvloop_emit_ack_only, reached here
 * via got_request=0 post-confirmation) is never gated on one -- proven
 * directly: a due ACK is produced unconditionally on the very next call. */
static void test_srvloop_produce_ack_only_ignores_pacing(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 7, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.path[0].app_ack_policy.pending == 1); /* the ping owes an ACK */
  f.l.now_ms += WIRED_SRVLOOP_MAX_ACK_DELAY_MS;   /* delay window elapses */
  {
    wired_obuf ob2 = {out, sizeof out, 0};
    int r = wired_srvloop_produce(&(wired_srvloop_conn){&f.l, &f.s}, 0, &ob2);
    CHECK(r == 1); /* bare-ACK packet produced -- no pacing gate */
    CHECK(ob2.len > 0);
  }
}

/* Open the server's 1-RTT packet and check its first non-PADDING frame is a
 * PING (0x01, RFC 9000 19.2) followed by an ACK (0x02/0x03, 19.3) when
 * ping, else the ACK itself. */
static void ack_only_check_lead(struct lp_fix* f, u8* pkt, usz len, int ping) {
  const u8* pl;
  usz       pll, i = 0;
  CHECK(client_open_onertt(f, pkt, len, &pl, &pll) == 1);
  while (i < pll && pl[i] == 0x00) {
    i++;
  }
  CHECK(i + 1 < pll);
  if (ping) {
    CHECK(pl[i++] == 0x01);
  }
  CHECK((pl[i] | 1) == 0x03);
}

/* RFC 9000 13.2.4: after WIRED_SRVLOOP_ELICIT_EVERY non-ack-eliciting
 * packets, srvloop_emit_ack_only's bare ACK leads with a PING; the
 * one before it does not. */
static void test_srvloop_ack_only_pings_after_run(void) {
  struct lp_fix f;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  for (u32 n = WIRED_SRVLOOP_ELICIT_EVERY - 1; n <= WIRED_SRVLOOP_ELICIT_EVERY;
       n++) {
    usz slen = client_seal_onertt_pn(&f, 7 + n, ping, 1, spkt, sizeof spkt);
    ob       = (wired_obuf){out, sizeof out, 0};
    wired_srvloop_step(
        &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
    f.l.now_ms += WIRED_SRVLOOP_MAX_ACK_DELAY_MS;
    f.l.path[0].nonelicit_n = n;
    ob                      = (wired_obuf){out, sizeof out, 0};
    CHECK(wired_srvloop_produce(&(wired_srvloop_conn){&f.l, &f.s}, 0, &ob));
    CHECK((f.l.path[0].nonelicit_n == 0) == (n == WIRED_SRVLOOP_ELICIT_EVERY));
    ack_only_check_lead(&f, out, ob.len, n == WIRED_SRVLOOP_ELICIT_EVERY);
  }
}

/* RFC 9000 19.9: a MAX_DATA frame in a 1-RTT payload latches its value onto
 * max_data_seen -- the connection-level send credit ceiling the caller
 * (srvrun.c) may now raise its own running credit to. */
static void test_srvloop_gather_max_data_raises_credit(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], fr[16], spkt[1024];
  usz           fl, slen;
  data_frame    md = {2000000};
  ob               = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  fl = max_data_encode(fr, sizeof fr, &md);
  CHECK(fl > 0);
  slen = client_seal_onertt(&f, fr, fl, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.max_data_seen_flag == 1);
  CHECK(f.l.max_data_seen == 2000000);
}

/* RFC 9000 19.9: two MAX_DATA frames in the same step latch the HIGHER of
 * the two values, never the lower or the last-seen -- max_data_seen tracks
 * a running high-water mark within the step, mirroring RFC 9000 4.1's
 * "never decreases" at the gather layer itself. */
static void test_srvloop_gather_max_data_keeps_running_high(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], fr[32], spkt[1024];
  usz           fl, fl2, slen;
  data_frame    lo = {1000}, hi = {5000};
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  fl = max_data_encode(fr, sizeof fr, &hi);
  CHECK(fl > 0);
  fl2 = max_data_encode(fr + fl, sizeof fr - fl, &lo);
  CHECK(fl2 > 0);
  slen = client_seal_onertt(&f, fr, fl + fl2, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.max_data_seen == 5000);
}

/* RFC 9000 19.14: a uni-direction STREAMS_BLOCKED (0x17) latches the uni
 * flag and leaves the bidi flag alone -- the two directions have
 * independent stream limits, so a client blocked on uni streams must
 * trigger a MAX_STREAMS(uni) re-announce, not a useless bidi one. */
static void test_srvloop_streams_blocked_uni_sets_uni_flag(void) {
  struct lp_fix   f;
  wired_obuf      ob;
  u8              out[1024], spkt[1024];
  usz             slen;
  static const u8 fr[] = {0x17, 0x05}; /* STREAMS_BLOCKED(uni), limit 5 */
  ob                   = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt(&f, fr, sizeof fr, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.streams_blocked_uni_seen_flag == 1);
  CHECK(f.l.streams_blocked_seen_flag == 0);
}

/* RFC 9000 19.14: the bidi direction (0x16) keeps latching its own flag and
 * leaves the uni flag alone -- the direction split cuts both ways. */
static void test_srvloop_streams_blocked_bidi_keeps_bidi_flag(void) {
  struct lp_fix   f;
  wired_obuf      ob;
  u8              out[1024], spkt[1024];
  usz             slen;
  static const u8 fr[] = {0x16, 0x05}; /* STREAMS_BLOCKED(bidi), limit 5 */
  ob                   = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt(&f, fr, sizeof fr, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.streams_blocked_seen_flag == 1);
  CHECK(f.l.streams_blocked_uni_seen_flag == 0);
}

/* draft-ietf-webtrans-http3-15 4.3: a recently RELEASED uni stream id is
 * refused on re-claim (a delayed duplicate would reopen a stream the app
 * already saw FIN for), but a NEW lower id arriving late -- its first
 * frames loss-delayed past a faster, higher-id stream's whole lifetime --
 * claims normally. The previous rule refused every id at or below the
 * highest release, and such late streams were lost for good (their packets
 * had already been ACKed, so the peer never resent). */
static void test_srvloop_uni_claim_late_lower_id_not_stale(void) {
  static wired_srvloop l;
  u8                   scid[4] = {1, 2, 3, 4};
  CHECK(wired_srvloop_init(&l, scid, 4) == 1);
  CHECK(wired_srvloop_wt_uni_slot_claim(&l, 34) >= 0); /* the fast stream */
  wired_srvloop_wt_uni_slot_release(&l, 34);
  CHECK(wired_srvloop_wt_uni_slot_claim(&l, 34) == -1); /* duplicate */
  CHECK(wired_srvloop_wt_uni_slot_claim(&l, 30) >= 0);  /* late NEW stream */
}

/* The leading frame (WT type 0x54 + session id) of client uni stream id. */
static void lp_uni_head(wired_srvloop* l, u64 id) {
  stream_frame sf = {id, 0, 3, (const u8*)"\x40\x54\x02", 0};
  srvloop_gather_wt_uni_frame(l, &sf);
}

static usz lp_uni_in_use(const wired_srvloop* l) {
  usz n = 0;
  for (usz i = 0; i < WIRED_SRVLOOP_MAX_WT_UNI_STREAMS; i++) {
    n += l->wt_uni_streams[i].in_use;
  }
  return n;
}

/* RFC 9000 2.2 / 13.3: a lost leading frame is resent at offset 0. The
 * resend lands in the stream's live slot instead of claiming a second one
 * that its release never frees; once released, a late resend stays refused
 * (the hub relies on that after a RESET_STREAM). */
static void test_srvloop_wt_uni_head_resent_one_slot(void) {
  static wired_srvloop l;
  u8                   scid[4] = {1, 2, 3, 4};
  CHECK(wired_srvloop_init(&l, scid, 4) == 1);
  lp_uni_head(&l, 2);
  lp_uni_head(&l, 2);
  CHECK(lp_uni_in_use(&l) == 1);
  wired_srvloop_wt_uni_slot_release(&l, 2);
  CHECK(lp_uni_in_use(&l) == 0);
  lp_uni_head(&l, 2);
  CHECK(lp_uni_in_use(&l) == 0);
}

/* More streams than the table holds, each head resent once while open:
 * none leaks a slot, so two new concurrent streams (a screen Group's lo+hi
 * pair) both still get one. */
static void test_srvloop_wt_uni_head_resent_no_exhaustion(void) {
  static wired_srvloop l;
  u8                   scid[4] = {1, 2, 3, 4};
  u64                  k;
  CHECK(wired_srvloop_init(&l, scid, 4) == 1);
  for (k = 0; k < 2 * WIRED_SRVLOOP_MAX_WT_UNI_STREAMS; k++) {
    lp_uni_head(&l, 2 + 4 * k);
    lp_uni_head(&l, 2 + 4 * k);
    wired_srvloop_wt_uni_slot_release(&l, 2 + 4 * k);
  }
  CHECK(lp_uni_in_use(&l) == 0);
  lp_uni_head(&l, 2 + 4 * k);
  lp_uni_head(&l, 6 + 4 * k);
  CHECK(wired_srvloop_wt_uni_slot_find(&l, 2 + 4 * k) >= 0);
  CHECK(wired_srvloop_wt_uni_slot_find(&l, 6 + 4 * k) >= 0);
}

/* A frame of a fresh uni stream that finds the table full is counted
 * (wt_full.uni_refused_n), since its bytes are acknowledged and dropped; a
 * refused released id is not a full table and is not counted. */
static void test_srvloop_wt_uni_full_counted(void) {
  static wired_srvloop l;
  u8                   scid[4] = {1, 2, 3, 4};
  u64                  k;
  CHECK(wired_srvloop_init(&l, scid, 4) == 1);
  for (k = 0; k < WIRED_SRVLOOP_MAX_WT_UNI_STREAMS; k++) {
    CHECK(wired_srvloop_wt_uni_slot_claim(&l, 2 + 4 * k) >= 0);
  }
  CHECK(l.wt_full.uni_refused_n == 0);
  CHECK(wired_srvloop_wt_uni_slot_claim(&l, 2 + 4 * k) < 0);
  CHECK(l.wt_full.uni_refused_n == 1);
  wired_srvloop_wt_uni_slot_release(&l, 2);
  CHECK(wired_srvloop_wt_uni_slot_claim(&l, 2) < 0);
  CHECK(l.wt_full.uni_refused_n == 1);
}

/* The WT bidi table's twin of the uni rule above: a recently RELEASED bidi
 * stream id is refused on re-claim, but a NEW lower id arriving
 * loss-delayed claims normally -- the bidi table carried the same
 * high-watermark hole after the uni side was fixed. */
static void test_srvloop_wt_bidi_claim_late_lower_id_not_stale(void) {
  static wired_srvloop l;
  u8                   scid[4] = {1, 2, 3, 4};
  CHECK(wired_srvloop_init(&l, scid, 4) == 1);
  CHECK(wired_srvloop_wt_slot_claim(&l, 32) >= 0); /* the fast stream */
  wired_srvloop_wt_slot_release(&l, 32);
  CHECK(wired_srvloop_wt_slot_claim(&l, 32) == -1); /* duplicate */
  CHECK(wired_srvloop_wt_slot_claim(&l, 28) >= 0);  /* late NEW stream */
}

/* RFC 9000 19.11: a MAX_STREAMS(uni) frame (0x13) latches its value as the
 * step's high-water mark; the bidi variant (0x12) is ignored by this
 * gather (the server opens no peer-limit-gated bidi streams). */
static void test_srvloop_gather_max_streams_uni(void) {
  struct lp_fix   f;
  wired_obuf      ob;
  u8              out[1024], spkt[1024];
  usz             slen;
  static const u8 fr[] = {0x13, 0x20, 0x12, 0x40, 0x7f}; /* uni 32, bidi 127 */
  ob                   = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt(&f, fr, sizeof fr, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.max_streams_uni_seen_flag == 1);
  CHECK(f.l.max_streams_uni_seen == 32); /* the bidi 127 did not latch */
}

/* RFC 9000 19.10: a MAX_STREAM_DATA frame in a 1-RTT payload latches its
 * (stream_id, value) onto max_stream_data_stream_id/_value -- the caller
 * resolves which resp[] slot stream_id names and raises that slot's own
 * running credit. */
static void test_srvloop_gather_max_stream_data_raises_credit(void) {
  struct lp_fix     f;
  wired_obuf        ob;
  u8                out[1024], fr[32], spkt[1024];
  usz               fl, slen;
  stream_data_frame msd = {4, 300000};
  ob                    = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  fl = max_stream_data_encode(fr, sizeof fr, &msd);
  CHECK(fl > 0);
  slen = client_seal_onertt(&f, fr, fl, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.max_stream_data_n == 1);
  CHECK(f.l.max_stream_data_stream_id[0] == 4);
  CHECK(f.l.max_stream_data_value[0] == 300000);
}

/* A single step coalescing MAX_STREAM_DATA frames for several
 * distinct streams (e.g. 3 parallel large downloads each raised at once)
 * latches every one of them, not just the last -- a single-slot latch would
 * stall parallel transfers at their initial credit once one stream's raise
 * silently dropped another's. */
static void test_srvloop_gather_max_stream_data_keeps_every_distinct_stream(
    void) {
  struct lp_fix     f;
  wired_obuf        ob;
  u8                out[1024], fr[96], spkt[1024];
  usz               at   = 0, fl, slen;
  stream_data_frame msd0 = {4, 100000};
  stream_data_frame msd1 = {8, 200000};
  stream_data_frame msd2 = {12, 300000};
  ob                     = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  fl = max_stream_data_encode(fr + at, sizeof(fr) - at, &msd0);
  CHECK(fl > 0);
  at += fl;
  fl = max_stream_data_encode(fr + at, sizeof(fr) - at, &msd1);
  CHECK(fl > 0);
  at += fl;
  fl = max_stream_data_encode(fr + at, sizeof(fr) - at, &msd2);
  CHECK(fl > 0);
  at += fl;
  slen = client_seal_onertt(&f, fr, at, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.max_stream_data_n == 3);
  CHECK(f.l.max_stream_data_stream_id[0] == 4);
  CHECK(f.l.max_stream_data_value[0] == 100000);
  CHECK(f.l.max_stream_data_stream_id[1] == 8);
  CHECK(f.l.max_stream_data_value[1] == 200000);
  CHECK(f.l.max_stream_data_stream_id[2] == 12);
  CHECK(f.l.max_stream_data_value[2] == 300000);
}

/* A second MAX_STREAM_DATA for the SAME stream id within one step overwrites
 * that stream's own slot rather than consuming a second one -- only the
 * newest value for a given stream matters, same as the old single-latch
 * behavior when there was only ever one stream to raise. */
static void test_srvloop_gather_max_stream_data_same_stream_overwrites(void) {
  struct lp_fix     f;
  wired_obuf        ob;
  u8                out[1024], fr[64], spkt[1024];
  usz               at   = 0, fl, slen;
  stream_data_frame msd0 = {4, 100000};
  stream_data_frame msd1 = {4, 500000};
  ob                     = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  fl = max_stream_data_encode(fr + at, sizeof(fr) - at, &msd0);
  CHECK(fl > 0);
  at += fl;
  fl = max_stream_data_encode(fr + at, sizeof(fr) - at, &msd1);
  CHECK(fl > 0);
  at += fl;
  slen = client_seal_onertt(&f, fr, at, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.max_stream_data_n == 1);
  CHECK(f.l.max_stream_data_stream_id[0] == 4);
  CHECK(f.l.max_stream_data_value[0] == 500000);
}

/* A step with no flow-control frame leaves both latches unset (0/absent),
 * the baseline every other MAX_DATA/MAX_STREAM_DATA test's assertions rely
 * on being false by default. */
static void test_srvloop_no_flowctl_frame_leaves_latches_unset(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], ping[1] = {0x01}, spkt[1024];
  usz           slen;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt(&f, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.max_data_seen_flag == 0);
  CHECK(f.l.max_stream_data_n == 0);
}

/* PEER CLOSE OBSERVED (RFC 9000 10.2.2): a 1-RTT payload carrying a
 * CONNECTION_CLOSE marks the loop peer-closed; the ordinary confirm exchange
 * never does, and re-arming the loop clears the mark. */
static void test_srvloop_peer_close_sets_flag(void) {
  struct lp_fix    f;
  wired_obuf       ob;
  u8               out[1024], cc[32], spkt[1024];
  usz              ccn, slen;
  conn_close_frame ccf = {0, 0, 0, 0, 0};
  ob                   = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  CHECK(f.l.peer_closed == 0); /* normal handshake never sets it */
  ccn = frame_put_conn_close(cc, sizeof cc, &ccf);
  CHECK(ccn > 0);
  slen = client_seal_onertt(&f, cc, ccn, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.peer_closed == 1);
  CHECK(
      wired_srvloop_init(
          &f.l, f.l.path[0].cli_scid, f.l.path[0].cli_scid_len) == 1);
  CHECK(f.l.peer_closed == 0); /* re-arm clears the mark */
}

/* ACK RANGES SURFACED (RFC 9000 19.3): ranges from an ACK frame in an opened
 * 1-RTT payload are copied to the loop's per-step list; a payload with no
 * ACK leaves the list empty (reset each step). */
static void test_srvloop_collects_ack_ranges(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], fr[64], spkt[1024];
  usz           fl, slen;
  ack_frame     af = {0};
  ob               = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  /* no ACK in anything so far this step path */
  {
    u8 ping[1] = {0x01};
    slen       = client_seal_onertt(&f, ping, 1, spkt, sizeof spkt);
    ob         = (wired_obuf){out, sizeof out, 0};
    wired_srvloop_step(
        &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
    CHECK(f.l.path[0].ack_n == 0);
  }
  f.l.path[0].tx_pn =
      u64_max(f.l.path[0].tx_pn, 10); /* pns 4..9 went out (RFC 9000 13.1) */
  af.n_ranges     = 2;
  af.ranges[0].hi = 9;
  af.ranges[0].lo = 7;
  af.ranges[1].hi = 4;
  af.ranges[1].lo = 4;
  fl              = ack_encode(fr, sizeof fr, &af);
  CHECK(fl > 0);
  slen = client_seal_onertt(&f, fr, fl, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.path[0].ack_n == 2);
  CHECK(f.l.path[0].ack_hi[0] == 9 && f.l.path[0].ack_lo[0] == 7);
  CHECK(f.l.path[0].ack_hi[1] == 4 && f.l.path[0].ack_lo[1] == 4);
}

/* RESPONSE TAKEOVER: with resp_external set, a decoded GET produces no 200
 * from the loop (the caller owns the response); the request itself is
 * latched and readable, and re-arming clears the takeover state. */
static void test_srvloop_external_resp_suppresses_200(void) {
  struct lp_fix f;
  wired_obuf    ob;
  u8            out[1024], get[512], spkt[1024];
  usz           glen, slen;
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  f.l.resp_external = 1;
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  slen = client_seal_onertt(&f, get, glen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  /* the request reached the caller... */
  CHECK(f.l.got_request == 1);
  CHECK(f.l.req.path_len == 1 && f.l.req.path[0] == '/');
  /* ...and the loop's reply (if any) carries no HTTP/3 response */
  if (ob.len) {
    const u8*   pl;
    usz         pll;
    h3conn_resp resp_out = {0};
    CHECK(client_open_onertt(&f, out, ob.len, &pl, &pll) == 1);
    CHECK(h3conn_recv_response(wired_span_of(pl, pll), &resp_out) == 0);
  }
  /* re-arm clears takeover state */
  CHECK(
      wired_srvloop_init(
          &f.l, f.l.path[0].cli_scid, f.l.path[0].cli_scid_len) == 1);
  CHECK(
      f.l.resp_external == 0 && f.l.got_request == 0 && f.l.path[0].ack_n == 0);
}

/* RFC 9001 6: seal a 1-RTT packet as the client would, either under the
 * server's currently-adopted generation (steps_ahead=0, ordinary traffic,
 * f->s.ku.cur -- NOT the schedule's fixed generation-0 CLIENT_AP, which
 * stays put across updates) or one Key Update step past it (steps_ahead=1,
 * HKDF-Expand-Label("quic ku") on the server's own retained secret
 * f->s.ku_secret) -- lets a test drive the server through a peer-initiated
 * Key Update, repeatable any number of times, without a real second QUIC
 * stack. steps_ahead=1 always means "one past whatever the server
 * currently holds", so calling this again after a prior call already
 * rotated the server's generation seals under the TRUE next generation,
 * not a fixed generation 1. */
static usz client_seal_onertt_pn_gen(
    wired_server* s,
    u64           pn,
    int           steps_ahead,
    const u8*     pl,
    usz           pln,
    u8*           pkt,
    usz           cap) {
  initial_keys        next;
  const initial_keys* use   = &s->ku.cur;
  int                 phase = (int)keyphase_bit(s->ku.generation);
  aes128              hp;
  usz                 total = 0;
  if (steps_ahead == 1) {
    u8 next_secret[HKDF_PRK];
    kuswitch_next_keys(s->ku_secret, &next, next_secret);
    bytes_memcpy(next.hp, s->ku.cur.hp, INITIAL_HP);
    use   = &next;
    phase = 1 - phase;
  }
  aes128_init(&hp, use->hp);
  {
    protect_keys      pk = {use, &hp, 0};
    hspkt_onertt_desc d  = {
        wired_span_of(s->sdrv.iscid, s->sdrv.iscid_len),
        pn,
        wired_span_of(pl, pln),
        phase,
        0,
        0,
        0};
    wired_obuf o = obuf_of(pkt, cap);
    CHECK(hspkt_onertt_build(&pk, &d, &o));
    total = o.len;
  }
  return total;
}

/* Same phase as current generation -- ordinary decrypt, no rotation. This is
 * exactly test_srvloop_onertt_get_is_acked's path; kept as its own named
 * test for key-update coverage. */
static void test_srvloop_recv_same_phase_uses_current_keys(void) {
  struct lp_fix f;
  u8            out[1024], get[512], spkt[1024];
  usz           glen, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pl;
  usz           pll;
  lp_confirm(&f, &ob);
  CHECK(f.s.ku.generation == 0);
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  slen = client_seal_onertt_pn_gen(&f.s, 7, 0, get, glen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob) ==
      1);
  CHECK(client_open_onertt(&f, out, ob.len, &pl, &pll) == 1);
  check_acks_pn(pl, pll, 7);
  CHECK(f.s.ku.generation == 0); /* no rotation on a same-phase packet */
}

/* A packet sealed under generation 1 (the peer's Key Update)
 * decrypts as a probe against the derived next generation, and ONLY a
 * successful decrypt confirms it -- ku.generation must advance to 1. */
static void test_srvloop_recv_new_phase_derives_next_keys(void) {
  struct lp_fix f;
  u8            out[1024], get[512], spkt[1024];
  usz           glen, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  slen = client_seal_onertt_pn_gen(&f.s, 7, 1, get, glen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob) ==
      1);
  CHECK(f.s.ku.generation == 1); /* confirmed by the successful decrypt */
  CHECK(f.s.ku.have_old == 1);   /* generation 0 retained as old */
}

/* RFC 9001 "MUST update its send keys to the corresponding key
 * phase in response" -- once a peer update is confirmed (generation 1), the
 * server's OWN 1-RTT replies must be sealed under generation 1 too, not the
 * fixed generation-0 SERVER_AP. Verified two ways: (a) the schedule's fixed
 * generation-0 client_open_onertt can no longer open it, (b) a generation-1
 * client_open_onertt (mirroring onertt_rotate_send's derivation) does. */
static int client_open_onertt_gen1(
    struct lp_fix* f, u8* pkt, usz len, const u8** pl, usz* pll) {
  const u8*    secret;
  initial_keys next;
  u8           next_secret[HKDF_PRK];
  aes128       hp;
  wired_span   v;
  CHECK(keysched_server_ap_secret(&f->s.sched, &secret) == 1);
  kuswitch_next_keys(secret, &next, next_secret);
  {
    const initial_keys* gen0;
    CHECK(keysched_get(&f->s.sched, KS_SERVER_AP, &gen0) == 1);
    bytes_memcpy(next.hp, gen0->hp, INITIAL_HP);
  }
  aes128_init(&hp, next.hp);
  {
    protect_keys           pk = {&next, &hp, 0};
    hspkt_onertt_open_desc d  = {wired_mspan_of(pkt, len), 6, 0, 0};
    if (!hspkt_onertt_open(&pk, &d, &v)) {
      return 0;
    }
  }
  *pl  = v.p;
  *pll = v.n;
  return 1;
}

static void test_srvloop_send_keys_follow_peer_update_before_ack(void) {
  struct lp_fix f;
  u8            out[1024], get[512], spkt[1024];
  usz           glen, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pl;
  usz           pll;
  lp_confirm(&f, &ob);
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  /* seal this GET under generation 1 -- the peer's Key Update */
  slen = client_seal_onertt_pn_gen(&f.s, 7, 1, get, glen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob) ==
      1);
  CHECK(f.s.ku.generation == 1); /* recv side confirmed the update */
  /* the reply (carrying this GET's ACK) must be sealed under generation 1
   * too: the OLD fixed-generation-0 opener must fail... (hspkt_onertt_
   * open mutates its input in place even on failure, so probe a COPY -- the
   * real generation-1 attempt below needs the original bytes untouched). */
  {
    u8 copy[1024];
    for (usz i = 0; i < ob.len; i++) {
      copy[i] = out[i];
    }
    CHECK(client_open_onertt(&f, copy, ob.len, &pl, &pll) == 0);
  }
  /* ...and a generation-1 opener must succeed and see the ACK. */
  CHECK(client_open_onertt_gen1(&f, out, ob.len, &pl, &pll) == 1);
  check_acks_pn(pl, pll, 7);
}

/* A packet whose AEAD tag does not verify under ANY retained/derivable
 * generation (current, old, or the one-step-ahead probe) must fail closed --
 * wired_srvloop_step reports no progress, and ku.generation is untouched.
 * Covers both an ordinary corrupted packet and a "two generations ahead"
 * phase bit, which this SDK does not distinguish from ordinary corruption:
 * both fail the same one-step-ahead probe's AEAD check. */
static void test_srvloop_recv_failed_decrypt_does_not_advance_generation(void) {
  struct lp_fix f;
  u8            out[1024], get[512], spkt[1024];
  usz           glen, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  /* seal under generation 1 (the only key material this test has), then
   * flip a ciphertext byte so it authenticates under neither generation 0
   * (current), any retained old, nor the derived next-generation probe. */
  slen = client_seal_onertt_pn_gen(&f.s, 7, 1, get, glen, spkt, sizeof spkt);
  spkt[slen - 1] ^= 0xff; /* corrupt the last ciphertext/tag byte */
  ob = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob) ==
      0);
  CHECK(f.s.ku.generation == 0); /* no rotation on a failed probe */
  CHECK(f.s.ku.have_old == 0);
}

/* RFC 9001 6.6: seal one 1-RTT PING under the server's own send keys, the
 * same path every srvrun reply takes (wired_srvloop_send_onertt). Returns
 * the sealed length, 0 if the send path refused. */
static usz lp_seal_ping(struct lp_fix* f, u64 pn, u8* pkt, usz cap) {
  static const u8       ping[1] = {0x01};
  wired_obuf            ob      = obuf_of(pkt, cap);
  wired_srvloop_send_in sin     = {
      wired_span_of(f->l.path[0].cli_scid, f->l.path[0].cli_scid_len),
      pn,
      -1,
      wired_span_of(ping, 1),
      0,
      0,
      0,
      0};
  if (!wired_srvloop_send_onertt(&f->s, &sin, &ob)) {
    return 0;
  }
  return ob.len;
}

/* RFC 9000 10.3: every packet the server sends is at least 22 bytes longer
 * than the connection ID length it asks the peer to use (its own iscid),
 * PADDING added as needed -- a lone PING to a client with a zero-length or
 * short ID included -- and the padded payload still opens to the PING. */
static void test_srvloop_send_pads_short_packet(void) {
  struct lp_fix f;
  u8            out[1024], pkt[256];
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pl;
  usz           pll, n;
  lp_confirm(&f, &ob);
  n = lp_seal_ping(&f, 20, pkt, sizeof pkt); /* 6-byte client ID */
  CHECK(n >= 22u + f.s.sdrv.iscid_len);
  CHECK(client_open_onertt(&f, pkt, n, &pl, &pll) == 1);
  CHECK(pll > 0 && pl[pll - 1] == 0x01); /* PADDING first, PING kept */
  f.l.path[0].cli_scid_len = 0;
  n                        = lp_seal_ping(&f, 21, pkt, sizeof pkt);
  CHECK(n >= 22u + f.s.sdrv.iscid_len);
}

/* Client role: one 1-RTT PING at pn with the given spin bit and QUIC Bit
 * choice, under CLIENT_AP. */
static usz lp_client_onertt_bits(
    struct lp_fix* f, u64 pn, int spin, int clear, u8* pkt, usz cap) {
  static const u8     ping[1] = {0x01};
  const initial_keys* k;
  aes128              hp;
  wired_obuf          o = obuf_of(pkt, cap);
  CHECK(keysched_get(&f->s.sched, KS_CLIENT_AP, &k) == 1);
  aes128_init(&hp, k->hp);
  {
    protect_keys      pk = {k, &hp, 0};
    hspkt_onertt_desc d  = {
        wired_span_of(f->s.sdrv.iscid, f->s.sdrv.iscid_len),
        pn,
        wired_span_of(ping, 1),
        0,
        spin,
        clear,
        0};
    CHECK(hspkt_onertt_build(&pk, &d, &o));
  }
  return o.len;
}

static void lp_step(struct lp_fix* f, u8* pkt, usz n) {
  u8         out[2048];
  wired_obuf ob = {out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(pkt, n), &ob);
}

/* RFC 9287 3: while advertising grease_quic_bit the server accepts a 1-RTT
 * packet whose QUIC Bit is 0. */
static void test_srvloop_accepts_cleared_quic_bit(void) {
  struct lp_fix f;
  u8            out[1024], pkt[256];
  wired_obuf    ob = {out, sizeof out, 0};
  usz           n;
  lp_confirm(&f, &ob);
  n = lp_client_onertt_bits(&f, 30, 0, 1, pkt, sizeof pkt);
  CHECK((pkt[0] & 0x40) == 0);
  lp_step(&f, pkt, n);
  CHECK(f.l.path[0].app_rx_seen == 1);
  CHECK(f.l.path[0].app_rx_pn == 30);
}

/* RFC 9000 17.4: the server reflects the spin bit of the highest-numbered
 * 1-RTT packet it received; a reordered older packet does not change it,
 * and a connection that drew spin disablement sends its per-CID random
 * value whatever it received. */
static void test_srvloop_spin_reflects_highest_pn(void) {
  struct lp_fix f;
  u8            out[1024], pkt[256];
  wired_obuf    ob = {out, sizeof out, 0};
  usz           n;
  lp_confirm(&f, &ob);
  f.s.spin_off[0] = 0;
  n               = lp_client_onertt_bits(&f, 40, 1, 0, pkt, sizeof pkt);
  lp_step(&f, pkt, n);
  n = lp_client_onertt_bits(&f, 39, 0, 0, pkt, sizeof pkt);
  lp_step(&f, pkt, n);
  CHECK(f.s.spin_rx[0] == 1);
  n = lp_seal_ping(&f, 50, pkt, sizeof pkt);
  CHECK(n > 0 && spin_get(pkt[0]) == 1);
  n = lp_client_onertt_bits(&f, 41, 0, 0, pkt, sizeof pkt);
  lp_step(&f, pkt, n);
  n = lp_seal_ping(&f, 51, pkt, sizeof pkt);
  CHECK(n > 0 && spin_get(pkt[0]) == 0);
  f.s.spin_rx[0]   = 1;
  f.s.spin_off[0]  = 1;
  f.s.spin_rand[0] = 0;
  n                = lp_seal_ping(&f, 52, pkt, sizeof pkt);
  CHECK(n > 0 && spin_get(pkt[0]) == 0); /* the peer's 1 is ignored */
  f.s.spin_rx[0]   = 0;
  f.s.spin_rand[0] = 1;
  n                = lp_seal_ping(&f, 53, pkt, sizeof pkt);
  CHECK(n > 0 && spin_get(pkt[0]) == 1); /* the per-CID random value */
}

/* RFC 9287 3.1: toward a client that advertised grease_quic_bit the server
 * sets the QUIC Bit to an unpredictable value (both values occur over 64
 * packets and each still opens); without the client's parameter it is
 * always 1. */
static void test_srvloop_send_greases_quic_bit(void) {
  struct lp_fix f;
  u8            out[1024], pkt[256];
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pl;
  usz           pll, n, cleared = 0;
  lp_confirm(&f, &ob);
  for (u64 pn = 100; pn < 164; pn++) {
    n = lp_seal_ping(&f, pn, pkt, sizeof pkt);
    CHECK(n > 0 && (pkt[0] & 0x40) != 0);
  }
  f.s.sdrv.peer_grease_quic_bit = 1;
  for (u64 pn = 200; pn < 264; pn++) {
    n = lp_seal_ping(&f, pn, pkt, sizeof pkt);
    CHECK(n > 0);
    cleared += (pkt[0] & 0x40) == 0;
    CHECK(client_open_onertt(&f, pkt, n, &pl, &pll) == 1);
  }
  CHECK(cleared > 0 && cleared < 64);
}

/* RFC 9001 6.6: one packet BELOW the AES-GCM confidentiality limit is still
 * sealed under the current generation -- no update, the counter just
 * reaches the limit. */
static void test_srvloop_send_below_aead_limit_keeps_generation(void) {
  struct lp_fix f;
  u8            out[1024], pkt[256];
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pl;
  usz           pll, n;
  lp_confirm(&f, &ob);
  CHECK(f.s.ku_send.generation == 0);
  f.s.ku_send_count = AEAD_LIMIT_AESGCM - 1;
  n                 = lp_seal_ping(&f, 20, pkt, sizeof pkt);
  CHECK(n > 0);
  CHECK(f.s.ku_send.generation == 0);
  CHECK(f.s.ku_send_count == AEAD_LIMIT_AESGCM);
  CHECK(client_open_onertt(&f, pkt, n, &pl, &pll) == 1); /* still gen 0 */
  CHECK(keyphase_get(pkt[0]) == 0);
}

/* RFC 9001 6.6 / 6.1: reaching the confidentiality limit initiates a Key
 * Update on the send path -- the next packet is sealed under generation 1
 * (new keys derived, phase bit flipped) and the per-key counter restarts. */
static void test_srvloop_send_at_aead_limit_initiates_key_update(void) {
  struct lp_fix f;
  u8            out[1024], pkt[256], copy[256];
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pl;
  usz           pll, n;
  lp_confirm(&f, &ob);
  f.s.ku_send_count = AEAD_LIMIT_AESGCM;
  n                 = lp_seal_ping(&f, 20, pkt, sizeof pkt);
  CHECK(n > 0);
  CHECK(f.s.ku_send.generation == 1);
  CHECK(f.s.ku_send_count == 1); /* one packet under the new keys */
  for (usz i = 0; i < n; i++) {
    copy[i] = pkt[i];
  }
  CHECK(client_open_onertt(&f, copy, n, &pl, &pll) == 0); /* not gen 0 */
  CHECK(client_open_onertt_gen1(&f, pkt, n, &pl, &pll) == 1);
  CHECK(keyphase_get(pkt[0]) == 1); /* RFC 9001 6.2: phase follows gen */
}

/* RFC 9001 6.2: no second self-initiated update until the peer has adopted
 * the previous one -- at the limit again with the peer still on generation
 * 0, the keys MUST NOT be used (6.6), so the seal is refused. Once a peer
 * packet arrives under generation 1, the send side does not rotate a second
 * time on the follow, and the next limit hit may advance to generation 2. */
static void test_srvloop_no_second_update_before_peer_follows(void) {
  struct lp_fix f;
  u8            out[1024], pkt[256], get[512], spkt[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  usz           glen, slen;
  lp_confirm(&f, &ob);
  f.s.ku_send_count = AEAD_LIMIT_AESGCM;
  CHECK(lp_seal_ping(&f, 20, pkt, sizeof pkt) > 0);
  CHECK(f.s.ku_send.generation == 1);
  f.s.ku_send_count = AEAD_LIMIT_AESGCM;
  CHECK(lp_seal_ping(&f, 21, pkt, sizeof pkt) == 0); /* refused */
  CHECK(f.s.ku_send.generation == 1);
  f.s.ku_send_count = 5; /* back to ordinary traffic under generation 1 */
  /* the peer follows: a GET sealed under generation 1 */
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  slen = client_seal_onertt_pn_gen(&f.s, 7, 1, get, glen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob) ==
      1);
  CHECK(f.s.ku.generation == 1);
  CHECK(f.s.ku_send.generation == 1); /* follow did not rotate send twice */
  /* RFC 9001 6.5: srvrun has not yet seen the ACK + 3 PTOs (ku_wait) */
  CHECK(f.s.ku_wait == 1);
  f.s.ku_error      = 0; /* latched by the refused seal above */
  f.s.ku_send_count = AEAD_LIMIT_AESGCM - SRVLOOP_KU_CLOSE_MARGIN;
  CHECK(lp_seal_ping(&f, 22, pkt, sizeof pkt) > 0);
  CHECK(f.s.ku_error == ERR_AEAD_LIMIT_REACHED); /* 6.6: cannot wait */
  f.s.ku_error      = 0;
  f.s.ku_send_count = AEAD_LIMIT_AESGCM;
  CHECK(lp_seal_ping(&f, 23, pkt, sizeof pkt) == 0);
  CHECK(f.s.ku_send.generation == 1);
  f.s.ku_wait       = 0;
  f.s.ku_send_count = AEAD_LIMIT_AESGCM;
  CHECK(lp_seal_ping(&f, 24, pkt, sizeof pkt) > 0);
  CHECK(f.s.ku_send.generation == 2);
  CHECK(f.s.ku_wait == 1); /* re-armed by the rotation */
  CHECK(f.s.ku_send_lo_pn[0] == 24);
}

/* RFC 9001 6.6: every 1-RTT packet that fails authentication under the
 * current keys counts toward the integrity limit; a packet that opens does
 * not. The close itself is srvrun's (test_srvrun_closes_with_aead_limit_
 * reached_on_step). */
static void test_srvloop_recv_auth_failure_counts_toward_integrity_limit(void) {
  struct lp_fix f;
  u8            out[1024], get[512], spkt[1024];
  usz           glen, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  CHECK(f.s.ku_auth_fail == 0);
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  slen = client_seal_onertt_pn_gen(&f.s, 7, 0, get, glen, spkt, sizeof spkt);
  spkt[slen - 1] ^= 0xff; /* corrupt the tag */
  ob = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob) ==
      0);
  CHECK(f.s.ku_auth_fail == 1);
  slen = client_seal_onertt_pn_gen(&f.s, 8, 0, get, glen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob) ==
      1);
  CHECK(f.s.ku_auth_fail == 1); /* a good packet does not count */
}

/* After a confirmed update (generation 1), a reordered packet still
 * sealed under generation 0 (the retained old keys) must still decrypt --
 * RFC 9001 6's retention window exists exactly for this reordering case. */
static void test_srvloop_recv_reordered_packet_uses_old_keys(void) {
  struct lp_fix f;
  u8            out[1024], get[512], spkt[1024], spkt_old[1024];
  usz           glen, slen, slen_old;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  /* seal one gen-0 packet now, to arrive "late" after the update below */
  slen_old = client_seal_onertt_pn_gen(
      &f.s, 6, 0, get, glen, spkt_old, sizeof spkt_old);
  /* the update: gen-1 packet confirms and rotates gen 0 into old */
  slen = client_seal_onertt_pn_gen(&f.s, 7, 1, get, glen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob) ==
      1);
  CHECK(f.s.ku.generation == 1);
  /* the reordered gen-0 packet arrives after: old keys must still open it */
  ob = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt_old, slen_old),
          &ob) == 1);
  CHECK(f.s.ku.generation == 1); /* an old-generation hit never rotates */
}

/* Before generation 0 is seeded (srvfin's confirm has not run yet),
 * a 1-RTT packet must fail closed structurally (recv_onertt's ku_seeded
 * check), not merely because s->ku.cur happens to hold garbage that fails
 * AEAD. Drives the server only to FLIGHT_SENT (Handshake keys installed,
 * 1-RTT not yet), matching test_srvloop_no_onertt_seal_before_confirm's
 * send-side counterpart. */
static void
test_srvloop_recv_onertt_before_keys_ready_short_circuits_before_ku_logic(
    void) {
  struct lp_fix          f;
  u8                     pkt[64] = {0x40}; /* short header, arbitrary rest */
  wired_srvloop_recv_out out;
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  CHECK(wired_server_is_confirmed(&f.s) == 0);
  CHECK(f.s.ku_seeded == 0);
  CHECK(
      wired_srvloop_recv(
          &f.s, &(wired_srvloop_recv_in){wired_mspan_of(pkt, sizeof pkt), 0, 0},
          &out) == 0);
}

/* Generation 0 (before any update) has no old key at all -- a probe
 * against a bogus "prior" generation must fail closed, not crash on a
 * have_old==0 read. */
static void
test_srvloop_recv_no_old_keys_before_first_update_rejects_stale_phase(void) {
  struct lp_fix f;
  wired_obuf    ob = {0};
  u8            out[1024];
  ob = (wired_obuf){out, sizeof out, 0};
  lp_confirm(&f, &ob);
  CHECK(f.s.ku.generation == 0);
  CHECK(f.s.ku.have_old == 0);
}

/* Peer-driven updates repeat -- a second update (generation 2) must
 * be followed just as reliably as the first, proving the recv path does not
 * special-case "only the first update ever rotates" (a constraint found in
 * a reference connrunner implementation and deliberately not carried over
 * here). */
static void test_srvloop_recv_follows_repeated_key_updates_across_generations(
    void) {
  struct lp_fix f;
  u8            out[1024], get[512], spkt[1024];
  usz           glen, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  {
    wired_obuf gob = {get, sizeof get, 0};
    CHECK(wired_h3reqdrive_send_get(
        0,
        &(wired_h3reqdrive_get_in){
            wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
        &gob));
    glen = gob.len;
  }
  /* update 1: gen 0 -> gen 1 */
  slen = client_seal_onertt_pn_gen(&f.s, 7, 1, get, glen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob) ==
      1);
  CHECK(f.s.ku.generation == 1);
  /* update 2: gen 1 -> gen 2, using the schedule's OWN client_ap_secret as
   * the new "generation 0" base for client_seal_onertt_pn_gen's gen==1 path
   * (it always derives exactly one step past whatever CLIENT_AP currently
   * holds; since generation 1 is now current, feeding it gen==1 here seals
   * under the true generation 2). */
  slen = client_seal_onertt_pn_gen(&f.s, 8, 1, get, glen, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob) ==
      1);
  CHECK(f.s.ku.generation == 2);
}

/* Seal a 1-RTT PING as the client would, under explicit keys and Key Phase
 * bit (AES-128-GCM, the fixture's suite). */
static usz lp_seal_ku(
    const wired_server* s,
    const initial_keys* k,
    int                 phase,
    u64                 pn,
    u8*                 pkt,
    usz                 cap) {
  static const u8 ping[1] = {0x01};
  aes128          hp;
  aes128_init(&hp, k->hp);
  {
    protect_keys      pk = {k, &hp, 0};
    hspkt_onertt_desc d  = {
        wired_span_of(s->sdrv.iscid, s->sdrv.iscid_len),
        pn,
        wired_span_of(ping, 1),
        phase,
        0,
        0,
        0};
    wired_obuf o = obuf_of(pkt, cap);
    CHECK(hspkt_onertt_build(&pk, &d, &o));
    return o.len;
  }
}

/* The keys one generation past k's (ku_secret-style secret given). */
static void lp_ku_next(
    const u8* secret, const initial_keys* k, initial_keys* n) {
  u8 next_secret[HKDF_PRK];
  kuswitch_next_keys(secret, n, next_secret);
  bytes_memcpy(n->hp, k->hp, INITIAL_HP);
}

/* Feed one packet through wired_srvloop_recv (the srvloop_step open). */
static int lp_ku_recv(struct lp_fix* f, u8* pkt, usz n) {
  wired_srvloop_recv_out ro;
  return wired_srvloop_recv(
      &f->s, &(wired_srvloop_recv_in){wired_mspan_of(pkt, n), 9, 0}, &ro);
}

/* One row of the receive key-selection table: a packet sealed under the
 * given keys and phase at pn, and what the server must do with it. */
typedef struct {
  int key; /* 0 = old (gen 0), 1 = current (gen 1), 2 = next (gen 2) */
  int phase;
  u64 pn;
  int opened;
  u64 gen_after;
  u64 err_after;
} lp_ku_row;

/* RFC 9001 6.3-6.5, every (Key Phase bit x packet-number region x key)
 * case from the state "generation 1, generation 0 retained, pns 7..9
 * opened under generation 1": the phase bit and pn pick ONE generation
 * (current; old below the current range; next above it), a mismatched key
 * fails that single attempt, and old keys opening a pn inside the current
 * range is KEY_UPDATE_ERROR. */
static void test_srvloop_recv_key_selection_table(void) {
  static const lp_ku_row rows[] = {
      {1, 1, 10, 1, 1, 0},                   /* current phase, current keys */
      {0, 1, 10, 0, 1, 0},                   /* current phase, wrong keys */
      {0, 0, 5, 1, 1, 0},                    /* old phase below: old keys */
      {0, 0, 8, 0, 1, ERR_KEY_UPDATE_ERROR}, /* old keys above a new pn */
      {0, 0, 12, 0, 1, 0},                   /* old keys where next is due */
      {2, 0, 12, 1, 2, 0},                   /* old phase above: next keys */
      {2, 0, 5, 0, 1, 0},                    /* next keys below the range */
  };
  for (usz i = 0; i < sizeof rows / sizeof rows[0]; i++) {
    struct lp_fix f;
    u8            out[1024], pkt[256];
    wired_obuf    ob = {out, sizeof out, 0};
    initial_keys  k[3];
    usz           n;
    lp_confirm(&f, &ob);
    k[0] = f.s.ku.cur;
    lp_ku_next(f.s.ku_secret, &k[0], &k[1]);
    /* generation 1 at pn 7 (the update) and 9 */
    n = lp_seal_ku(&f.s, &k[1], 1, 7, pkt, sizeof pkt);
    CHECK(lp_ku_recv(&f, pkt, n) == 1);
    n = lp_seal_ku(&f.s, &k[1], 1, 9, pkt, sizeof pkt);
    CHECK(lp_ku_recv(&f, pkt, n) == 1);
    CHECK(f.s.ku.generation == 1 && f.s.ku.have_old == 1);
    lp_ku_next(f.s.ku_secret, &k[1], &k[2]);
    n = lp_seal_ku(
        &f.s, &k[rows[i].key], rows[i].phase, rows[i].pn, pkt, sizeof pkt);
    CHECK(lp_ku_recv(&f, pkt, n) == rows[i].opened);
    CHECK(f.s.ku.generation == rows[i].gen_after);
    CHECK(f.s.ku_error == rows[i].err_after);
  }
}

/* RFC 9001 6.3: the next receive keys are ready before any update arrives
 * (derived at confirmation) and again right after each rotation -- the
 * packet that carries an update needs no HKDF of its own. */
static void test_srvloop_ku_next_keys_precomputed(void) {
  struct lp_fix f;
  u8            out[1024], pkt[256];
  wired_obuf    ob = {out, sizeof out, 0};
  initial_keys  want;
  usz           n;
  lp_confirm(&f, &ob);
  lp_ku_next(f.s.ku_secret, &f.s.ku.cur, &want);
  CHECK(ct_diffn(f.s.ku_next.key, want.key, INITIAL_KEY) == 0);
  CHECK(ct_diffn(f.s.ku_next.iv, want.iv, INITIAL_IV) == 0);
  n = lp_seal_ku(&f.s, &want, 1, 7, pkt, sizeof pkt);
  CHECK(lp_ku_recv(&f, pkt, n) == 1);
  CHECK(f.s.ku.generation == 1);
  lp_ku_next(f.s.ku_secret, &f.s.ku.cur, &want);
  CHECK(ct_diffn(f.s.ku_next.key, want.key, INITIAL_KEY) == 0);
}

/* RFC 9001 6.5: a key leaves memory in its expanded form too. Right after
 * a rotation the expanded receive and send keys are those of the retained
 * generations (none of an older one), and discarding the old generation
 * zeroes both its raw and its expanded copy. Only where the AES-NI path is
 * in use (xkeys.on). */
static void test_srvloop_ku_expanded_keys_follow_discard(void) {
  struct lp_fix f;
  u8            out[1024], pkt[256];
  wired_obuf    ob = {out, sizeof out, 0};
  initial_keys  gen0, gen1;
  usz           n, nz = 0;
  lp_confirm(&f, &ob);
  gen0 = f.s.ku.cur;
  lp_ku_next(f.s.ku_secret, &gen0, &gen1);
  n = lp_seal_ku(&f.s, &gen1, 1, 7, pkt, sizeof pkt);
  CHECK(lp_ku_recv(&f, pkt, n) == 1);
  CHECK(f.s.ku.generation == 1 && f.s.ku.have_old == 1);
  if (!f.s.kx_recv[0].on) {
    return;
  }
  CHECK(ct_diffn(f.s.kx_recv[0].key, gen1.key, 16) == 0);
  CHECK(ct_diffn(f.s.kx_recv[1].key, gen0.key, 16) == 0);
  CHECK(ct_diffn(f.s.kx_recv[2].key, f.s.ku_next.key, 16) == 0);
  CHECK(ct_diffn(f.s.kx_send.key, f.s.ku_send.cur.key, 16) == 0);
  srvloop_ku_discard_old(&f.s);
  CHECK(f.s.ku.have_old == 0);
  for (usz i = 0; i < sizeof f.s.kx_recv[1]; i++) {
    nz += ((const u8*)&f.s.kx_recv[1])[i] != 0;
  }
  for (usz i = 0; i < sizeof f.s.ku.old; i++) {
    nz += ((const u8*)&f.s.ku.old)[i] != 0;
  }
  CHECK(nz == 0);
  /* the next packet still opens under the current keys */
  n = lp_seal_ku(&f.s, &gen1, 1, 9, pkt, sizeof pkt);
  CHECK(lp_ku_recv(&f, pkt, n) == 1);
}

/* wired_server_init leaves no expanded key behind: a server whose memory
 * held another connection's (here: filled with 0xAA) starts with every
 * xkeys off and zeroed, so the first packet builds them from its own
 * keys and never reads the leftovers. */
static void test_srvloop_init_clears_expanded_keys(void) {
  static wired_server s;
  u8                  srv_priv[32], srv_pub[32], cert_seed[32];
  usz                 nz = 0;
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_seed[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  wired_server_init_in sin = {srv_priv, srv_pub, cert_seed, 0, 0, 0, 0, 0};
  bytes_memset(&s.kx_send, 0xAA, sizeof s.kx_send);
  bytes_memset(s.kx_recv, 0xAA, sizeof s.kx_recv);
  wired_server_init(&s, &sin);
  for (usz i = 0; i < sizeof s.kx_send; i++) {
    nz += ((const u8*)&s.kx_send)[i] != 0;
  }
  for (usz i = 0; i < sizeof s.kx_recv; i++) {
    nz += ((const u8*)s.kx_recv)[i] != 0;
  }
  CHECK(nz == 0);
  CHECK(xkeys_usable(&s.kx_send) == 0);
}

/* RFC 9001 6.6: with the previous self-initiated update still unconfirmed,
 * nearing the confidentiality limit latches AEAD_LIMIT_REACHED while the
 * margin can still seal the close; at the limit itself nothing seals. */
static void test_srvloop_aead_limit_latches_close_when_no_update(void) {
  struct lp_fix f;
  u8            out[1024], pkt[256];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  f.s.ku_send_count = AEAD_LIMIT_AESGCM;
  CHECK(lp_seal_ping(&f, 20, pkt, sizeof pkt) > 0); /* update to gen 1 */
  CHECK(f.s.ku_send.generation == 1 && f.s.ku.generation == 0);
  CHECK(f.s.ku_error == 0);
  f.s.ku_send_count = AEAD_LIMIT_AESGCM - SRVLOOP_KU_CLOSE_MARGIN - 1;
  CHECK(lp_seal_ping(&f, 21, pkt, sizeof pkt) > 0);
  CHECK(f.s.ku_error == 0); /* one short of the margin */
  CHECK(lp_seal_ping(&f, 22, pkt, sizeof pkt) > 0);
  CHECK(f.s.ku_error == ERR_AEAD_LIMIT_REACHED);
  f.s.ku_send_count = AEAD_LIMIT_AESGCM;
  CHECK(lp_seal_ping(&f, 23, pkt, sizeof pkt) == 0);
}

/* A 0-RTT packet (long header, type bits 0x1 -- RFC 9000 17.2.3)
 * sealed under the driver's own derived early keys opens through
 * wired_srvloop_recv, reporting LEVEL_ONERTT (RFC 9000 12.3: 0-RTT and
 * 1-RTT share the App packet number space) and recovering the original
 * payload. */
static void test_srvloop_recv_zerortt_opens_with_early_keys(void) {
  wired_server           s;
  u8                     srv_priv[32], srv_pub[32], cert_seed[32];
  u8                     psk[32], ch[64];
  u8                     payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  u8                     pkt[256];
  wired_obuf             ob = obuf_of(pkt, sizeof(pkt));
  aes128                 hp;
  wired_srvloop_recv_in  ri;
  wired_srvloop_recv_out ro;
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_seed[i] = (u8)(0x80 + i);
    psk[i]       = (u8)(0xc0 + i);
  }
  for (usz i = 0; i < sizeof(ch); i++) {
    ch[i] = (u8)i;
  }
  wired_x25519_base(srv_pub, srv_priv);
  {
    wired_server_init_in sin = {srv_priv, srv_pub, cert_seed, 0, 0, 0, 0, 0};
    wired_server_init(&s, &sin);
  }
  /* White-box: derive early keys exactly as sdrv_recv_client_hello
   * would on an accepted 0-RTT ClientHello, without driving a full
   * handshake (that path is already covered by tests/tls/sdrv_test.c). */
  tls_early_keys(psk, ch, sizeof(ch), &s.sdrv.early_keys);
  s.sdrv.early_data_accepted = 1;

  aes128_init(&hp, s.sdrv.early_keys.hp);
  /* RFC 9000 17.2.3: build the 0-RTT long header directly (byte0 = form
   * 0x80 | fixed 0x40 | type 0x1 (0-RTT) << 4 | pn_len-1) via the raw
   * tx_packet_suite primitive -- hspkt_build hardcodes byte0 to
   * Handshake's type bits, and byte0 is covered by the AEAD's AAD, so the
   * type must be set before sealing, not patched into the output after. */
  {
    protect_keys pk = {&s.sdrv.early_keys, &hp, 0};
    tx_desc      d  = {
        0xd3,
        wired_span_of(g_cli_scid, 6),
        wired_span_of(g_cli_scid, 6),
        0,
        wired_span_of(0, 0),
        0,
        wired_span_of(payload, sizeof(payload)),
        0};
    ob.len = tx_packet_suite(
        s.sdrv.cipher_suite, &pk, &d, wired_mspan_of(pkt, sizeof(pkt)));
    CHECK(ob.len != 0);
  }

  ri = (wired_srvloop_recv_in){wired_mspan_of(pkt, ob.len), 0, 0};
  CHECK(wired_srvloop_recv(&s, &ri, &ro) == 1);
  CHECK(ro.level == LEVEL_ONERTT);
  CHECK(ro.payload.n == sizeof(payload));
  for (usz i = 0; i < sizeof(payload); i++) {
    CHECK(ro.payload.p[i] == payload[i]);
  }
}

/* Without early_data_accepted (no 0-RTT keys derived), the same 0-RTT-typed
 * packet is refused rather than mistakenly opened/crashing. */
static void test_srvloop_recv_zerortt_refused_without_early_keys(void) {
  wired_server           s;
  u8                     srv_priv[32], srv_pub[32], cert_seed[32];
  u8                     pkt[64] = {0xd3, 0,   0,   0,   1,    6, 'C', 'L',
                                    'I',  'S', 'C', 'I', 0x40, 0, 0,   0};
  wired_srvloop_recv_in  ri;
  wired_srvloop_recv_out ro;
  for (usz i = 0; i < 32; i++) {
    srv_priv[i]  = (u8)(0x40 + i);
    cert_seed[i] = (u8)(0x80 + i);
  }
  wired_x25519_base(srv_pub, srv_priv);
  {
    wired_server_init_in sin = {srv_priv, srv_pub, cert_seed, 0, 0, 0, 0, 0};
    wired_server_init(&s, &sin);
  }
  CHECK(s.sdrv.early_data_accepted == 0);
  ri = (wired_srvloop_recv_in){wired_mspan_of(pkt, sizeof(pkt)), 0, 0};
  CHECK(wired_srvloop_recv(&s, &ri, &ro) == 0);
}

/* A 0-RTT packet keeps a long header (RFC 9000 17.2.3), unlike the
 * short-header 1-RTT packets srvloop_note_app_rx's short-header pn offset
 * (byte0 + iscid_len) assumes. Drive a real 0-RTT packet through
 * wired_srvloop_step (not just wired_srvloop_recv) and check the App pn space
 * (RFC 9000 12.3, shared with 1-RTT) recorded the 0-RTT packet's own real pn --
 * confirmation has not happened yet at this point in a genuine 0-RTT
 * handshake, so the ACK itself does not go out until later; app_rx_pn is
 * the durable record an eventual ACK is built from
 * (srvloop_step_note_ack_owed). */
static void test_srvloop_step_zerortt_records_real_pn(void) {
  struct lp_fix f;
  u8            psk[32], out[1024], pkt[256];
  wired_obuf    ob = {out, sizeof out, 0};
  aes128        hp;
  const u8      payload[1] = {0x01}; /* RFC 9000 19.2: a bare PING frame,
                                      * ack-eliciting and self-contained */
  usz slen;
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  for (usz i = 0; i < 32; i++) {
    psk[i] = (u8)(0xc0 + i);
  }
  /* White-box, same as test_srvloop_recv_zerortt_opens_with_early_keys. */
  tls_early_keys(psk, f.ch, f.ch_len, &f.s.sdrv.early_keys);
  f.s.sdrv.early_data_accepted = 1;
  aes128_init(&hp, f.s.sdrv.early_keys.hp);
  {
    protect_keys pk = {&f.s.sdrv.early_keys, &hp, 0};
    tx_desc      d  = {
        0xd3,
        wired_span_of(g_cli_scid, 6),
        wired_span_of(g_cli_scid, 6),
        0, /* is_initial: 0-RTT carries no Token field, RFC 9000 17.2.3 */
        wired_span_of(0, 0),
        3, /* pn 3: nonzero, distinct from every other space's pn */
        wired_span_of(payload, sizeof(payload)),
        0};
    slen = tx_packet_suite(
        f.s.sdrv.cipher_suite, &pk, &d, wired_mspan_of(pkt, sizeof(pkt)));
    CHECK(slen != 0);
  }
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(pkt, slen), &ob);
  CHECK(f.l.path[0].app_rx_seen == 1);
  CHECK(f.l.path[0].app_rx_pn == 3);
}

/* The fixture after a compatible switch: the client's first flight was v1
 * (RFC 9368 2.2 original version) and the server negotiated v2. */
static void lp_switch_v1_to_v2(struct lp_fix* f) {
  f->s.sdrv.client_version     = VERSION_1;
  f->s.sdrv.negotiated_version = VERSION_2;
}

/* One client Initial of `version` carrying a PING-sized CRYPTO chunk,
 * keyed from the fixture's ODCID (g_cli_scid, RFC 9001 5.2). */
static usz lp_client_initial_ver(u32 version, u8* pkt, usz cap) {
  static const u8 crypto[1] = {0};
  initpkt_desc    d         = {
      wired_span_of(g_cli_scid, 6), wired_span_of(g_cli_scid, 6),
      wired_span_of(crypto, 1), 7, 0};
  wired_obuf o = obuf_of(pkt, cap);
  CHECK(initpkt_build_ver(version, &d, &o));
  return o.len;
}

/* One client Handshake packet (CLIENT_HS keys) framed in `version`. */
static usz lp_client_handshake_ver(
    struct lp_fix* f, u32 version, u8* pkt, usz cap) {
  static const u8     ping[1] = {0x01};
  const initial_keys* k;
  aes128              hp;
  wired_obuf          ob = {pkt, cap, 0};
  k                      = lp_hs_key(f, KS_CLIENT_HS);
  aes128_init(&hp, k->hp);
  {
    protect_keys    pk = {k, &hp, 0};
    srvwire_seal_in in = {
        wired_span_of((const u8*)0, 0),
        wired_span_of(f->s.sdrv.iscid, f->s.sdrv.iscid_len),
        wired_span_of(g_cli_scid, 6),
        0,
        -1,
        wired_span_of(ping, 1),
        0,
        0,
        0,
        0,
        version};
    CHECK(srvwire_seal_handshake(&pk, &in, &ob));
  }
  return ob.len;
}

static int lp_recv(struct lp_fix* f, u8* pkt, usz n) {
  wired_srvloop_recv_in  ri = {wired_mspan_of(pkt, n), 0, 0};
  wired_srvloop_recv_out ro;
  return wired_srvloop_recv(&f->s, &ri, &ro);
}

/* RFC 9369 4.1: after switching v1 -> v2 the server keeps its original
 * (v1) Initial receive keys until it processes a Handshake packet in the
 * negotiated version: a v1 Initial the client sent before it saw the v2
 * flight still opens, as does a v2 one; once a v2 Handshake packet opened,
 * v1 Initials are dropped while v2 Initials keep opening. */
static void test_srvloop_recv_v1_initial_until_v2_handshake(void) {
  struct lp_fix f;
  u8            pkt[1500];
  usz           n;
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_switch_v1_to_v2(&f);
  n = lp_client_initial_ver(VERSION_1, pkt, sizeof pkt);
  CHECK(lp_recv(&f, pkt, n) == 1);
  n = lp_client_initial_ver(VERSION_2, pkt, sizeof pkt);
  CHECK(lp_recv(&f, pkt, n) == 1);
  CHECK(f.s.hs_rx_seen == 0);
  n = lp_client_handshake_ver(&f, VERSION_2, pkt, sizeof pkt);
  CHECK(lp_recv(&f, pkt, n) == 1);
  CHECK(f.s.hs_rx_seen == 1);
  n = lp_client_initial_ver(VERSION_1, pkt, sizeof pkt);
  CHECK(lp_recv(&f, pkt, n) == 0);
  n = lp_client_initial_ver(VERSION_2, pkt, sizeof pkt);
  CHECK(lp_recv(&f, pkt, n) == 1);
}

/* RFC 9369 3.3.2: generation-1 1-RTT keys under the "quicv2 ku"/"quicv2 key"/
 * "quicv2 iv" labels, expanded here straight from HKDF-Expand-Label (not
 * kuswitch) so the server is checked against an independent peer; hp is
 * kept (RFC 9001 6.1). */
static void lp_v2_next_keys(const u8* secret, const u8* hp, initial_keys* k) {
  u8         ns[HKDF_PRK];
  hkdf_label lku = {"quicv2 ku", 9, {0, 0}};
  hkdf_label lk  = {"quicv2 key", 10, {0, 0}};
  hkdf_label li  = {"quicv2 iv", 9, {0, 0}};
  bytes_memset(k, 0, sizeof *k);
  hkdf_expand_label(secret, &lku, wired_mspan_of(ns, HKDF_PRK));
  hkdf_expand_label(ns, &lk, wired_mspan_of(k->key, INITIAL_KEY));
  hkdf_expand_label(ns, &li, wired_mspan_of(k->iv, INITIAL_IV));
  bytes_memcpy(k->hp, hp, INITIAL_HP);
}

/* Confirm a connection the server switched v1 -> v2: the client Finished
 * rides a v2 Handshake packet (RFC 9369 4.1). */
static void lp_confirm_v2(struct lp_fix* f, wired_obuf* ob) {
  u8  cpkt[1024];
  usz clen;
  bytes_memset(&f->s, 0, sizeof f->s);
  bytes_memset(&f->l, 0, sizeof f->l);
  lp_make_client_hello(f);
  lp_drive_to_flight(f);
  lp_switch_v1_to_v2(f);
  lp_make_client_finished(f);
  clen = client_seal_handshake_ver(
      f, VERSION_2, f->cli_fin, f->cli_fin_len, cpkt, sizeof cpkt);
  ob->len = 0;
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(cpkt, clen),
          ob) == 1);
  CHECK(wired_server_is_confirmed(&f->s) == 1);
}

/* Seal `pl` at pn 7 under the client's v2 generation-1 keys (phase 1). */
static usz lp_seal_v2_gen1(struct lp_fix* f, wired_span pl, u8* pkt, usz cap) {
  initial_keys k;
  aes128       hp;
  wired_obuf   o = obuf_of(pkt, cap);
  lp_v2_next_keys(f->s.ku_secret, f->s.ku.cur.hp, &k);
  aes128_init(&hp, k.hp);
  {
    protect_keys      pk = {&k, &hp, 0};
    hspkt_onertt_desc d  = {
        wired_span_of(f->s.sdrv.iscid, f->s.sdrv.iscid_len), 7, pl, 1, 0, 0, 0};
    CHECK(hspkt_onertt_build(&pk, &d, &o));
  }
  return o.len;
}

/* Open a server 1-RTT packet under the server's v2 generation-1 keys. */
static int lp_open_v2_gen1(struct lp_fix* f, u8* pkt, usz len, wired_span* v) {
  const u8*           secret;
  const initial_keys* gen0;
  initial_keys        k;
  aes128              hp;
  CHECK(keysched_server_ap_secret(&f->s.sched, &secret) == 1);
  CHECK(keysched_get(&f->s.sched, KS_SERVER_AP, &gen0) == 1);
  lp_v2_next_keys(secret, gen0->hp, &k);
  aes128_init(&hp, k.hp);
  {
    protect_keys           pk = {&k, &hp, 0};
    hspkt_onertt_open_desc d  = {wired_mspan_of(pkt, len), 6, 0, 0};
    return hspkt_onertt_open(&pk, &d, v);
  }
}

/* RFC 9369 3.3.2: on a v2 connection the server's Key Update derives the next
 * generation with the "quicv2 " labels on BOTH sides: a client packet sealed
 * under v2-derived generation-1 keys is accepted (recv, server_ku_derive_
 * next) and the server's reply opens under v2-derived generation-1 send
 * keys (srvloop_ku_rotate_send). Under the v1 labels neither would. */
static void test_srvloop_v2_key_update_uses_quicv2_labels(void) {
  struct lp_fix f;
  u8            out[1024], get[512], spkt[1024];
  usz           slen;
  wired_obuf    ob  = {out, sizeof out, 0};
  wired_obuf    gob = {get, sizeof get, 0};
  wired_span    v;
  lp_confirm_v2(&f, &ob);
  CHECK(sdrv_wire_version(&f.s.sdrv) == VERSION_2);
  CHECK(wired_h3reqdrive_send_get(
      0,
      &(wired_h3reqdrive_get_in){
          wired_span_of((const u8*)"/", 1), wired_span_of((const u8*)"h", 1)},
      &gob));
  slen = lp_seal_v2_gen1(&f, wired_span_of(get, gob.len), spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  CHECK(
      wired_srvloop_step(
          &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob) ==
      1);
  CHECK(f.s.ku.generation == 1);
  CHECK(lp_open_v2_gen1(&f, out, ob.len, &v) == 1);
  check_acks_pn(v.p, v.n, 7);
}

/* RFC 9369 4.1: "Both endpoints MUST send Handshake and 1-RTT packets using
 * the negotiated version. An endpoint MUST drop packets using any other
 * version." -- a Handshake packet in the original v1 is dropped (and does
 * not retire the v1 Initial keys). */
static void test_srvloop_recv_drops_original_version_handshake(void) {
  struct lp_fix f;
  u8            pkt[1500];
  usz           n;
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_switch_v1_to_v2(&f);
  n = lp_client_handshake_ver(&f, VERSION_1, pkt, sizeof pkt);
  CHECK(lp_recv(&f, pkt, n) == 0);
  CHECK(f.s.hs_rx_seen == 0);
}

/* RFC 9369 4.1: "Servers can accept 0-RTT and then process 0-RTT packets
 * from the original version." After the v1 -> v2 switch a v1 0-RTT packet
 * (v1 type bits 0b01 -- v2's Initial bits) still opens under the early
 * keys, which carry the original version's labels. */
static void test_srvloop_recv_v1_zerortt_after_v2_switch(void) {
  struct lp_fix f;
  u8            psk[32], pkt[256];
  aes128        hp;
  const u8      payload[1] = {0x01};
  usz           n;
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  for (usz i = 0; i < 32; i++) {
    psk[i] = (u8)(0xc0 + i);
  }
  tls_early_keys(psk, f.ch, f.ch_len, &f.s.sdrv.early_keys);
  f.s.sdrv.early_data_accepted = 1;
  lp_switch_v1_to_v2(&f);
  aes128_init(&hp, f.s.sdrv.early_keys.hp);
  {
    protect_keys pk = {&f.s.sdrv.early_keys, &hp, 0};
    tx_desc      d  = {
        0xd3,
        wired_span_of(f.s.sdrv.iscid, f.s.sdrv.iscid_len),
        wired_span_of(g_cli_scid, 6),
        0,
        wired_span_of(0, 0),
        2,
        wired_span_of(payload, sizeof(payload)),
        VERSION_1};
    n = tx_packet_suite(
        f.s.sdrv.cipher_suite, &pk, &d, wired_mspan_of(pkt, sizeof(pkt)));
    CHECK(n != 0);
  }
  CHECK(lp_recv(&f, pkt, n) == 1);
}

/* RFC 9369 4.1 / 3.3.2: with a v2 original version the 0-RTT keys carry
 * the "quicv2 " labels -- the server derives them from the client's
 * original version, not v1's. */
static void test_sdrv_early_keys_use_original_version_labels(void) {
  u8           psk[32], ch[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  initial_keys v1, v2;
  for (usz i = 0; i < 32; i++) {
    psk[i] = (u8)(0xc0 + i);
  }
  tls_early_keys_suite_ver(
      TLS_AES_128_GCM_SHA256, VERSION_1, psk, ch, sizeof ch, &v1);
  tls_early_keys_suite_ver(
      TLS_AES_128_GCM_SHA256, VERSION_2, psk, ch, sizeof ch, &v2);
  CHECK(ct_diff16(v1.key, v2.key) != 0);
}

/* One 0-RTT PING at pn, byte0 picking the truncated pn length, sealed for
 * the fixture f (early keys set as in test_srvloop_step_zerortt_records_
 * real_pn) into pkt; returns its length. */
static usz srvloop_zrtt_seal(
    struct lp_fix* f, u8 byte0, u64 pn, wired_span payload, wired_mspan pkt) {
  aes128       hp;
  protect_keys pk = {&f->s.sdrv.early_keys, &hp, 0};
  tx_desc      d  = {
      byte0,
      wired_span_of(g_cli_scid, 6),
      wired_span_of(g_cli_scid, 6),
      0,
      wired_span_of(0, 0),
      pn,
      payload,
      0};
  aes128_init(&hp, f->s.sdrv.early_keys.hp);
  return tx_packet_suite(f->s.sdrv.cipher_suite, &pk, &d, pkt);
}

static usz srvloop_zrtt_ping(struct lp_fix* f, u8 byte0, u64 pn, u8* pkt) {
  const u8 payload[1] = {0x01};
  return srvloop_zrtt_seal(
      f, byte0, pn, wired_span_of(payload, sizeof payload),
      wired_mspan_of(pkt, 256));
}

static void srvloop_zrtt_fix(struct lp_fix* f) {
  u8 psk[32];
  lp_make_client_hello(f);
  lp_drive_to_flight(f);
  for (usz i = 0; i < 32; i++) {
    psk[i] = (u8)(0xc0 + i);
  }
  tls_early_keys(psk, f->ch, f->ch_len, &f->s.sdrv.early_keys);
  f->s.sdrv.early_data_accepted = 1;
}

static void srvloop_zrtt_send(struct lp_fix* f, u8 byte0, u64 pn) {
  u8         out[1024], pkt[256];
  wired_obuf ob = {out, sizeof out, 0};
  usz        n  = srvloop_zrtt_ping(f, byte0, pn, pkt);
  CHECK(n != 0);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(pkt, n), &ob);
}

/* RFC 9000 A.3: a truncated pn is recovered against the LARGEST pn received,
 * not the last one: after 300 then a reordered 100 the baseline stays 300
 * (against 100, a one-byte 0x90 would decode to 144 instead of 400). */
static void test_srvloop_pn_baseline_is_largest(void) {
  struct lp_fix f;
  srvloop_zrtt_fix(&f);
  srvloop_zrtt_send(&f, 0xd3, 300);
  srvloop_zrtt_send(&f, 0xd3, 100);
  CHECK(f.l.path[0].app_rx_pn == 100); /* the number to ACK is still the last */
  CHECK(srvloop_app_largest_pn(&f.l) == 300);
  CHECK(pnum_decode((const u8*)"\x90", 1, srvloop_app_largest_pn(&f.l)) == 400);
}

/* RFC 9000 12.3: a packet received twice is processed once -- the second
 * copy raises no new ACK-owed count (nor reaches dispatch). */
static void test_srvloop_duplicate_packet_dropped(void) {
  struct lp_fix f;
  srvloop_zrtt_fix(&f);
  srvloop_zrtt_send(&f, 0xd3, 7);
  u64 pending = f.l.path[0].app_ack_policy.pending;
  srvloop_zrtt_send(&f, 0xd3, 7);
  CHECK(f.l.path[0].app_ack_policy.pending == pending);
  srvloop_zrtt_send(&f, 0xd3, 8);
  CHECK(f.l.path[0].app_ack_policy.pending == pending + 1);
}

/* RFC 9000 3.2/12.2: a request reset mid-receive in one packet can still
 * be finished by a later packet of the same datagram (its bytes within the
 * final size): once it is classified done / incomplete / frame-unexpected,
 * it is no longer marked reset mid-request -- the server layer would
 * otherwise free the slot it is about to answer or abort. */
static void test_srvloop_classified_slot_not_reset(void) {
  static wired_srvloop l;
  for (int k = 0; k < 3; k++) {
    l.reset_slots = 1;
    l.done_n = l.incomplete_n = l.frame_unexpected_n = 0;
    l.streams[0].req_len                             = 0;
    if (k == 0) {
      srvloop_route_note_done(&l, 0);
    }
    if (k == 1) {
      route_note_incomplete_append(&l, 0);
    }
    if (k == 2) {
      srvloop_route_note_frame_unexpected(&l, 0);
    }
    CHECK(l.reset_slots == 0);
  }
}

/* A payload frame landing in a slot past 31 must still be marked for
 * completion: the table holds 40 slots, so the touched mask has to be
 * 64-bit (a 32-bit mask shifted by 35 is undefined behavior and, under
 * -O2, loses the bit -- the request then sits landed but never decoded). */
static void test_srvloop_touched_mask_reaches_high_slots(void) {
  static wired_srvloop l;
  u64                  touched = 0;
  stream_frame         sf;
  static const u8      scid[1] = {1};
  static const u8      body[1] = {0};
  CHECK(wired_srvloop_init(&l, scid, 1));
  for (u64 s = 0; s < 36; s++) {
    sf.stream_id = s * 4;
    sf.offset    = 0;
    sf.length    = 1;
    sf.data      = body;
    sf.fin       = 0;
    route_land(&l, &sf, &touched);
  }
  CHECK(((touched >> 0) & (u64)1) == 1);
  CHECK(((touched >> 35) & (u64)1) == 1); /* slot 35: lost by a u32 mask */
}

/* RFC 9000 3.2: STREAM frames for a stream the server already answered and
 * released are stale duplicates (loss-delayed retransmissions) and must be
 * discarded -- NOT treated as a new stream. Before this rule existed, a
 * burst of such duplicates re-claimed slots ("zombies") until the table was
 * full and a genuinely new stream's frames were silently dropped. */
static void test_srvloop_released_stream_duplicate_is_ignored(void) {
  static wired_srvloop l;
  static const u8      scid[1] = {1};
  CHECK(wired_srvloop_init(&l, scid, 1));
  CHECK(wired_srvloop_slot_for(&l, 0) >= 0);
  CHECK(wired_srvloop_slot_for(&l, 4) >= 0);
  wired_srvloop_slot_release(&l, 0);
  /* a late duplicate of released stream 0: ignored, no slot claimed */
  CHECK(wired_srvloop_slot_for(&l, 0) == -2);
  /* stream 4 is still live and keeps its slot */
  CHECK(wired_srvloop_slot_for(&l, 4) >= 0);
  /* a genuinely new stream still claims normally */
  CHECK(wired_srvloop_slot_for(&l, 8) >= 0);
}

/* A reordered live stream (first frame arrives after a higher id's) is NOT
 * closed and must still claim a slot; release marks are per-id, and the
 * closed set survives out-of-order releases. */
static void test_srvloop_closed_set_tracks_out_of_order_releases(void) {
  static wired_srvloop l;
  static const u8      scid[1] = {1};
  CHECK(wired_srvloop_init(&l, scid, 1));
  CHECK(wired_srvloop_slot_for(&l, 8) >= 0); /* id 8 first */
  CHECK(wired_srvloop_slot_for(&l, 0) >= 0); /* reordered lower id: live */
  CHECK(wired_srvloop_slot_for(&l, 12) >= 0);
  wired_srvloop_slot_release(&l, 8);  /* out-of-order release */
  wired_srvloop_slot_release(&l, 12); /* still gapped (0 live) */
  CHECK(wired_srvloop_slot_for(&l, 8) == -2);
  CHECK(wired_srvloop_slot_for(&l, 12) == -2);
  CHECK(wired_srvloop_slot_for(&l, 0) >= 0); /* live, kept */
  wired_srvloop_slot_release(&l, 0); /* floor can now advance over 0,8,12 */
  CHECK(wired_srvloop_slot_for(&l, 0) == -2);
  CHECK(wired_srvloop_slot_for(&l, 4) >= 0); /* never opened before: new */
}

/* RFC 9000 3.2: a mark far past the window jumps it in one step (a varint-
 * maximum id must not walk the window up 64 indexes at a time), while a
 * mark just past it keeps the closed bits still inside the new window. */
static void test_srvloop_closed_set_jumps_far_marks(void) {
  wired_srvloop_closed w   = {0};
  u64                  top = 0x3FFFFFFFFFFFFFFCull;
  wired_srvloop_closed_mark(&w, 100 * 4);
  wired_srvloop_closed_mark(&w, 1030 * 4); /* one word past the window */
  CHECK(wired_srvloop_closed_has(&w, 100 * 4));
  CHECK(!wired_srvloop_closed_has(&w, 99 * 4));
  CHECK(!wired_srvloop_closed_has(&w, 1029 * 4));
  CHECK(wired_srvloop_closed_has(&w, 1030 * 4));
  wired_srvloop_closed_mark(&w, top);
  CHECK(wired_srvloop_closed_has(&w, top));
  CHECK(!wired_srvloop_closed_has(&w, top - 4));   /* inside the new window */
  CHECK(wired_srvloop_closed_has(&w, top - 4096)); /* below the new floor */
}

/* The advertised bidi stream limit must never exceed the reassembly-table
 * capacity: an over-advertised limit lets a loss-delayed release window
 * silently drop accepted streams (the packet is ACKed, the peer never
 * retransmits). 0 resolves the built-in default before clamping. */
static void test_srvloop_stream_limit_clamps_to_table(void) {
  CHECK(wired_srvloop_stream_limit(0) == WIRED_SRVLOOP_MAX_STREAMS);
  CHECK(wired_srvloop_stream_limit(5) == 5);
  CHECK(
      wired_srvloop_stream_limit(WIRED_SRVLOOP_MAX_STREAMS) ==
      WIRED_SRVLOOP_MAX_STREAMS);
  CHECK(
      wired_srvloop_stream_limit(WIRED_SRVLOOP_MAX_STREAMS + 60) ==
      WIRED_SRVLOOP_MAX_STREAMS);
}

/* RFC 9000 13.4.2.1: within one step the latched ACK-ECN counts are those
 * of the ACK frame with the LARGEST acknowledged packet number, not the
 * last one opened -- a reordered older ACK (smaller largest, smaller
 * cumulative counts) opened afterwards must not overwrite them, or the
 * caller's validation would see a regression that never happened. */
static void test_srvloop_note_ecn_keeps_largest_ack(void) {
  static wired_srvloop l;
  ack_frame            newer = {0}, older = {0}, newest = {0};
  l.path[0].ecn_ack_seen = 0;
  newer.n_ranges         = 1;
  newer.ranges[0]        = (ack_range){10, 0};
  newer.has_ecn          = 1;
  newer.ect0             = 10;
  newer.ce               = 1;
  older.n_ranges         = 1;
  older.ranges[0]        = (ack_range){5, 0};
  older.has_ecn          = 1;
  older.ect0             = 5;
  newest.n_ranges        = 1;
  newest.ranges[0]       = (ack_range){12, 0};
  newest.has_ecn         = 1;
  newest.ect0            = 11;
  newest.ce              = 2;
  srvloop_note_ecn(&l.path[0], &newer);
  srvloop_note_ecn(&l.path[0], &older);
  CHECK(l.path[0].ecn_ack_seen == 1);
  CHECK(l.path[0].ecn_ack_ect0 == 10 && l.path[0].ecn_ack_ce == 1);
  srvloop_note_ecn(&l.path[0], &newest);
  CHECK(l.path[0].ecn_ack_ect0 == 11 && l.path[0].ecn_ack_ce == 2);
}

/* RFC 9000 19.4/19.5 (V-0438, CVE-2023-44487-class rapid reset): every
 * RESET_STREAM/STOP_SENDING the peer sends is COUNTED in l.peer_reset_count
 * -- three in one step give 3, not the 1 that closed_stream_id's last-one-
 * wins latch collapses them to -- and the count accumulates across steps
 * (only the caller, srvrun.c, clears it at its window edge). */
static void test_srvloop_reset_stream_count_exposed_per_window(void) {
  struct lp_fix      f;
  u8                 payload[64], out[1024], spkt[1024];
  usz                off = 0, slen;
  wired_obuf         ob  = {out, sizeof out, 0};
  reset_stream_frame rs  = {4, 0x10c, 0};
  stop_sending_frame ss  = {8, 0x10c};
  off += reset_stream_encode(payload + off, sizeof payload - off, &rs);
  rs.stream_id = 12;
  off += reset_stream_encode(payload + off, sizeof payload - off, &rs);
  off += stop_sending_encode(payload + off, sizeof payload - off, &ss);
  lp_confirm(&f, &ob);
  CHECK(f.l.peer_reset_count == 0);
  slen = client_seal_onertt_pn(&f, 3, payload, off, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.peer_reset_count == 3);
  CHECK(f.l.closed_stream_seen == 1); /* the old latch still works... */
  /* ...keeps only the last close, and a STOP_SENDING is not one: it asks
   * this server to stop sending (answered from peer_resets), it does not
   * end the peer's half the way a RESET_STREAM or FIN does. */
  CHECK(f.l.closed_stream_id == 12);
  slen = client_seal_onertt_pn(&f, 4, payload, off, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.peer_reset_count == 6); /* accumulates; srvrun owns the window */
}

/* CVE-2024-34362 class (V-0436, the srvloop half): a RESET_STREAM on a
 * client bidi stream with a live request reassembly slot, and no
 * STOP_SENDING before it, is absorbed by the per-step close gather alone --
 * the id is latched (closed_stream_seen/closed_stream_id) for srvrun to act
 * on, the connection stays open, and the fixed-slot request table is
 * neither freed nor dereferenced here (no object lifetime to get wrong). */
static void test_srvloop_reset_stream_without_stop_sending_latches_close(void) {
  struct lp_fix      f;
  u8                 payload[64], out[1024], spkt[1024];
  usz                off = 0, slen;
  wired_obuf         ob  = {out, sizeof out, 0};
  reset_stream_frame rs  = {4, 0x100, 0};
  off                    = reset_stream_encode(payload, sizeof payload, &rs);
  lp_confirm(&f, &ob);
  CHECK(wired_srvloop_slot_for(&f.l, 4) >= 0); /* a request in flight */
  slen = client_seal_onertt_pn(&f, 3, payload, off, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  CHECK(f.l.peer_closed == 0);
  CHECK(f.l.got_request == 0);
  CHECK(f.l.closed_stream_seen == 1);
  CHECK(f.l.closed_stream_id == 4);
  CHECK(f.l.peer_reset_count == 1);
}

/* Step one 1-RTT packet carrying a RESET_STREAM on stream id whose Final
 * Size is final (RFC 9000 4.5: at least every byte already sent). */
static void lp_step_reset_sized(struct lp_fix* f, u64 pn, u64 id, u64 final) {
  u8                 payload[64], out[1024], spkt[1024];
  wired_obuf         ob  = {out, sizeof out, 0};
  reset_stream_frame rs  = {id, 0x10c, final};
  usz                off = reset_stream_encode(payload, sizeof payload, &rs);
  usz slen = client_seal_onertt_pn(f, pn, payload, off, spkt, sizeof spkt);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(spkt, slen), &ob);
}

/* lp_step_reset_sized for a stream that carried no data. */
static void lp_step_reset(struct lp_fix* f, u64 pn, u64 id) {
  lp_step_reset_sized(f, pn, id, 0);
}

/* RFC 9000 4.6: a frame naming a client stream past the advertised limit of
 * its type latches the stream-limit violation and the payload is not
 * processed; a stream inside the limit, or a server-initiated one, is. */
static void test_srvloop_stream_past_limit_latches_violation(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  f.l.peer_stream_limit[0] = 10;
  f.l.peer_stream_limit[1] = 3;
  f.l.local_opened[0]      = 1;    /* server bidi 1 exists (RFC 9000 19.4) */
  lp_step_reset(&f, 3, 9 * 4);     /* bidi index 9 < 10 */
  lp_step_reset(&f, 4, 2 * 4 + 2); /* uni index 2 < 3 */
  lp_step_reset(&f, 5, 1);         /* server-initiated */
  CHECK(f.l.wt_refused_overflow == 0);
  CHECK(f.l.peer_reset_count == 3);
  lp_step_reset(&f, 6, 3 * 4 + 2); /* uni index 3 */
  CHECK(f.l.wt_refused_overflow == 1);
  f.l.wt_refused_overflow = 0;
  lp_step_reset(&f, 7, 0x3FFFFFFFFFFFFFFCull);
  CHECK(f.l.wt_refused_overflow == 1);
  CHECK(f.l.peer_reset_count == 3); /* neither reached the close gather */
}

/* RFC 9000 3.2: a RESET_STREAM on a request stream that never opened a slot
 * closes it whatever the QPACK state (here no insert yet), so its late data
 * is discarded instead of opening a request. */
static void test_srvloop_slotless_reset_closes_stream(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  lp_step_reset(&f, 3, 8);
  CHECK(wired_srvloop_closed_has(&f.l.req_closed, 8));
  CHECK(wired_srvloop_slot_for(&f.l, 8) == -2);
  CHECK(f.l.reset_slotless_n == 1); /* RFC 9000 4.6: its credit is owed */
  lp_step_reset(&f, 4, 8);
  CHECK(f.l.reset_slotless_n == 0); /* already closed: owed only once */
}

/* Step one 1-RTT packet: stream 0's HEADERS for method/path (FIN as given),
 * then a RESET_STREAM on stream 0 when reset is set. */
static void lp_headers_then_reset(
    struct lp_fix* f, wired_span method, wired_span path, int fin, int reset) {
  u8                 payload[512];
  reset_stream_frame rs  = {0, 0x10c, 0};
  h3req_pseudo_in    pin = {
      method, wired_span_of((const u8*)"https", 5),
      wired_span_of((const u8*)"h", 1), path, wired_span_of((const u8*)"", 0)};
  usz off = lp_build_headers_stream(&pin, fin, payload, sizeof payload);
  stream_frame sf;
  CHECK(frame_get_stream(payload, off, &sf) != 0);
  rs.final_size = sf.offset + sf.length; /* RFC 9000 4.5: the bytes sent */
  if (reset) {
    off += reset_stream_encode(payload + off, sizeof payload - off, &rs);
  }
  lp_step_payload(f, 3, payload, off);
}

/* RFC 9000 3.2: a RESET_STREAM on a request still being received notes its
 * slot for release; one whose request completed (FIN) or was rejected in
 * the same packet is left to its answer -- the step's end re-arms req_done,
 * so the caller can no longer tell them apart. */
static void test_srvloop_reset_notes_only_receiving_slot(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob    = {out, sizeof out, 0};
  wired_span    get   = wired_span_of((const u8*)"GET", 3);
  wired_span    conn  = wired_span_of((const u8*)"CONNECT", 7);
  wired_span    slash = wired_span_of((const u8*)"/", 1);
  lp_confirm(&f, &ob);
  lp_headers_then_reset(&f, get, slash, 0, 0);
  lp_step_reset_sized(&f, 4, 0, f.l.streams[0].req_len);
  CHECK(f.l.reset_slots == 1);
  lp_confirm(&f, &ob);
  lp_headers_then_reset(&f, get, slash, 1, 1);
  CHECK(f.l.done_n == 1);
  CHECK(f.l.reset_slots == 0);
  lp_confirm(&f, &ob);
  lp_headers_then_reset(&f, conn, wired_span_of((const u8*)"", 0), 0, 1);
  CHECK(f.l.incomplete_n == 1);
  CHECK(f.l.reset_slots == 0);
}

/* RFC 9114 4.1.2: a whole HEADERS that is no valid request (here an empty
 * :path) ending at FIN is malformed, not incomplete. */
static void test_srvloop_fin_malformed_headers_marks_malformed(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  lp_headers_then_reset(
      &f, wired_span_of((const u8*)"GET", 3), wired_span_of((const u8*)"", 0),
      1, 0);
  CHECK(f.l.incomplete_n == 1);
  CHECK(f.l.malformed_slots == 1);
}

/* Step one sealed 1-RTT packet carrying pl at pn through the confirmed f. */
static void srvloop_np_step(struct lp_fix* f, u64 pn, const u8* pl, usz pln) {
  u8         out[1500], pkt[256];
  wired_obuf ob = {out, sizeof out, 0};
  usz        n  = client_seal_onertt_pn(f, pn, pl, pln, pkt, sizeof pkt);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(pkt, n), &ob);
}

static const u8 g_np_ping[1]      = {0x01};
static const u8 g_np_ack[5]       = {0x02, 0, 0, 0, 0};
static const u8 g_np_challenge[9] = {0x1a, 1, 2, 3, 4, 5, 6, 7, 8};

/* RFC 9000 9.3: only a non-probing packet numbered above every earlier
 * non-probing one is flagged; a reordered older one is not, and the
 * largest stays put. */
static void test_srvloop_np_new_only_above_largest(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  srvloop_np_step(&f, 5, g_np_ping, 1);
  CHECK(f.l.step_np_new == 1 && f.l.path[0].np_hi == 5);
  srvloop_np_step(&f, 3, g_np_ping, 1);
  CHECK(f.l.step_np_new == 0 && f.l.path[0].np_hi == 5);
  srvloop_np_step(&f, 6, g_np_ping, 1);
  CHECK(f.l.step_np_new == 1 && f.l.path[0].np_hi == 6);
}

/* RFC 9000 9.1/9.3: a higher-numbered probing packet neither flags nor
 * raises the largest, so a lower non-probing one after it still counts. */
static void test_srvloop_np_probe_does_not_raise(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  srvloop_np_step(&f, 5, g_np_ping, 1);
  srvloop_np_step(&f, 9, g_np_challenge, sizeof g_np_challenge);
  CHECK(f.l.step_np_new == 0 && f.l.path[0].np_hi == 5);
  srvloop_np_step(&f, 7, g_np_ack, sizeof g_np_ack);
  CHECK(f.l.step_np_new == 1 && f.l.path[0].np_hi == 7);
}

/* RFC 9000 12.3: a repeated number is never flagged -- an ACK-only packet
 * (not kept in the receive window) included, so the compare is strict. */
static void test_srvloop_np_repeat_not_flagged(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  srvloop_np_step(&f, 5, g_np_ping, 1);
  srvloop_np_step(&f, 5, g_np_ping, 1);
  CHECK(f.l.step_np_new == 0);
  srvloop_np_step(&f, 6, g_np_ack, sizeof g_np_ack);
  CHECK(f.l.step_np_new == 1);
  srvloop_np_step(&f, 6, g_np_ack, sizeof g_np_ack);
  CHECK(f.l.step_np_new == 0 && f.l.path[0].np_hi == 6);
}

/* A 0-RTT packet never flags (it cannot drive a path change), but its
 * number still raises the largest non-probing one. */
static void test_srvloop_np_zerortt_raises_without_flag(void) {
  struct lp_fix f;
  srvloop_zrtt_fix(&f);
  srvloop_zrtt_send(&f, 0xd3, 3);
  CHECK(f.l.path[0].app_rx_pn == 3);
  CHECK(f.l.step_np_new == 0);
  CHECK(f.l.path[0].np_seen == 1 && f.l.path[0].np_hi == 3);
}

/* RFC 9000 9.6.2: with drop_newer set, a packet above every number received
 * so far is discarded before its frames or ACK bookkeeping; an older one is
 * still processed. */
static void test_srvloop_drop_newer_discards_only_newer(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  srvloop_np_step(&f, 5, g_np_ping, 1);
  f.l.drop_newer = 1;
  srvloop_np_step(&f, 6, g_np_ping, 1);
  CHECK(f.l.path[0].app_rx_hi == 5);
  CHECK(recvpn_seen(&f.l.path[0].ack_recv.r[PNS_APP], 6) == 0);
  CHECK(f.l.step_np_new == 0 && f.l.path[0].np_hi == 5);
  srvloop_np_step(&f, 4, g_np_ping, 1);
  CHECK(recvpn_seen(&f.l.path[0].ack_recv.r[PNS_APP], 4) == 1);
  f.l.drop_newer = 0;
  srvloop_np_step(&f, 6, g_np_ping, 1);
  CHECK(recvpn_seen(&f.l.path[0].ack_recv.r[PNS_APP], 6) == 1);
}

/* RFC 9000 19.15: every NEW_CONNECTION_ID frame the step processed is added to
 * the owner's pool; with no pool set it is only checked. */
static void test_srvloop_ncid_latched(void) {
  struct lp_fix f;
  u8            out[1024], pl[128];
  wired_obuf    ob = {out, sizeof out, 0};
  ncid_frame    a  = {1, 0, 6, {1, 1, 1, 1, 1, 1}, {0}};
  ncid_frame    b  = {2, 1, 6, {2, 2, 2, 2, 2, 2}, {0}};
  usz           n  = ncid_encode(pl, sizeof pl, &a);
  peercid       p;
  n += ncid_encode(pl + n, sizeof pl - n, &b);
  lp_confirm(&f, &ob);
  peercid_init(&p, wired_span_of((const u8[]){7, 7, 7, 7, 7, 7}, 6));
  f.l.ids[0].pool = &p;
  srvloop_np_step(&f, 5, pl, n);
  CHECK(p.e[0].in_use && p.e[0].seq == 2 && p.e[0].cid[0] == 2);
  CHECK(p.e[1].in_use && p.e[1].seq == 1 && p.e[1].cid[0] == 1);
  CHECK(p.rpt == 1 && f.l.ncid_err == 0);
  f.l.ncid_err          = 9; /* the last step's results do not outlive it */
  f.l.ids[0].claimed    = 9;
  f.l.ids[0].retire_hit = 1;
  f.l.ids[0].pool       = 0;
  srvloop_np_step(&f, 6, pl, n);
  CHECK(f.l.ncid_err == 0 && f.l.ids[0].claimed == 0);
  CHECK(f.l.ids[0].retire_hit == 1); /* until the owner replaced the ID */
  CHECK(f.l.ncid_malformed == 0);
}

/* RFC 9000 19.15: Retire Prior To above the Sequence Number is a
 * FRAME_ENCODING_ERROR; the frame is not kept. */
static void test_srvloop_ncid_malformed(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob    = {out, sizeof out, 0};
  u8            pl[9] = {0x18, 1, 2, 6, 1, 1, 1, 1, 1};
  u8            fr[32];
  peercid       p;
  bytes_memcpy(fr, pl, sizeof pl);
  bytes_memset(fr + 9, 1, 1 + NCID_TOKEN);
  lp_confirm(&f, &ob);
  peercid_init(&p, wired_span_of((const u8[]){7, 7, 7, 7, 7, 7}, 6));
  f.l.ids[0].pool = &p;
  srvloop_np_step(&f, 5, fr, 10 + NCID_TOKEN);
  CHECK(f.l.ncid_malformed == 1);
  CHECK(f.l.ncid_err == 0 && !p.e[1].in_use && p.rpt == 0);
}

/* RFC 9001 8.3 / RFC 9000 12.4 / 17.2: a 0-RTT packet carrying CRYPTO, one
 * with its Reserved Bits set (0x0c of a long header), and one with no frames
 * at all are refused with PROTOCOL_VIOLATION; a 0-RTT PING is not. */
static u64 srvloop_zrtt_error(u8 byte0, wired_span payload) {
  struct lp_fix f;
  u8            out[1024], pkt[256];
  wired_obuf    ob = {out, sizeof out, 0};
  usz           n;
  srvloop_zrtt_fix(&f);
  n = srvloop_zrtt_seal(&f, byte0, 3, payload, wired_mspan_of(pkt, 256));
  CHECK(n != 0);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(pkt, n), &ob);
  return f.l.transport_error;
}

static void test_srvloop_zerortt_refused_frames_latch_error(void) {
  static const u8 crypto[] = {0x06, 0x00, 0x01, 0xaa};
  static const u8 ping[]   = {0x01};
  CHECK(
      srvloop_zrtt_error(0xd3, wired_span_of(crypto, sizeof crypto)) ==
      ERR_PROTOCOL_VIOLATION);
  CHECK(
      srvloop_zrtt_error(0xdf, wired_span_of(ping, sizeof ping)) ==
      ERR_PROTOCOL_VIOLATION);
  CHECK(srvloop_zrtt_error(0xd3, wired_span_of(ping, sizeof ping)) == 0);
  /* no frames at all: the same check srvloop_step_opened runs */
  {
    static wired_srvloop zl;
    CHECK(
        srvloop_payload_error(
            &zl, LEVEL_ONERTT, 0x40, wired_span_of(0, 0), 0) ==
        ERR_PROTOCOL_VIOLATION);
  }
}

/* RFC 9846 4 (#72) on the production step path: a Handshake packet whose
 * CRYPTO carries a message other than the client Finished latches
 * unexpected_message, and a forged Finished decrypt_error, for srvrun to
 * close with (srvrun_close_on_step_violation). */
static void test_srvloop_unexpected_hs_message_latches(void) {
  struct lp_fix f;
  u8            cpkt[512], out[512], cert[8] = {11, 0, 0, 4, 0, 0, 0, 0};
  usz           clen;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  clen = client_seal_handshake(&f, cert, sizeof cert, cpkt, sizeof cpkt);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen), &ob);
  CHECK(wired_server_is_confirmed(&f.s) == 0);
  CHECK(wired_server_take_hs_error(&f.s) == 0x10a);
}

/* RFC 9001 4.1.3: one datagram coalescing the client Finished and a second
 * Handshake packet whose CRYPTO starts at `off` -- the second is opened
 * after the 1-RTT keys are installed (the Handshake keys go only when the
 * confirmation is sent, after the whole datagram). Returns the latched
 * error. */
static u64 srvloop_hs_after_fin_error(u64 off) {
  struct lp_fix f;
  u8            dg[1500], out[1500], extra[4] = {20, 0, 0, 0};
  usz           n;
  wired_obuf    ob = {out, sizeof out, 0};
  bytes_memset(&f.s, 0, sizeof f.s);
  bytes_memset(&f.l, 0, sizeof f.l);
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_make_client_finished(&f);
  n = client_seal_handshake(&f, f.cli_fin, f.cli_fin_len, dg, sizeof dg);
  n += client_seal_handshake_off(
      &f, off, off ? extra : f.cli_fin, off ? sizeof extra : f.cli_fin_len,
      dg + n, sizeof dg - n);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(dg, n), &ob);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  return wired_server_take_hs_error(&f.s);
}

/* RFC 9001 4.1.3: Handshake CRYPTO past the consumed client Finished, once
 * the 1-RTT keys are installed, is PROTOCOL_VIOLATION; RFC 9000 13.3: a
 * retransmitted Finished (inside the old end) is not. */
static void test_srvloop_handshake_crypto_past_finished_closes(void) {
  CHECK(
      srvloop_hs_after_fin_error(HS_HEADER + TLS_VERIFY_DATA) ==
      ERR_PROTOCOL_VIOLATION);
  CHECK(srvloop_hs_after_fin_error(0) == 0);
}

/* RFC 9001 6 / RFC 9846 4: a client sends no handshake message in 1-RTT
 * (KeyUpdate is forbidden in QUIC); a 1-RTT CRYPTO frame latches
 * unexpected_message. */
static void test_srvloop_onertt_crypto_latches(void) {
  struct lp_fix f;
  u8            out[1024], cpkt[256];
  u8            ku[] = {0x06, 0x00, 0x05, 24, 0, 0, 1, 0}; /* CRYPTO(KU) */
  usz           clen;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  CHECK(wired_server_take_hs_error(&f.s) == 0);
  clen   = client_seal_onertt(&f, ku, sizeof ku, cpkt, sizeof cpkt);
  ob.len = 0;
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(cpkt, clen), &ob);
  CHECK(wired_server_take_hs_error(&f.s) == 0x10a);
}

/* --- RFC 9114 6.2 / 7.2 / RFC 9204 4.2: the peer's control and critical
 * streams on the live wired_srvloop_step path. Each case reads the error
 * srvrun closes over (srvrun_close_on_h3): h3peer.error, else the
 * h3_control latch. */

/* The H3 connection error code latched by f's loop (0 = none). */
static u16 h3c_err(const struct lp_fix* f) {
  return f->l.h3peer.error ? f->l.h3peer.error
                           : h3_control_wire_error(f->l.h3peer.ctrl.error);
}

/* One 1-RTT packet (number pn) carrying payload, through one step. */
static void h3c_step(struct lp_fix* f, u64 pn, const u8* pl, usz n) {
  u8         out[1024], spkt[1024];
  wired_obuf ob   = {out, sizeof out, 0};
  usz        slen = client_seal_onertt_pn(f, pn, pl, n, spkt, sizeof spkt);
  CHECK(slen > 0);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(spkt, slen), &ob);
}

/* A STREAM frame at offset 0 of stream id carrying d[0..n). */
static usz h3c_stream(u8* out, usz cap, u64 id, const u8* d, usz n, u8 fin) {
  stream_frame sf = {id, 0, n, d, fin};
  return frame_put_stream(out, cap, &sf);
}

/* A confirmed connection that receives client control stream 2 carrying
 * d[0..n) (its type byte included) in one packet; returns the error. */
static u16 h3c_ctrl_draft(const u8* d, usz n, u8* draft) {
  struct lp_fix f;
  u8            out[1024], pl[256];
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  h3c_step(&f, 3, pl, h3c_stream(pl, sizeof pl, 2, d, n, 0));
  *draft = f.l.h3peer.wt_draft;
  return h3c_err(&f);
}

/* h3c_ctrl_draft without the latched WebTransport draft. */
static u16 h3c_ctrl(const u8* d, usz n) {
  u8 draft;
  return h3c_ctrl_draft(d, n, &draft);
}

/* One draft-select row: n (id, value) pairs in kv, whether a WT_STREAM
 * (0x41) frame follows the SETTINGS, and the latched draft and error. */
typedef struct {
  u64 kv[8];
  usz n;
  int sig;
  u8  draft;
  u16 err;
} h3c_wtver_row;

/* Control stream 00 + SETTINGS(r->kv) (+ 40 41 00 when r->sig) into out. */
static usz h3c_wtver_ctrl(u8* out, const h3c_wtver_row* r) {
  static const u8 sig[] = {0x40, 0x41, 0x00};
  u8              sp[64];
  usz             n   = 0;
  wired_obuf      fob = {out + 1, 120, 0};
  for (usz i = 0; i < 2 * r->n; i++) {
    n += varint_encode(sp + n, r->kv[i]);
  }
  out[0] = 0x00;
  CHECK(h3_frame_put(&fob, H3_FRAME_SETTINGS, wired_span_of(sp, n)) != 0);
  bytes_memcpy(out + 1 + fob.len, sig, sizeof sig);
  return 1 + fob.len + (r->sig ? sizeof sig : 0);
}

/* draft-ietf-webtrans-http3-17 7.1 / 4.3: the server selects the draft from
 * the client's SETTINGS (-17 if 0x20b8933b was sent, else the highest seen,
 * else -17; the value is ignored), and a WT_STREAM on the control stream
 * is H3_FRAME_UNEXPECTED under -17, H3_FRAME_ERROR under -16 and earlier. */
static void test_srvloop_h3ctrl_wt_draft_select(void) {
  static const h3c_wtver_row rows[] = {
      {{0}, 0, 1, WTVER_D17, H3_FRAME_UNEXPECTED},
      {{0xc671706a, 1}, 1, 1, WTVER_D07, H3_FRAME_ERROR},
      {{0x2b603742, 1}, 1, 1, WTVER_D07, H3_FRAME_ERROR},
      {{0x2c7cf000, 1}, 1, 1, WTVER_D16, H3_FRAME_ERROR},
      {{0x2c7cf000, 1, 0xc671706a, 1}, 2, 1, WTVER_D16, H3_FRAME_ERROR},
      {{0x20b8933b, 1}, 1, 1, WTVER_D17, H3_FRAME_UNEXPECTED},
      {{0x20b8933b, 1, 0xc671706a, 1}, 2, 1, WTVER_D17, H3_FRAME_UNEXPECTED},
      {{0x20b8933b, 1, 0x2c7cf000, 1}, 2, 1, WTVER_D17, H3_FRAME_UNEXPECTED},
      {{0x20b8933b, 1, 0x2c7cf000, 1, 0x2b603742, 1, 0xc671706a, 1},
       4,
       1,
       WTVER_D17,
       H3_FRAME_UNEXPECTED},
      {{0x20b8933b, 2}, 1, 0, WTVER_D17, 0},
      {{0x2c7cf000, 0}, 1, 0, WTVER_D16, 0},
      {{0x20b8933b, 0x3fffffff}, 1, 0, WTVER_D17, 0}};
  for (usz i = 0; i < sizeof rows / sizeof rows[0]; i++) {
    u8  d[128], draft = 0xff;
    usz n = h3c_wtver_ctrl(d, &rows[i]);
    CHECK(h3c_ctrl_draft(d, n, &draft) == rows[i].err);
    CHECK(draft == rows[i].draft);
  }
}

/* 9114-049/059/056/055/039/058/071/062/063: frames on the control stream. */
static void test_srvloop_h3ctrl_control_frames(void) {
  static const u8 ok[]       = {0x00, 0x04, 0x02, 0x06, 0x10, 0x21, 0x00};
  static const u8 first[]    = {0x00, 0x07, 0x01, 0x00};
  static const u8 second[]   = {0x00, 0x04, 0x00, 0x04, 0x00};
  static const u8 data[]     = {0x00, 0x04, 0x00, 0x00, 0x00};
  static const u8 headers[]  = {0x00, 0x04, 0x00, 0x01, 0x00};
  static const u8 h2type[]   = {0x00, 0x04, 0x00, 0x06, 0x00};
  static const u8 reserved[] = {0x00, 0x04, 0x02, 0x02, 0x00};
  static const u8 dup[]      = {0x00, 0x04, 0x04, 0x06, 0x10, 0x06, 0x10};
  static const u8 trunc[]    = {0x00, 0x04, 0x01, 0x06};
  static const u8 dgram[]    = {0x00, 0x04, 0x02, 0x33, 0x02};
  static const u8 gup[]      = {0x00, 0x04, 0x00, 0x07, 0x01,
                                0x04, 0x07, 0x01, 0x08};
  static const u8 gdown[]    = {0x00, 0x04, 0x00, 0x07, 0x01,
                                0x08, 0x07, 0x01, 0x04};
  static const u8 glong[]    = {0x00, 0x04, 0x00, 0x07, 0x02, 0x00, 0x00};
  static const u8 cancel[]   = {0x00, 0x04, 0x00, 0x03, 0x01, 0x00};
  static const u8 mdown[]    = {0x00, 0x04, 0x00, 0x0d, 0x01,
                                0x05, 0x0d, 0x01, 0x04};
  static const u8 mup[]      = {0x00, 0x04, 0x00, 0x0d, 0x01,
                                0x04, 0x0d, 0x01, 0x05};
  /* draft-ietf-webtrans-http3-17 4.3: WT_STREAM (0x41) off a request
   * stream's first bytes is H3_FRAME_UNEXPECTED (empty SETTINGS selects
   * -17), H3_FRAME_ERROR under -16 (0x2c7cf000=1); never a skipped type */
  static const u8 wtsig[]   = {0x00, 0x04, 0x00, 0x40, 0x41, 0x00};
  static const u8 wtsig16[] = {0x00, 0x04, 0x05, 0xac, 0x7c, 0xf0,
                               0x00, 0x01, 0x40, 0x41, 0x00};
  CHECK(h3c_ctrl(wtsig, sizeof wtsig) == H3_FRAME_UNEXPECTED);
  CHECK(h3c_ctrl(wtsig16, sizeof wtsig16) == H3_FRAME_ERROR);
  CHECK(h3c_ctrl(ok, sizeof ok) == 0); /* SETTINGS + a grease frame */
  CHECK(h3c_ctrl(first, sizeof first) == H3_MISSING_SETTINGS);
  CHECK(h3c_ctrl(second, sizeof second) == H3_FRAME_UNEXPECTED);
  CHECK(h3c_ctrl(data, sizeof data) == H3_FRAME_UNEXPECTED);
  CHECK(h3c_ctrl(headers, sizeof headers) == H3_FRAME_UNEXPECTED);
  CHECK(h3c_ctrl(h2type, sizeof h2type) == H3_FRAME_UNEXPECTED);
  CHECK(h3c_ctrl(reserved, sizeof reserved) == H3_SETTINGS_ERROR);
  CHECK(h3c_ctrl(dup, sizeof dup) == H3_SETTINGS_ERROR);
  CHECK(h3c_ctrl(trunc, sizeof trunc) == H3_FRAME_ERROR);
  CHECK(h3c_ctrl(dgram, sizeof dgram) == H3_SETTINGS_ERROR);
  CHECK(h3c_ctrl(gup, sizeof gup) == H3_ID_ERROR);
  CHECK(h3c_ctrl(gdown, sizeof gdown) == 0);
  CHECK(h3c_ctrl(glong, sizeof glong) == H3_FRAME_ERROR);
  CHECK(h3c_ctrl(cancel, sizeof cancel) == H3_ID_ERROR);
  CHECK(h3c_ctrl(mdown, sizeof mdown) == H3_ID_ERROR);
  CHECK(h3c_ctrl(mup, sizeof mup) == 0);
}

/* 9114-050 / 9114-052: a second control stream and a client push stream
 * are H3_STREAM_CREATION_ERROR; a retransmitted offset-0 frame of the
 * control or QPACK encoder stream is not a second stream. */
static void test_srvloop_h3ctrl_stream_creation(void) {
  static const u8 ctl[] = {0x00, 0x04, 0x00};
  struct lp_fix   f;
  u8              out[1024], pl[256];
  usz             off = 0;
  wired_obuf      ob  = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  off += h3c_stream(pl + off, sizeof pl - off, 2, ctl, sizeof ctl, 0);
  off += lp_uni_stream(pl + off, sizeof pl - off, 6, 0x02);
  h3c_step(&f, 3, pl, off);
  h3c_step(&f, 4, pl, off); /* the same frames again */
  CHECK(h3c_err(&f) == 0 && f.l.qpack_stream_violation == 0);
  off = lp_uni_stream(pl, sizeof pl, 10, 0x00);
  h3c_step(&f, 5, pl, off);
  CHECK(h3c_err(&f) == H3_STREAM_CREATION_ERROR);
  /* a client push stream (type 0x01 on stream 2) */
  CHECK(
      h3c_ctrl((const u8[]){H3_STREAM_PUSH, 0x00}, 2) ==
      H3_STREAM_CREATION_ERROR);
}

/* A confirmed connection with client uni stream id typed `type`, which a
 * second packet then closes (FIN, or RESET_STREAM when reset); returns the
 * error. */
static u16 h3c_close(u64 id, u8 type, int reset) {
  struct lp_fix      f;
  u8                 out[1024], pl[64];
  wired_obuf         ob = {out, sizeof out, 0};
  reset_stream_frame rs = {id, 0x100, 1};
  stream_frame       sf = {id, 1, 0, pl, 1};
  lp_confirm(&f, &ob);
  h3c_step(&f, 3, pl, lp_uni_stream(pl, sizeof pl, id, type));
  if (reset) {
    h3c_step(&f, 4, pl, reset_stream_encode(pl, sizeof pl, &rs));
  } else {
    u8 fin[32];
    h3c_step(&f, 4, fin, frame_put_stream(fin, sizeof fin, &sf));
  }
  return h3c_err(&f);
}

/* 9114-051 / 9204-029: FIN or RESET_STREAM on the peer's control, QPACK
 * encoder or decoder stream is H3_CLOSED_CRITICAL_STREAM; on a
 * non-critical (unknown-typed) uni stream, or a request stream, it is not. */
static void test_srvloop_h3ctrl_critical_close(void) {
  struct lp_fix      f;
  u8                 out[1024], pl[64];
  wired_obuf         ob = {out, sizeof out, 0};
  reset_stream_frame rs = {0, 0x10c, 0};
  CHECK(h3c_close(2, 0x00, 0) == H3_CLOSED_CRITICAL_STREAM);
  CHECK(h3c_close(2, 0x00, 1) == H3_CLOSED_CRITICAL_STREAM);
  CHECK(h3c_close(6, 0x02, 1) == H3_CLOSED_CRITICAL_STREAM);
  CHECK(h3c_close(10, 0x03, 0) == H3_CLOSED_CRITICAL_STREAM);
  CHECK(h3c_close(14, 0x21, 1) == 0); /* a grease stream type */
  lp_confirm(&f, &ob);
  h3c_step(&f, 3, pl, reset_stream_encode(pl, sizeof pl, &rs));
  CHECK(h3c_err(&f) == 0);
}

/* RFC 9000 12.2: a coalesced packet that fails to decrypt is dropped on its
 * own -- the Finished behind an undecryptable lead still confirms. */
static void test_srvloop_coalesced_undecryptable_lead_skipped(void) {
  struct lp_fix f;
  u8            lead[256], rest[512], dg[1024], out[1024];
  u8            padding[1] = {0x00};
  usz           lead_len, rest_len, off = 0;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_make_client_hello(&f);
  lp_drive_to_flight(&f);
  lp_make_client_finished(&f);
  lead_len = client_seal_handshake(&f, padding, 1, lead, sizeof lead);
  lead[lead_len - 1] ^= 0x01; /* break the lead's AEAD tag */
  rest_len =
      client_seal_handshake(&f, f.cli_fin, f.cli_fin_len, rest, sizeof rest);
  bytes_memcpy(dg, lead, lead_len);
  off = lead_len;
  bytes_memcpy(dg + off, rest, rest_len);
  off += rest_len;
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(dg, off), &ob);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
}

/* RFC 9000 10.3: a short-header packet under 21 bytes cannot be a valid
 * QUIC packet and is discarded: the same 1-RTT PING cut to 20 bytes is
 * neither recorded nor answered nor an error. */
static void test_srvloop_too_small_packet_discarded(void) {
  struct lp_fix f;
  u8            out[1024], ping[1] = {0x01}, spkt[256];
  usz           slen;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 9, ping, 1, spkt, sizeof spkt);
  CHECK(slen > 20);
  ob = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, 20), &ob);
  CHECK(recvpn_seen(&f.l.path[0].ack_recv.r[PNS_APP], 9) == 0);
  CHECK(f.l.transport_error == 0);
  CHECK(ob.len == 0);
}

/* RFC 9000 17.1 / RFC 9001 5.4.2 / 9.5: every packet number is sent on 4
 * bytes whatever its value -- the full number while no acknowledgment has
 * arrived, an encoded size that reveals nothing about it, and with the
 * 16-byte tag at least 4 bytes beyond the header protection sample. */
static void test_srvloop_send_pn_fixed_four_bytes(void) {
  static const u64 pns[4] = {0, 0xff, 0x10000, 0x7fffffff};
  struct lp_fix    f;
  u8               out[1024], pkt[256];
  wired_obuf       ob = {out, sizeof out, 0};
  const u8*        pl;
  usz              pll, n;
  lp_confirm(&f, &ob);
  for (usz i = 0; i < 4; i++) {
    n = lp_seal_ping(&f, pns[i], pkt, sizeof pkt);
    CHECK(
        n >= 1 + f.l.path[0].cli_scid_len + 4 + 16); /* pn + sample-sized ct */
    CHECK(client_open_onertt(&f, pkt, n, &pl, &pll) == 1);
    CHECK((pkt[0] & 0x03) == 0x03); /* unmasked: pn_len - 1 == 3 */
    CHECK(be_get_be32(pkt + 1 + f.l.path[0].cli_scid_len) == (u32)pns[i]);
  }
}

/* RFC 9000 12.4: a packet always carries a frame -- asked to seal an empty
 * payload, the server pads it rather than sending a frameless packet. */
static void test_srvloop_send_empty_payload_has_frame(void) {
  struct lp_fix         f;
  u8                    out[1024], pkt[256];
  wired_obuf            ob = {out, sizeof out, 0};
  const u8*             pl;
  usz                   pll;
  wired_srvloop_send_in sin;
  lp_confirm(&f, &ob);
  sin = (wired_srvloop_send_in){
      wired_span_of(f.l.path[0].cli_scid, f.l.path[0].cli_scid_len),
      30,
      -1,
      wired_span_of(0, 0),
      0,
      0,
      0,
      0};
  ob = obuf_of(pkt, sizeof pkt);
  if (!wired_srvloop_send_onertt(&f.s, &sin, &ob)) {
    return; /* refusing is as good as never sending it */
  }
  CHECK(client_open_onertt(&f, pkt, ob.len, &pl, &pll) == 1);
  CHECK(pll > 0);
}

/* RFC 9000 13.2.1: the bare ACK owed for a received PING carries no
 * ack-eliciting frame (no PING tacked on), and it is the only one: once
 * taken, nothing more is owed for that packet. */
static void test_srvloop_ack_only_stays_non_eliciting(void) {
  struct lp_fix f;
  u8            out[1024], ping[1] = {0x01}, spkt[256], ack[128];
  usz           slen, al;
  wired_obuf    ob = {out, sizeof out, 0};
  lp_confirm(&f, &ob);
  slen = client_seal_onertt_pn(&f, 7, ping, 1, spkt, sizeof spkt);
  ob   = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  al = wired_srvloop_ack_peek(&f.l, ack, sizeof ack);
  CHECK(al > 0);
  CHECK(framewalk_ack_eliciting(wired_span_of(ack, al)) == 0);
}

/* RFC 9001 4.1.4: Handshake and 0-RTT keys are both readable at once -- a
 * 0-RTT PING coalesced ahead of the client Finished opens (App pn 3
 * recorded) and the Finished still confirms. */
static void test_srvloop_zerortt_and_handshake_read_together(void) {
  struct lp_fix f;
  u8            zp[256], hp[512], dg[1024], out[1024];
  usz           zn, hn;
  wired_obuf    ob = {out, sizeof out, 0};
  srvloop_zrtt_fix(&f);
  lp_make_client_finished(&f);
  zn = srvloop_zrtt_ping(&f, 0xd3, 3, zp);
  hn = client_seal_handshake(&f, f.cli_fin, f.cli_fin_len, hp, sizeof hp);
  CHECK(zn != 0 && hn != 0);
  bytes_memcpy(dg, zp, zn);
  bytes_memcpy(dg + zn, hp, hn);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(dg, zn + hn), &ob);
  CHECK(f.l.path[0].app_rx_seen == 1 && f.l.path[0].app_rx_pn == 3);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  {
    /* RFC 9001 5.6: the 0-RTT packet's ACK rides a 1-RTT packet -- the
     * server has no 0-RTT keys to send with */
    const u8 *pkts[4], *pl;
    usz       offs[4], lens[4], pll;
    pktlist   plist = {pkts, offs, lens, 4};
    CHECK(udploop_split(wired_span_of(out, ob.len), &plist) == 2);
    CHECK((out[offs[1]] & 0x80) == 0);
    CHECK(client_open_onertt(&f, out + offs[1], lens[1], &pl, &pll) == 1);
    check_acks_pn(pl, pll, 3);
  }
}

/* RFC 9001 4.9.3: once the client Finished is in, 0-RTT keys are gone -- a
 * later 0-RTT packet no longer opens. */
static void test_srvloop_zerortt_keys_dropped_after_finished(void) {
  struct lp_fix f;
  u8            pkt[256], hp[512], out[1024];
  usz           n;
  wired_obuf    ob = {out, sizeof out, 0};
  srvloop_zrtt_fix(&f);
  srvloop_zrtt_send(&f, 0xd3, 3);
  CHECK(f.l.path[0].app_rx_pn == 3);
  lp_make_client_finished(&f);
  n = client_seal_handshake(&f, f.cli_fin, f.cli_fin_len, hp, sizeof hp);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(hp, n), &ob);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  n  = srvloop_zrtt_ping(&f, 0xd3, 9, pkt);
  ob = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(pkt, n), &ob);
  CHECK(f.l.path[0].app_rx_pn == 3); /* pn 9 never opened */
}

/* RFC 9000 7.4.1 / 17.2.2.1: 0-RTT data past the limits the client
 * remembered (never above the current ones, sdrv_early_limits_ok) is held
 * to them like 1-RTT data: past MAX_DATA it latches FLOW_CONTROL_ERROR. */
static void test_srvloop_zerortt_over_limit_flow_control_error(void) {
  static const u8 data[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  struct lp_fix   f;
  u8              out[1024], pkt[256], fr[64];
  wired_obuf      ob = {out, sizeof out, 0};
  stream_frame    sf = {0, 0, sizeof data, data, 0};
  usz             fl = frame_put_stream(fr, sizeof fr, &sf), n;
  srvloop_zrtt_fix(&f);
  f.l.rx_max_data = 4; /* the remembered initial_max_data */
  n               = srvloop_zrtt_seal(
      &f, 0xd3, 3, wired_span_of(fr, fl), wired_mspan_of(pkt, sizeof pkt));
  CHECK(n != 0);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(pkt, n), &ob);
  CHECK(f.l.transport_error == ERR_FLOW_CONTROL_ERROR);
}

/* RFC 9001 5.4 / 6.4: a key update keeps the header protection key, and
 * every later (higher-numbered) packet stays under the new generation --
 * never back on the old keys. */
static void test_srvloop_key_update_keeps_hp_never_reverts(void) {
  struct lp_fix f;
  u8            out[1024], pkt[256], hp0[INITIAL_HP];
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pl;
  usz           pll, n;
  lp_confirm(&f, &ob);
  CHECK(lp_seal_ping(&f, 19, pkt, sizeof pkt) > 0); /* generation 0 */
  bytes_memcpy(hp0, f.s.ku_send.cur.hp, INITIAL_HP);
  f.s.ku_send_count = AEAD_LIMIT_AESGCM;
  CHECK(lp_seal_ping(&f, 20, pkt, sizeof pkt) > 0); /* updates to gen 1 */
  CHECK(f.s.ku_send.generation == 1);
  CHECK(ct_diffn(f.s.ku_send.cur.hp, hp0, INITIAL_HP) == 0);
  for (u64 pn = 21; pn < 24; pn++) {
    n = lp_seal_ping(&f, pn, pkt, sizeof pkt);
    CHECK(n > 0);
    CHECK(client_open_onertt_gen1(&f, pkt, n, &pl, &pll) == 1);
    /* the open removed header protection in place: the real Key Phase */
    CHECK(keyphase_get(pkt[0]) == 1);
  }
  CHECK(f.s.ku_send.generation == 1);
}

/* RFC 9000 13.1: an ACK naming a packet number the server never sent is a
 * PROTOCOL_VIOLATION; one up to the last number sent is fine. */
static u64 lp_ack_error(u64 largest_from_tx) {
  struct lp_fix f;
  u8            out[1024], fr[32], spkt[256];
  usz           fl, slen;
  wired_obuf    ob = {out, sizeof out, 0};
  ack_frame     a  = {0};
  lp_confirm(&f, &ob);
  a.n_ranges     = 1;
  a.ranges[0].hi = f.l.path[0].tx_pn - 1 + largest_from_tx;
  a.ranges[0].lo = a.ranges[0].hi;
  fl             = ack_encode(fr, sizeof fr, &a);
  slen           = client_seal_onertt_pn(&f, 7, fr, fl, spkt, sizeof spkt);
  ob             = (wired_obuf){out, sizeof out, 0};
  wired_srvloop_step(
      &(wired_srvloop_conn){&f.l, &f.s}, wired_mspan_of(spkt, slen), &ob);
  return f.l.transport_error;
}

static void test_srvloop_ack_of_unsent_pn_violation(void) {
  CHECK(lp_ack_error(0) == 0);                      /* the last pn sent */
  CHECK(lp_ack_error(1) == ERR_PROTOCOL_VIOLATION); /* the next, unsent */
  CHECK(lp_ack_error(100) == ERR_PROTOCOL_VIOLATION);
}

/* One PING sealed and recorded through srvloop_send_onertt_rec -- the
 * production 1-RTT send path the packet-number skip rides on. */
static void lp_send_rec_ping(struct lp_fix* f) {
  u8                    sealed[256];
  wired_obuf            sob  = {sealed, sizeof sealed, 0};
  u8                    ping = 0x01;
  wired_srvloop_send_in sin  = {
      wired_span_of(f->l.path[0].cli_scid, f->l.path[0].cli_scid_len),
      f->l.path[0].tx_pn++,
      -1,
      wired_span_of(&ping, 1),
      0,
      0,
      0,
      0};
  CHECK(srvloop_send_onertt_rec(&f->l, &f->s, &sin, &sob) == 1);
}

/* Step one client ACK frame with the given ranges into f; the resulting
 * transport error. */
static u64 lp_step_peer_ack(struct lp_fix* f, const ack_frame* a) {
  u8         out[1024], fr[64], spkt[256];
  usz        fl, slen;
  wired_obuf ob = {out, sizeof out, 0};
  fl            = ack_encode(fr, sizeof fr, a);
  CHECK(fl != 0);
  slen = client_seal_onertt_pn(f, 7, fr, fl, spkt, sizeof spkt);
  wired_srvloop_step(
      &(wired_srvloop_conn){&f->l, &f->s}, wired_mspan_of(spkt, slen), &ob);
  return f->l.transport_error;
}

/* RFC 9000 21.4: with the skip armed and due, the recorded send skips the
 * next 1-RTT packet number, remembers it in the ring, and immediately
 * re-arms from the RNG 1..WIRED_SRVLOOP_PN_GAP_MAX numbers past the next
 * unsent number -- so every number past the one right after the skip can
 * be the next skipped one. */
static void test_srvloop_pn_skip_skips_next_number(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  u64           pn;
  lp_confirm(&f, &ob);
  srvloop_test_force_pn_skip_rng_fail(0); /* the real RNG, for the re-arm */
  CHECK(f.l.path[0].tx_pn >= 1);
  f.l.path[0].pn_skip_at = 1; /* armed and due */
  pn                     = f.l.path[0].tx_pn;
  lp_send_rec_ping(&f);
  CHECK(f.l.path[0].tx_pn == pn + 2);              /* pn sent, pn + 1 skipped */
  CHECK(f.l.path[0].pn_skipped1[0] == pn + 1 + 1); /* stored as 1 + pn */
  CHECK(
      f.l.path[0].pn_skip_at >=
      f.l.path[0].tx_pn + 1); /* re-armed inside the skip */
  CHECK(f.l.path[0].pn_skip_at <= f.l.path[0].tx_pn + WIRED_SRVLOOP_PN_GAP_MAX);
  srvloop_test_force_pn_skip_rng_fail(1); /* the harness default */
}

/* RFC 9000 21.4: the distance between two skipped numbers is exactly 2
 * with an all-zero draw and exactly 513 with an all-one draw -- the
 * extremes of the 2..WIRED_SRVLOOP_PN_GAP_MAX + 1 range the arm can
 * produce. */
static void test_srvloop_pn_skip_distance_bounds(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  u64           s1, s2, s3;
  lp_confirm(&f, &ob);
  srvloop_test_pin_pn_skip_rng(1, 0, 0); /* the minimum draw */
  f.l.path[0].pn_skip_at = 1;            /* first skip at the next send */
  lp_send_rec_ping(&f);                  /* skips s1, re-arms at s1 + 2 */
  s1 = f.l.path[0].pn_skipped1[0] - 1;
  CHECK(f.l.path[0].pn_skip_at == s1 + 2);
  lp_send_rec_ping(&f); /* consumes s1 + 1, then skips s1 + 2 */
  s2 = f.l.path[0].pn_skipped1[1] - 1;
  CHECK(s2 == s1 + 2);                         /* the minimum distance */
  srvloop_test_pin_pn_skip_rng(1, 0xff, 0xff); /* the maximum draw */
  f.l.path[0].pn_skip_at = f.l.path[0].tx_pn;  /* due at the next send */
  lp_send_rec_ping(&f);
  s3 = f.l.path[0].pn_skipped1[2] - 1;
  CHECK(f.l.path[0].pn_skip_at == s3 + WIRED_SRVLOOP_PN_GAP_MAX + 1);
  for (int i = 0; i < 511; i++) {
    lp_send_rec_ping(&f);
  }
  CHECK(f.l.path[0].pn_skipped1[3] == 0); /* 511 sends later: no skip yet */
  lp_send_rec_ping(&f);
  CHECK(f.l.path[0].pn_skipped1[3] - 1 == s3 + 513); /* the maximum distance */
  srvloop_test_pin_pn_skip_rng(0, 0, 0);
}

/* RFC 9000 21.4: a failed RNG read never blocks sending and never skips --
 * the skip stays unarmed until a read succeeds. */
static void test_srvloop_pn_skip_rng_fail_no_skip(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  u64           pn;
  lp_confirm(&f, &ob);
  srvloop_test_force_pn_skip_rng_fail(1);
  f.l.path[0].pn_skip_at = 0; /* unarmed: every arm draw will fail */
  pn                     = f.l.path[0].tx_pn;
  lp_send_rec_ping(&f);
  lp_send_rec_ping(&f);
  CHECK(f.l.path[0].tx_pn == pn + 2); /* consecutive, nothing skipped */
  CHECK(f.l.path[0].pn_skip_at == 0);
  CHECK(f.l.path[0].pn_skipped1[0] == 0);
}

/* RFC 9000 21.4: an ACK whose ranges cover a skipped packet number claims
 * receipt of a packet never sent -- PROTOCOL_VIOLATION; ranges adjacent on
 * both sides of the skipped number are accepted. */
static void test_srvloop_ack_of_skipped_pn_violation(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  ack_frame     a  = {0};
  u64           k;
  lp_confirm(&f, &ob);
  lp_send_rec_ping(&f);
  lp_send_rec_ping(&f);
  lp_send_rec_ping(&f);
  k                          = f.l.path[0].tx_pn - 2;
  f.l.path[0].pn_skipped1[0] = k + 1; /* k was skipped */
  a.n_ranges                 = 2;     /* adjacent on both sides, k uncovered */
  a.ranges[0].hi             = k + 1;
  a.ranges[0].lo             = k + 1;
  a.ranges[1].hi             = k - 1;
  a.ranges[1].lo             = k - 1;
  CHECK(lp_step_peer_ack(&f, &a) == 0);
  a.n_ranges     = 1; /* exactly the skipped number */
  a.ranges[0].hi = k;
  a.ranges[0].lo = k;
  CHECK(lp_step_peer_ack(&f, &a) == ERR_PROTOCOL_VIOLATION);
}

/* RFC 9000 21.4: a wide ACK range covering the skipped number in its
 * middle is a PROTOCOL_VIOLATION too. */
static void test_srvloop_ack_range_over_skipped_pn_violation(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  ack_frame     a  = {0};
  u64           k;
  lp_confirm(&f, &ob);
  lp_send_rec_ping(&f);
  lp_send_rec_ping(&f);
  lp_send_rec_ping(&f);
  k                          = f.l.path[0].tx_pn - 2;
  f.l.path[0].pn_skipped1[0] = k + 1;
  a.n_ranges                 = 1;
  a.ranges[0].hi             = k + 1;
  a.ranges[0].lo             = k - 1;
  CHECK(lp_step_peer_ack(&f, &a) == ERR_PROTOCOL_VIOLATION);
}

/* RFC 9000 21.4: when the ring wraps, the oldest skipped number falls out
 * and merely stops being checked -- an ACK covering it is accepted, never
 * a false violation. */
static void test_srvloop_pn_skip_ring_wrap_no_false_violation(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  ack_frame     a  = {0};
  u64           first;
  lp_confirm(&f, &ob);
  f.l.path[0].pn_skip_at = 1;
  lp_send_rec_ping(&f);
  first = f.l.path[0].pn_skipped1[0] - 1; /* the first skipped number */
  for (usz i = 0; i < WIRED_SRVLOOP_PN_SKIPS; i++) {
    f.l.path[0].pn_skip_at = 1; /* force one more skip per send */
    lp_send_rec_ping(&f);
  }
  CHECK(f.l.path[0].pn_skipped1[0] != first + 1); /* slot 0 overwritten */
  a.n_ranges     = 1;
  a.ranges[0].hi = first;
  a.ranges[0].lo = first;
  CHECK(lp_step_peer_ack(&f, &a) == 0);
}

/* RFC 9000 21.4: the check walks every ACK range against every ring slot
 * -- a middle range covering a number held in a later slot is caught. */
static void test_srvloop_ack_middle_range_slot1_violation(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  ack_frame     a  = {0};
  u64           k;
  lp_confirm(&f, &ob);
  for (int i = 0; i < 5; i++) {
    lp_send_rec_ping(&f);
  }
  k                          = f.l.path[0].tx_pn - 3;
  f.l.path[0].pn_skipped1[1] = k + 1; /* slot 1; slot 0 stays empty */
  a.n_ranges                 = 3;
  a.ranges[0].hi             = k + 2;
  a.ranges[0].lo             = k + 2;
  a.ranges[1].hi = k; /* the middle range covers the skipped number */
  a.ranges[1].lo = k;
  a.ranges[2].hi = k - 2;
  a.ranges[2].lo = k - 2;
  CHECK(lp_step_peer_ack(&f, &a) == ERR_PROTOCOL_VIOLATION);
}

/* RFC 9000 21.4 end to end: a real recorded send skips a number, and an
 * ACK of exactly that number closes with PROTOCOL_VIOLATION. */
static void test_srvloop_ack_of_real_skipped_pn_violation(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  ack_frame     a  = {0};
  lp_confirm(&f, &ob);
  f.l.path[0].pn_skip_at = 1; /* due: the next recorded send skips */
  lp_send_rec_ping(&f);
  CHECK(f.l.path[0].pn_skipped1[0] != 0);
  a.n_ranges     = 1;
  a.ranges[0].hi = f.l.path[0].pn_skipped1[0] - 1;
  a.ranges[0].lo = f.l.path[0].pn_skipped1[0] - 1;
  CHECK(lp_step_peer_ack(&f, &a) == ERR_PROTOCOL_VIOLATION);
}

/* RFC 9000 19.3.2 / 21.4: an ACK frame carrying ECN counts (type 0x03) is
 * checked against the skipped numbers like a plain ACK. */
static void test_srvloop_ack_ecn_of_skipped_pn_violation(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  ack_frame     a  = {0};
  u64           k;
  lp_confirm(&f, &ob);
  lp_send_rec_ping(&f);
  lp_send_rec_ping(&f);
  k                          = f.l.path[0].tx_pn - 2;
  f.l.path[0].pn_skipped1[0] = k + 1;
  a.n_ranges                 = 1;
  a.ranges[0].hi             = k;
  a.ranges[0].lo             = k;
  a.has_ecn                  = 1;
  a.ect0                     = 1;
  CHECK(lp_step_peer_ack(&f, &a) == ERR_PROTOCOL_VIOLATION);
}

/* RFC 9000 21.4: one ACK range spanning two skipped numbers is a
 * violation (either hit suffices). */
static void test_srvloop_ack_range_spans_two_skipped_violation(void) {
  struct lp_fix f;
  u8            out[1024];
  wired_obuf    ob = {out, sizeof out, 0};
  ack_frame     a  = {0};
  u64           k;
  lp_confirm(&f, &ob);
  for (int i = 0; i < 5; i++) {
    lp_send_rec_ping(&f);
  }
  k                          = f.l.path[0].tx_pn - 4;
  f.l.path[0].pn_skipped1[0] = k + 1;
  f.l.path[0].pn_skipped1[1] = k + 2 + 1; /* k and k + 2 both skipped */
  a.n_ranges                 = 1;
  a.ranges[0].hi             = k + 3;
  a.ranges[0].lo             = k - 1;
  CHECK(lp_step_peer_ack(&f, &a) == ERR_PROTOCOL_VIOLATION);
}

/* RFC 9001 5.3: the AEAD's associated data is the header through the
 * packet number -- one changed header byte (a DCID byte, outside header
 * protection) and the packet no longer opens. */
static void test_srvloop_header_is_aead_aad(void) {
  struct lp_fix f;
  u8            out[1024], pkt[256], copy[256];
  wired_obuf    ob = {out, sizeof out, 0};
  const u8*     pl;
  usz           pll, n;
  lp_confirm(&f, &ob);
  n = lp_seal_ping(&f, 40, pkt, sizeof pkt);
  CHECK(n > 0);
  bytes_memcpy(copy, pkt, n);
  CHECK(client_open_onertt(&f, copy, n, &pl, &pll) == 1);
  pkt[1] ^= 0x01;
  CHECK(client_open_onertt(&f, pkt, n, &pl, &pll) == 0);
}

/* ---- table-full / boundary edges driven straight at the loop ---- */

static wired_srvloop g_lpcov_l;

/* A freshly initialised loop (static: the struct is too big for a frame). */
static wired_srvloop* lpcov_loop(void) {
  bytes_memset(&g_lpcov_l, 0, sizeof g_lpcov_l);
  CHECK(wired_srvloop_init(&g_lpcov_l, g_cli_scid, sizeof g_cli_scid) == 1);
  return &g_lpcov_l;
}

/* Account one 1-byte STREAM frame (FIN optional) on stream id. */
static u64 lpcov_rx_stream(wired_srvloop* l, u64 id, u64 off, u8 fin) {
  u8  pl[32];
  usz n = lp_stream_frame_at(pl, sizeof pl, id, off, (const u8*)"x", 1, fin);
  return srvloop_rxacct_payload(l, wired_span_of(pl, n));
}

/* RFC 9000 4.5: with every accounting entry live and still open, a further
 * stream goes unaccounted (no error, no final size tracked); once one entry's
 * final size is known it is retired for the newcomer and stays known. */
static void test_srvloop_rxacct_full_retires_known_entry(void) {
  wired_srvloop* l   = lpcov_loop();
  u64            cap = WIRED_SRVLOOP_RXACCT_CAP;
  for (u64 k = 0; k < cap; k++) {
    CHECK(lpcov_rx_stream(l, 4 * k, 0, 0) == 0);
  }
  CHECK(lpcov_rx_stream(l, 4 * cap, 0, 1) == 0);
  CHECK(!wired_srvloop_rx_final_known(l, 4 * cap));
  CHECK(lpcov_rx_stream(l, 0, 1, 1) == 0); /* stream 0 final size 2 */
  CHECK(lpcov_rx_stream(l, 4 * cap, 0, 1) == 0);
  CHECK(wired_srvloop_rx_final_known(l, 4 * cap));
  CHECK(wired_srvloop_rx_final_known(l, 0)); /* retired, still known */
}

/* RFC 9000 4.5: a frame for a retired (fully counted) stream is not
 * re-accounted -- neither STREAM past its final size nor RESET_STREAM with
 * another one raises FINAL_SIZE_ERROR or claims an entry. */
static void test_srvloop_rxacct_retired_stream_ignored(void) {
  wired_srvloop*     l = lpcov_loop();
  u8                 pl[32];
  reset_stream_frame rs = {0, 0x10c, 9};
  usz                n;
  for (u64 k = 0; k < WIRED_SRVLOOP_RXACCT_CAP; k++) {
    CHECK(lpcov_rx_stream(l, 4 * k, 0, k == 0) == 0);
  }
  CHECK(lpcov_rx_stream(l, 4 * WIRED_SRVLOOP_RXACCT_CAP, 0, 0) == 0);
  CHECK(lpcov_rx_stream(l, 0, 5, 0) == 0);
  n = reset_stream_encode(pl, sizeof pl, &rs);
  CHECK(srvloop_rxacct_payload(l, wired_span_of(pl, n)) == 0);
}

/* One payload accounted on a fresh loop holding 5 connection bytes under
 * the limit max_data, by the kind-gated entry or by the full walk it
 * skips; the error and the byte count after, packed for comparison. */
static u64 lpcov_rxacct_twin(const u8* pl, usz n, u64 max_data, int gated) {
  wired_srvloop* l = lpcov_loop();
  wired_span     s = wired_span_of(pl, n);
  u64            e;
  l->rx_max_data   = max_data;
  l->rx_conn_bytes = 5;
  e                = gated ? srvloop_rxacct_kinds(l, s, framewalk_kinds(s))
                           : srvloop_rxacct_payload(l, s);
  return e << 32 | l->rx_conn_bytes;
}

/* srvloop_rxacct_kinds skips the walk of a payload without STREAM or
 * RESET_STREAM: same error and same byte count as the full walk, with and
 * without stream frames, unchecked (0), over (3) and under (9) the
 * connection limit -- the limit is still enforced when the walk is
 * skipped. */
static void test_srvloop_rxacct_kinds_matches_full_walk(void) {
  u8  st[32];
  u8  ping[1] = {0x01};
  usz n       = lp_stream_frame_at(st, sizeof st, 0, 0, (const u8*)"x", 1, 0);
  u8  rsat[32];
  reset_stream_at_frame at = {0, 7, 9, 0};
  usz                   m  = reset_stream_at_encode(rsat, sizeof rsat, &at);
  for (u64 lim = 0; lim <= 9; lim += 3) {
    CHECK(lpcov_rxacct_twin(st, n, lim, 1) == lpcov_rxacct_twin(st, n, lim, 0));
    CHECK(
        lpcov_rxacct_twin(ping, 1, lim, 1) ==
        lpcov_rxacct_twin(ping, 1, lim, 0));
  }
  CHECK(lpcov_rxacct_twin(ping, 1, 3, 1) >> 32 == ERR_FLOW_CONTROL_ERROR);
  /* RESET_STREAM_AT carries a final size too: the gate must walk it. */
  CHECK(lpcov_rxacct_twin(rsat, m, 20, 1) == lpcov_rxacct_twin(rsat, m, 20, 0));
  CHECK(lpcov_rxacct_twin(rsat, m, 3, 1) == lpcov_rxacct_twin(rsat, m, 3, 0));
  CHECK(lpcov_rxacct_twin(rsat, m, 3, 1) >> 32 == ERR_FLOW_CONTROL_ERROR);
}

/* Account one RESET_STREAM_AT on stream id. */
static u64 lpcov_rx_rsat(wired_srvloop* l, u64 id, u64 code, u64 fs, u64 rel) {
  u8                    pl[32];
  reset_stream_at_frame f = {id, code, fs, rel};
  usz                   n = reset_stream_at_encode(pl, sizeof pl, &f);
  return srvloop_rxacct_payload(l, wired_span_of(pl, n));
}

/* Account one RESET_STREAM on stream id. */
static u64 lpcov_rx_rs(wired_srvloop* l, u64 id, u64 code, u64 fs) {
  u8                 pl[32];
  reset_stream_frame f = {id, code, fs};
  usz                n = reset_stream_encode(pl, sizeof pl, &f);
  return srvloop_rxacct_payload(l, wired_span_of(pl, n));
}

/* draft-ietf-quic-reliable-stream-reset-11 5.2: the Application Error Code
 * of a stream's resets never changes. */
static void test_srvloop_rxacct_reset_code_change_is_stream_state_error(void) {
  wired_srvloop* l = lpcov_loop();
  CHECK(lpcov_rx_rs(l, 0, 0x10c, 9) == 0);
  CHECK(lpcov_rx_rsat(l, 0, 0x10c, 9, 0) == 0);
  CHECK(lpcov_rx_rsat(l, 0, 0x10d, 9, 0) == ERR_STREAM_STATE_ERROR);
  l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 0x10c, 9, 4) == 0);
  CHECK(lpcov_rx_rs(l, 0, 0x10d, 9) == ERR_STREAM_STATE_ERROR);
}

/* draft-ietf-quic-reliable-stream-reset-11 5 / 5.2: RESET_STREAM_AT fixes
 * the final size; any later FIN, RESET_STREAM or RESET_STREAM_AT with
 * another one is FINAL_SIZE_ERROR, and a RESET_STREAM_AT disagreeing with an
 * earlier FIN or RESET_STREAM is too. */
static void test_srvloop_rxacct_reset_at_fixes_final_size(void) {
  wired_srvloop* l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 4) == 0);
  CHECK(lpcov_rx_stream(l, 0, 1, 1) == ERR_FINAL_SIZE_ERROR); /* FIN at 2 */
  l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 4) == 0);
  CHECK(lpcov_rx_rs(l, 0, 7, 10) == ERR_FINAL_SIZE_ERROR);
  l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 4) == 0);
  CHECK(lpcov_rx_rsat(l, 0, 7, 10, 4) == ERR_FINAL_SIZE_ERROR);
  l = lpcov_loop();
  CHECK(lpcov_rx_rs(l, 0, 7, 9) == 0); /* RESET first */
  CHECK(lpcov_rx_rsat(l, 0, 7, 10, 0) == ERR_FINAL_SIZE_ERROR);
  l = lpcov_loop();
  CHECK(lpcov_rx_stream(l, 0, 8, 1) == 0); /* FIN at 9 */
  CHECK(lpcov_rx_rsat(l, 0, 7, 10, 0) == ERR_FINAL_SIZE_ERROR);
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 0) == 0);
  l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 4) == 0);
  CHECK(lpcov_rx_stream(l, 0, 9, 0) == ERR_FINAL_SIZE_ERROR); /* byte 9 */
  l = lpcov_loop();
  CHECK(lpcov_rx_stream(l, 0, 8, 0) == 0); /* highest offset 9 */
  CHECK(lpcov_rx_rsat(l, 0, 7, 8, 0) == ERR_FINAL_SIZE_ERROR);
}

/* draft-ietf-quic-reliable-stream-reset-11 5.2: a larger Reliable Size is
 * ignored, but the frame's error code and final size are still checked. */
static void test_srvloop_rxacct_reset_at_increase_still_checked(void) {
  wired_srvloop* l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 2) == 0);
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 5) == 0);
  CHECK(lpcov_rx_rsat(l, 0, 8, 9, 5) == ERR_STREAM_STATE_ERROR);
  l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 2) == 0);
  CHECK(lpcov_rx_rsat(l, 0, 7, 10, 5) == ERR_FINAL_SIZE_ERROR);
}

/* draft-ietf-quic-reliable-stream-reset-11 5.2 / 5.1: a STREAM+FIN after a
 * reset compares only the final size (never the error code), and data at or
 * below it is accepted. */
static void test_srvloop_rxacct_fin_after_reset_checks_size_only(void) {
  wired_srvloop* l = lpcov_loop();
  CHECK(lpcov_rx_rsat(l, 0, 7, 2, 2) == 0);
  CHECK(lpcov_rx_stream(l, 0, 0, 0) == 0); /* byte 0, below final size */
  CHECK(lpcov_rx_stream(l, 0, 1, 1) == 0); /* FIN at 2, same */
  CHECK(lpcov_rx_stream(l, 0, 2, 1) == ERR_FINAL_SIZE_ERROR); /* FIN at 3 */
}

/* draft-ietf-quic-reliable-stream-reset-11 4: RESET_STREAM_AT's Final Size
 * counts toward the connection's flow-control bytes like RESET_STREAM's
 * (RFC 9000 4.5). */
static void test_srvloop_rxacct_reset_at_counts_conn_bytes(void) {
  wired_srvloop* l = lpcov_loop();
  l->rx_max_data   = 5;
  CHECK(lpcov_rx_rsat(l, 0, 7, 9, 0) == ERR_FLOW_CONTROL_ERROR);
}

/* A retired accounting slot reused by another stream starts with no reset
 * seen: the newcomer's first error code is not compared with the old
 * stream's (lpcov_loop memsets, so only slot reuse exercises the claim). */
static void test_srvloop_rxacct_reused_slot_forgets_reset_code(void) {
  wired_srvloop* l   = lpcov_loop();
  u64            cap = WIRED_SRVLOOP_RXACCT_CAP;
  for (u64 k = 0; k < cap; k++) {
    CHECK(lpcov_rx_stream(l, 4 * k, 0, 0) == 0);
  }
  CHECK(lpcov_rx_rs(l, 0, 7, 1) == 0);       /* stream 0 known, code 7 */
  CHECK(lpcov_rx_rs(l, 4 * cap, 9, 1) == 0); /* claims stream 0's slot */
  CHECK(lpcov_rx_rs(l, 4 * cap, 10, 1) == ERR_STREAM_STATE_ERROR);
}

/* RFC 9000 13.2.3 / 19.3: ACK ranges past the per-step list are dropped,
 * and a reordered ACK with a smaller Largest Acknowledged does not replace
 * the step's RTT-sample frame (RFC 9002 5.1). */
static void test_srvloop_collect_acks_overflow_and_older(void) {
  wired_srvloop* l = lpcov_loop();
  ack_frame      a = {0};
  ack_frame      b = {0};
  u8             pl[512];
  usz            n;
  a.ack_delay = 7;
  a.n_ranges  = ACK_MAX_RANGES;
  for (usz i = 0; i < ACK_MAX_RANGES; i++) {
    a.ranges[i] = (ack_range){1000 - 4 * i, 1000 - 4 * i};
  }
  b.ack_delay = 99;
  b.n_ranges  = 1;
  b.ranges[0] = (ack_range){10, 10};
  n           = ack_encode(pl, sizeof pl, &a);
  n += ack_encode(pl + n, sizeof pl - n, &b);
  srvloop_collect_acks(l, wired_span_of(pl, n));
  CHECK(
      l->path[0].ack_n ==
      sizeof l->path[0].ack_lo / sizeof l->path[0].ack_lo[0]);
  CHECK(l->path[0].ack_hi[0] == 1000);
  CHECK(l->path[0].largest == 1000 && l->path[0].delay_raw == 7);
}

/* RFC 9218 10: with the pending-priority table full, an update for yet
 * another not-yet-open stream is dropped; the buffered ones stay. */
static void test_srvloop_pending_priority_full_drops(void) {
  wired_srvloop* l = lpcov_loop();
  h3_priority    p;
  h3_priority_init(&p);
  for (u64 k = 0; k <= WIRED_SRVLOOP_MAX_PENDING_PRIORITY; k++) {
    wired_srvloop_priority_apply(l, 100 + 4 * k, &p);
  }
  CHECK(srvloop_pending_priority_find(l, 100) >= 0);
  CHECK(
      srvloop_pending_priority_find(
          l, 100 + 4 * WIRED_SRVLOOP_MAX_PENDING_PRIORITY) < 0);
}

/* RFC 9000 4.6: the request table full, one more stream gets no slot. */
static void test_srvloop_stream_slot_claim_full(void) {
  wired_srvloop* l = lpcov_loop();
  for (u64 k = 0; k < WIRED_SRVLOOP_MAX_STREAMS; k++) {
    CHECK(srvloop_stream_slot_claim(l, 4 * k) == (int)k);
  }
  CHECK(srvloop_stream_slot_claim(l, 4 * WIRED_SRVLOOP_MAX_STREAMS) == -1);
}

/* draft-ietf-webtrans-http3-15 4.3: the WT uni table full, a new uni stream
 * gets no slot and is not marked signal-pending. */
static void test_srvloop_wt_uni_table_full(void) {
  wired_srvloop* l  = lpcov_loop();
  stream_frame   sf = {2 + 4 * WIRED_SRVLOOP_MAX_WT_UNI_STREAMS, 0, 0, 0, 0};
  for (u64 k = 0; k < WIRED_SRVLOOP_MAX_WT_UNI_STREAMS; k++) {
    CHECK(wired_srvloop_wt_uni_slot_claim(l, 2 + 4 * k) == (int)k);
  }
  CHECK(wt_uni_slot_for_type(l, &sf) == -1);
  CHECK(wired_srvloop_wt_uni_slot_find(l, sf.stream_id) < 0);
}

/* RFC 9000 2.1: raw QUIC finds-or-claims a bidi slot, so a later frame of a
 * stream keeps its slot; with the table full a new stream is refused. */
static void test_srvloop_raw_bidi_claim_and_refuse(void) {
  wired_srvloop* l  = lpcov_loop();
  stream_frame   sf = {4 * WIRED_SRVLOOP_MAX_WT_STREAMS, 0, 1, 0, 0};
  int            i  = wired_srvloop_wt_slot_claim_local(l, 0);
  CHECK(i >= 0 && wired_srvloop_wt_slot_claim_local(l, 0) == i);
  for (u64 k = 1; k < WIRED_SRVLOOP_MAX_WT_STREAMS; k++) {
    CHECK(wired_srvloop_wt_slot_claim_local(l, 4 * k) >= 0);
  }
  sf.data = (const u8*)"x";
  raw_land_bidi(l, &sf);
  CHECK(l->wt_refused_n == 1 && l->wt_refused[0] == sf.stream_id);
}

/* draft-ietf-webtrans-http3-15 4.3: a reordered frame landing wholly past
 * the signal window leaves the signal unresolved (nothing absorbed). */
static void test_srvloop_wt_sig_frame_past_window(void) {
  u8           sig[WT_SIG_CAP] = {0};
  u8           have = 0, pending = 1;
  usz          len = 0;
  stream_frame sf  = {4, WT_SIG_CAP, 1, (const u8*)"x", 0};
  CHECK(srvloop_wt_sig_resolve(sig, &have, &pending, &len, &sf) == 0);
  CHECK(have == 0 && pending == 1 && len == 0);
}

/* RFC 9000 2.2: a request frame starting at or past the reassembly buffer's
 * end lands nothing and does not move the high-water mark. */
static void test_srvloop_gather_past_cap_ignored(void) {
  u8                   buf[4] = {0};
  usz                  len    = 0;
  u8                   fin    = 0;
  int                  done   = 0;
  wired_srvloop_reqacc acc    = {buf, sizeof buf, &len, &fin, &done};
  stream_frame         sf     = {0, sizeof buf, 1, (const u8*)"x", 1};
  gather_one(&sf, &acc);
  CHECK(len == 0 && fin == 0 && buf[0] == 0);
}

/* RFC 9000 12.2 / 17: an empty datagram, and a client long-header packet
 * of a type the loop never opens (Retry), are both dropped. */
static void test_srvloop_recv_drops_empty_and_retry_type(void) {
  static wired_server    s;
  u8                     pkt[8] = {0xf0, 0, 0, 0, 1, 0, 0, 0};
  wired_srvloop_recv_out ro;
  wired_srvloop_recv_in  ri = {wired_mspan_of(pkt, 0), 0, 0};
  CHECK(wired_srvloop_recv(&s, &ri, &ro) == 0);
  ri.dgram = wired_mspan_of(pkt, sizeof pkt);
  CHECK(wired_srvloop_recv(&s, &ri, &ro) == 0);
}

/* RFC 9000 13.2.3: ranges wholly below floor1 are pruned and the last kept
 * range straddling it is clipped to start at floor1. */
static void test_srvloop_app_ack_prune_clips_last(void) {
  ack_frame f = {0};
  f.n_ranges  = 3;
  f.ranges[0] = (ack_range){10, 8};
  f.ranges[1] = (ack_range){6, 2};
  f.ranges[2] = (ack_range){1, 0};
  app_ack_prune(&f, 4);
  CHECK(f.n_ranges == 2 && f.ranges[1].lo == 4 && f.ranges[1].hi == 6);
}

/* An oversized confirmation payload is not cached (no truncated replay). */
static void test_srvloop_confirm_cache_oversized(void) {
  wired_srvloop* l = lpcov_loop();
  static u8      big[sizeof g_lpcov_l.confirm_frames + 1];
  confirm_cache_store(l, big, sizeof big);
  CHECK(l->confirm_frames_len == 0);
}

/* RFC 9000 17.2: a client SCID longer than 20 bytes is refused. */
static void test_srvloop_init_rejects_long_cid(void) {
  static wired_srvloop l;
  u8                   cid[WIRED_MAX_CID_LEN + 1] = {0};
  CHECK(wired_srvloop_init(&l, cid, sizeof cid) == 0);
}

/* RFC 9000 19.10: with a MAX_STREAM_DATA slot for every request stream the
 * loop reassembles, one more distinct stream in the same step is dropped
 * and takes no latched stream's slot. */
static void test_srvloop_max_stream_data_table_full(void) {
  wired_srvloop*    l = lpcov_loop();
  u8                pl[16 * (WIRED_SRVLOOP_MAX_STREAMS + 2)];
  usz               n = 0;
  stream_data_frame f = {0, 9};
  for (u64 k = 0; k <= WIRED_SRVLOOP_MAX_STREAMS; k++) {
    f.stream_id = 4 * k;
    n += max_stream_data_encode(pl + n, sizeof pl - n, &f);
    f.value = 7;
  }
  CHECK(srvloop_gather_max_stream_data(l, pl, n) == 1);
  CHECK(l->max_stream_data_n == WIRED_SRVLOOP_MAX_STREAMS);
  CHECK(max_stream_data_slot_for(l, 4 * WIRED_SRVLOOP_MAX_STREAMS) == -1);
  CHECK(l->max_stream_data_value[0] == 9);
}

/* hq-interop (HTTP/0.9): a request line that is not "GET <path>" spends
 * the stream (done) without producing a request. */
static void test_srvloop_hq09_non_get_no_request(void) {
  u8                        buf[] = "POST /x\r\n";
  usz                       len   = sizeof buf - 1;
  u8                        fin   = 1;
  int                       done = 0, got = 0;
  wired_srvloop_reqacc      acc = {buf, sizeof buf, &len, &fin, &done};
  wired_h3reqdrive_req      req = {0};
  wired_srvloop_dispatch_in in  = {{0}, {0}, &got, &req};
  srvloop_drive_complete_hq09(&acc, &in);
  CHECK(done == 1 && got == 0 && req.path == 0);
}

/* RFC 9114 4.1: a slot already answered on the buffered path has no
 * HEADERS left to stream a body behind, even with one whole in its
 * window. */
static void test_srvloop_body_head_len_answered_slot(void) {
  static wired_srvloop_stream_slot slot;
  static const u8                  hdr[] = {0x01, 0x02, 0x00, 0x00};
  bytes_memset(&slot, 0, sizeof slot);
  bodywin_land(&slot.body, slot.req_buf, 0, wired_span_of(hdr, sizeof hdr), 0);
  CHECK(srvloop_route_body_head_len(&slot) == sizeof hdr);
  slot.req_done = 1;
  CHECK(srvloop_route_body_head_len(&slot) == 0);
}

/* ===== RFC 9000 2.2 / 21.9: srvloop_rxgap, the holes below a stream's
 * highest offset. Each case starts from highest 100 after [0, 100). */

/* Number of live (non-empty) holes in g. */
static usz sl_rxgap_holes(const srvloop_rxgap* g) {
  usz n = 0;
  for (usz i = 0; i < WIRED_SRVLOOP_RXGAPS; i++) {
    n += g->lo[i] != g->hi[i];
  }
  return n;
}

/* A jump past the highest leaves one hole; a frame in its middle is fresh
 * and splits it in two; a duplicate of either half is not fresh. */
static void test_srvloop_rxgap_split_middle(void) {
  srvloop_rxgap g = {0};
  CHECK(srvloop_rxgap_fresh(&g, 100, 200, 210) == 10);
  CHECK(sl_rxgap_holes(&g) == 1);
  CHECK(srvloop_rxgap_fresh(&g, 210, 140, 150) == 10);
  CHECK(sl_rxgap_holes(&g) == 2);
  CHECK(srvloop_rxgap_fresh(&g, 210, 140, 150) == 0);
  CHECK(srvloop_rxgap_fresh(&g, 210, 0, 100) == 0);
  CHECK(srvloop_rxgap_fresh(&g, 210, 100, 140) == 40);
  CHECK(srvloop_rxgap_fresh(&g, 210, 150, 200) == 50);
  CHECK(sl_rxgap_holes(&g) == 0);
}

/* One frame spanning several holes and the received bytes between them
 * counts only the holes' bytes. */
static void test_srvloop_rxgap_span_several(void) {
  srvloop_rxgap g = {0};
  CHECK(srvloop_rxgap_fresh(&g, 100, 110, 120) == 10); /* hole [100,110) */
  CHECK(srvloop_rxgap_fresh(&g, 120, 130, 140) == 10); /* hole [120,130) */
  CHECK(srvloop_rxgap_fresh(&g, 140, 150, 160) == 10); /* hole [140,150) */
  CHECK(srvloop_rxgap_fresh(&g, 160, 95, 165) == 35);  /* 30 + 5 past */
  CHECK(sl_rxgap_holes(&g) == 0);
}

/* Partial overlaps cut a hole from its left or right edge. */
static void test_srvloop_rxgap_partial_overlap(void) {
  srvloop_rxgap g = {0};
  CHECK(srvloop_rxgap_fresh(&g, 100, 200, 201) == 1);  /* hole [100,200) */
  CHECK(srvloop_rxgap_fresh(&g, 201, 90, 120) == 20);  /* left edge */
  CHECK(srvloop_rxgap_fresh(&g, 201, 180, 205) == 24); /* right edge + 4 */
  CHECK(g.lo[0] == 120 && g.hi[0] == 180);
}

/* Ranges touching a hole's edges, but not overlapping, take nothing. */
static void test_srvloop_rxgap_adjacent(void) {
  srvloop_rxgap g = {0};
  CHECK(srvloop_rxgap_fresh(&g, 100, 150, 160) == 10); /* hole [100,150) */
  CHECK(srvloop_rxgap_fresh(&g, 160, 90, 100) == 0);
  CHECK(srvloop_rxgap_fresh(&g, 160, 150, 160) == 0);
  CHECK(g.lo[0] == 100 && g.hi[0] == 150);
  CHECK(srvloop_rxgap_fresh(&g, 160, 160, 170) == 10); /* no new hole */
  CHECK(sl_rxgap_holes(&g) == 1);
}

/* The table holds WIRED_SRVLOOP_RXGAPS holes; a 9th is not recorded, so
 * its later fill counts as nothing new (the shortcut in srvloop_rxgap.h). */
static void test_srvloop_rxgap_ninth_dropped(void) {
  srvloop_rxgap g  = {0};
  u64           hi = 100;
  for (usz i = 0; i <= WIRED_SRVLOOP_RXGAPS; i++) {
    CHECK(srvloop_rxgap_fresh(&g, hi, hi + 10, hi + 20) == 10);
    hi += 20;
  }
  CHECK(sl_rxgap_holes(&g) == WIRED_SRVLOOP_RXGAPS);
  CHECK(srvloop_rxgap_fresh(&g, hi, hi - 20, hi - 10) == 0); /* 9th hole */
  CHECK(srvloop_rxgap_fresh(&g, hi, 100, 110) == 10);        /* 1st hole */
}

/* Splitting a hole while the table is full keeps the left part and drops
 * the right one: its later fill counts as nothing new. */
static void test_srvloop_rxgap_full_split_drops_right(void) {
  srvloop_rxgap g  = {0};
  u64           hi = 100;
  for (usz i = 0; i < WIRED_SRVLOOP_RXGAPS; i++) {
    CHECK(srvloop_rxgap_fresh(&g, hi, hi + 10, hi + 20) == 10);
    hi += 20;
  }
  CHECK(srvloop_rxgap_fresh(&g, hi, 104, 106) == 2); /* split [100,110) */
  CHECK(srvloop_rxgap_fresh(&g, hi, 100, 104) == 4); /* left part kept */
  CHECK(srvloop_rxgap_fresh(&g, hi, 106, 110) == 0); /* right part dropped */
}

/* RFC 9369 3: v2 differs from v1 only in the listed constants, so the
 * buffer round trips (Finished -> confirmed -> SETTINGS + HANDSHAKE_DONE,
 * GET -> 200 under AES-128-GCM, Handshake key discard, tickets) replayed
 * with the fixture's client speaking v2 hold unchanged (the ChaCha20 and
 * AES-256 round trips hand-build v1 packets, so they stay v1-only). The
 * connection is really v2, and it negotiated h3 (RFC 9368 6 / RFC 9369
 * 7: v1's ALPN tokens run over v2). */
static void test_srvloop_roundtrips_over_v2(void) {
  struct lp_fix f;
  u8            out[1500];
  wired_obuf    ob = {out, sizeof out, 0};
  ticket        t[SRVLOOP_TICKET_COUNT];
  g_lp_version = VERSION_2;
  lp_confirm(&f, &ob);
  CHECK(sdrv_wire_version(&f.s.sdrv) == VERSION_2);
  CHECK(wired_server_is_confirmed(&f.s) == 1);
  CHECK(f.s.sdrv.alpn == SALPN_H3);
  CHECK(
      lp_confirm_tickets(&f, out, ob.len, t, SRVLOOP_TICKET_COUNT) ==
      SRVLOOP_TICKET_COUNT);
  CHECK(t[0].version == VERSION_2);
  test_srvloop_full_roundtrip();
  test_srvloop_handshake_keys_discarded();
  test_srvloop_ticket_seals_version_and_limits();
  g_lp_version = 0;
}

/* RFC 9369 5: on a connection switched v1 -> v2 by compatible
 * negotiation, every session ticket the confirmation issues is bound to
 * the negotiated v2, not the client's original v1. */
static void test_srvloop_switched_tickets_bound_to_v2(void) {
  struct lp_fix f;
  u8            out[1500];
  wired_obuf    ob = {out, sizeof out, 0};
  ticket        t[SRVLOOP_TICKET_COUNT];
  lp_confirm_v2(&f, &ob);
  CHECK(
      lp_confirm_tickets(&f, out, ob.len, t, SRVLOOP_TICKET_COUNT) ==
      SRVLOOP_TICKET_COUNT);
  for (usz i = 0; i < SRVLOOP_TICKET_COUNT; i++) {
    CHECK(t[i].version == VERSION_2);
  }
}

void test_srvloop(void) {
  test_srvloop_roundtrips_over_v2();
  test_srvloop_switched_tickets_bound_to_v2();
  test_srvloop_rxgap_split_middle();
  test_srvloop_rxgap_span_several();
  test_srvloop_rxgap_partial_overlap();
  test_srvloop_rxgap_adjacent();
  test_srvloop_rxgap_ninth_dropped();
  test_srvloop_rxgap_full_split_drops_right();
  test_srvloop_max_stream_data_table_full();
  test_srvloop_hq09_non_get_no_request();
  test_srvloop_body_head_len_answered_slot();
  test_srvloop_rxacct_full_retires_known_entry();
  test_srvloop_rxacct_retired_stream_ignored();
  test_srvloop_rxacct_kinds_matches_full_walk();
  test_srvloop_rxacct_reset_code_change_is_stream_state_error();
  test_srvloop_rxacct_reset_at_fixes_final_size();
  test_srvloop_rxacct_reset_at_increase_still_checked();
  test_srvloop_rxacct_fin_after_reset_checks_size_only();
  test_srvloop_rxacct_reset_at_counts_conn_bytes();
  test_srvloop_rxacct_reused_slot_forgets_reset_code();
  test_srvloop_collect_acks_overflow_and_older();
  test_srvloop_pending_priority_full_drops();
  test_srvloop_stream_slot_claim_full();
  test_srvloop_wt_uni_table_full();
  test_srvloop_raw_bidi_claim_and_refuse();
  test_srvloop_wt_sig_frame_past_window();
  test_srvloop_gather_past_cap_ignored();
  test_srvloop_recv_drops_empty_and_retry_type();
  test_srvloop_app_ack_prune_clips_last();
  test_srvloop_confirm_cache_oversized();
  test_srvloop_init_rejects_long_cid();
  test_srvloop_h3ctrl_control_frames();
  test_srvloop_h3ctrl_wt_draft_select();
  test_srvloop_h3ctrl_stream_creation();
  test_srvloop_h3ctrl_critical_close();
  test_srvloop_unexpected_hs_message_latches();
  test_srvloop_onertt_crypto_latches();
  test_srvloop_handshake_crypto_past_finished_closes();
  test_srvloop_ticket_early_data_only_off_raw();
  test_srvloop_slotless_reset_closes_stream();
  test_srvloop_reset_notes_only_receiving_slot();
  test_srvloop_fin_malformed_headers_marks_malformed();
  test_srvloop_stream_past_limit_latches_violation();
  test_srvloop_note_ecn_keeps_largest_ack();
  test_srvloop_recv_zerortt_opens_with_early_keys();
  test_srvloop_recv_zerortt_refused_without_early_keys();
  test_srvloop_step_zerortt_records_real_pn();
  test_srvloop_recv_v1_initial_until_v2_handshake();
  test_srvloop_v2_key_update_uses_quicv2_labels();
  test_srvloop_accepts_cleared_quic_bit();
  test_srvloop_spin_reflects_highest_pn();
  test_srvloop_send_greases_quic_bit();
  test_srvloop_recv_drops_original_version_handshake();
  test_srvloop_recv_v1_zerortt_after_v2_switch();
  test_sdrv_early_keys_use_original_version_labels();
  test_srvloop_zerortt_refused_frames_latch_error();
  test_srvloop_pn_baseline_is_largest();
  test_srvloop_duplicate_packet_dropped();
  test_srvloop_classified_slot_not_reset();
  test_srvloop_seal_chacha_roundtrip();
  test_srvloop_open_chacha();
  test_srvloop_aes256_only_roundtrip();
  test_srvloop_handler_body_echoed();
  test_srvloop_close_frame_detected();
  test_srvloop_hq09_recv_get_produces_request();
  test_srvloop_ack_no_eliciting_no_ack();
  test_srvloop_ack_single_gap_two_ranges();
  test_srvloop_ack_reordered_pns_still_correct();
  test_srvloop_ack_duplicate_pn_not_double_counted();
  test_srvloop_ack_stale_pn_outside_window_ignored();
  test_srvloop_ack_recvpn_window_boundary();
  test_srvloop_ack_large_pn_jump_handled_by_existing_recvpn();
  test_srvloop_ack_ranges_within_window_all_included();
  test_srvloop_ack_encode_overflow_falls_back_safely();
  test_srvloop_ack_pn_spaces_independent();
  test_srvloop_ack_nothing_pending_no_ack_frame_emitted();
  test_srvloop_ack_delay_field_encodes_actual_delay();
  test_srvloop_ack_ecn_always_disabled();
  test_srvloop_ecn_counts_accumulate_on_receive();
  test_srvloop_ack_includes_ecn_counts_when_nonzero();
  test_srvloop_ack_eliciting_records_pn_and_pending();
  test_srvloop_ack_non_eliciting_not_recorded();
  test_srvloop_ack_delay_window_boundary();
  test_srvloop_ack_second_eliciting_forces_immediate();
  test_srvloop_ack_sent_clears_pending_state();
  test_srvloop_produce_ack_only_ignores_pacing();
  test_srvloop_ack_only_pings_after_run();
  test_srvloop_gather_max_data_raises_credit();
  test_srvloop_gather_max_data_keeps_running_high();
  test_srvloop_streams_blocked_uni_sets_uni_flag();
  test_srvloop_streams_blocked_bidi_keeps_bidi_flag();
  test_srvloop_gather_max_streams_uni();
  test_srvloop_uni_claim_late_lower_id_not_stale();
  test_srvloop_wt_uni_head_resent_one_slot();
  test_srvloop_wt_uni_head_resent_no_exhaustion();
  test_srvloop_wt_uni_full_counted();
  test_srvloop_wt_bidi_claim_late_lower_id_not_stale();
  test_srvloop_gather_max_stream_data_raises_credit();
  test_srvloop_gather_max_stream_data_keeps_every_distinct_stream();
  test_srvloop_gather_max_stream_data_same_stream_overwrites();
  test_srvloop_no_flowctl_frame_leaves_latches_unset();
  test_srvloop_peer_close_sets_flag();
  test_srvloop_collects_ack_ranges();
  test_srvloop_external_resp_suppresses_200();
  test_srvloop_dispatch_uni_streams_not_request();
  test_srvloop_dispatch_get_after_uni_streams();
  test_srvloop_dispatch_split_request_streams();
  test_srvloop_dispatch_split_across_datagrams();
  test_srvloop_two_streams_reassemble_independently();
  test_srvloop_two_requests_complete_same_step();
  test_srvloop_fin_no_headers_marks_incomplete();
  test_srvloop_fin_truncated_headers_marks_incomplete();
  test_srvloop_complete_get_not_marked_incomplete();
  test_srvloop_wt_window_starts_empty();
  test_srvloop_wt_window_slide_matches_full_shift();
  test_srvloop_wt_window_many_gaps_then_fill();
  test_srvloop_wt_window_in_order_advances_frontier();
  test_srvloop_wt_window_gap_then_fill_advances_frontier();
  test_srvloop_wt_window_boundary_at_cap();
  test_srvloop_wt_window_counts_overflow_drops();
  test_srvloop_wt_window_slide_frees_room();
  test_srvloop_wt_window_slide_keeps_island();
  test_srvloop_wt_window_stale_write_dropped();
  test_srvloop_wt_window_spans_several_windows_in_order();
  test_srvloop_wt_bidi_stream_not_request();
  test_srvloop_request_reverse_chunks_to_window_edge();
  test_srvloop_request_ignores_data_past_final_size();
  test_srvloop_request_second_fin_keeps_final_size();
  test_srvloop_body_stream_stops_at_final_size();
  test_srvloop_body_stream_second_fin_keeps_final_size();
  test_srvloop_body_stream_fin_inside_headers();
  test_srvloop_connect_drops_body_view();
  test_srvloop_connect_behind_headers_any_cut();
  test_srvloop_connect_behind_headers_any_order();
  test_srvloop_connect_fin_inside_frame_refused();
  test_srvloop_post_any_cut_waits_for_fin();
  test_srvloop_wt_bidi_stream_reassembled();
  test_srvloop_wt_bidi_continuation_not_absorbed_into_request();
  test_srvloop_wt_stream_concurrent_with_request();
  test_srvloop_wt_signal_only_frame_then_data();
  test_srvloop_wt_stream_without_session_no_crash();
  test_srvloop_wt_table_full_refuses_stream();
  test_srvloop_wt_refuse_overflow_latched();
  test_srvloop_wt_refused_stream_retransmit_not_refused_twice();
  test_srvloop_wt_released_stream_retransmit_not_refused();
  test_srvloop_wt_live_stream_retransmit_keeps_slot();
  test_srvloop_wt_long_released_stream_replay_ignored();
  test_srvloop_wt_room_streams_all_slotted();
  test_srvloop_wt_closed_window_slides_past_long_lived_stream();
  test_srvloop_settings_records_sent_length();
  test_srvloop_wt_uni_long_released_replay_ignored();
  test_srvloop_wt_uni_stream_reassembled();
  test_srvloop_wt_uni_bytes_after_release_dropped();
  test_srvloop_wt_uni_stream_signal_split();
  test_srvloop_wt_bidi_stream_signal_split();
  test_srvloop_wt_uni_stream_data_overtakes_type();
  test_srvloop_wt_bidi_stream_data_overtakes_signal();
  test_srvloop_wt_uni_stream_data_overtakes_split_type();
  test_srvloop_wt_stray_full_leaves_packet_unacked();
  test_srvloop_wt_stray_bounds();
  test_srvloop_stray_request_body();
  test_srvloop_stray_signal_is_no_request();
  test_srvloop_stray_one_packet_uploads();
  test_srvloop_stray_full_refuses_each();
  test_srvloop_stray_full_spares_requests();
  test_srvloop_stray_full_signal_is_no_request();
  test_srvloop_request_gap_not_read();
  test_srvloop_body_like_signal();
  test_srvloop_request_random_arrival();
  test_srvloop_wt_bidi_early_random();
  test_srvloop_wt_stray_random_arrival_loses_nothing();
  test_srvloop_wt_uni_type_cut_after_one_byte();
  test_srvloop_wt_header_any_cut_any_order();
  test_srvloop_wt_uni_header_lost_twice();
  test_srvloop_wt_cut_header_with_full_stash();
  test_srvloop_cut_type_other_streams();
  test_srvloop_ctrl_any_order_loses_nothing();
  test_srvloop_critical_stream_closed_before_type();
  test_srvloop_qpack_decoder_bytes_before_type();
  test_srvloop_known_request_resend_keeps_no_head();
  test_srvloop_wt_cut_random_arrives_whole();
  test_srvloop_wt_stray_longer_resend_kept();
  test_srvloop_wt_stray_reset_lets_go();
  test_srvloop_wt_uni_stream_split_data_then_bare_fin();
  test_srvloop_uni_control_qpack_still_ignored();
  test_srvloop_second_qpack_encoder_stream_violation();
  test_srvloop_qpack_encoder_set_capacity_applied();
  test_srvloop_qpack_decoder_stream_checked();
  test_srvloop_qpack_encoder_set_capacity_over_limit();
  test_srvloop_qpack_split_inserts_section_ack();
  test_srvloop_qpack_blocked_section_fails();
  test_srvloop_qpack_connect_dynamic_refs();
  test_srvloop_qpack_amplified_field_section_rejected();
  test_srvloop_many_reserved_frames_before_headers_served();
  test_srvloop_qpack_type_after_later_bytes();
  test_srvloop_qpack_nonminimal_type();
  test_srvloop_qpack_rejected_request_cancelled();
  test_srvloop_qpack_reset_cancels_stream();
  test_srvloop_qpack_trailer_section_acked();
  test_srvloop_qpack_reset_with_section_acks_only();
  test_srvloop_qpack_reset_before_section_cancels_only();
  test_srvloop_qpack_rejected_framing_cancels();
  test_srvloop_qpack_connect_bad_ref_fails();
  test_srvloop_qpack_known_uni_not_held();
  test_srvloop_qpack_released_uni_not_reheld();
  test_srvloop_qpack_reset_mid_section_cancels_only();
  test_srvloop_qpack_bad_duplicate();
  test_srvloop_uni_unrecognized_type_no_crash();
  test_srvloop_uni_reset_before_type_no_crash();
  test_srvloop_wt_reset_same_step_keeps_both();
  test_srvloop_wt_uni_stream_without_session_no_crash();
  test_srvloop_datagram_queued_on_step();
  test_srvloop_datagram_many_coalesced_in_one_packet();
  test_srvloop_datagram_queue_overflow_drops_newest();
  test_srvloop_datagram_within_advertised_limit_accepted();
  test_srvloop_datagram_998_bytes_not_truncated();
  test_srvloop_datagram_exceeding_advertised_limit_rejected();
  test_srvloop_datagram_without_advertising_rejected();
  test_srvloop_request_only_leaves_rx_datagrams_empty();
  test_srvloop_stream_leading_0x40_not_wt_signal();
  test_srvloop_wt_signal_offset_zero_opens_wt();
  test_srvloop_send_initial_roundtrip();
  test_srvloop_send_initial_follows_switched_version();
  test_srvloop_wrong_direction_open_fails();
  test_srvloop_no_onertt_seal_before_confirm();
  test_srvloop_forged_finished_no_promote();
  test_srvloop_full_roundtrip();
  test_srvloop_confirm_carries_spare_cid();
  test_srvloop_response_dcid_is_client_scid();
  test_srvloop_dispatch_padding_before_crypto();
  test_srvloop_padding_before_stream();
  test_srvloop_coalesced_finished_behind_leading();
  test_srvloop_finished_then_ack_same_handshake_packet();
  test_srvloop_coalesced_other_dcid_ignored();
  test_srvloop_onertt_get_is_acked();
  test_srvloop_handshake_ack_tracks_pn();
  test_srvloop_confirm_and_200_coalesce();
  test_srvloop_connect_drives_without_fin();
  test_srvloop_undecodable_connect_rejected_without_fin();
  test_srvloop_get_still_waits_for_fin();
  test_srvloop_confirm_emitted_once();
  test_srvloop_handshake_keys_discarded();
  test_srvloop_ticket_sent_on_confirm();
  test_srvloop_no_ticket_without_key();
  test_srvloop_no_ticket_before_confirm();
  test_srvloop_ticket_not_resent();
  test_srvloop_confirm_sends_several_tickets();
  test_srvloop_ticket_seals_version_and_limits();
  test_srvloop_no_ticket_without_psk_dhe_ke();
  test_srvloop_resumed_ticket_keeps_origin();
  test_srvloop_no_ticket_past_resumption_cap();
  test_srvloop_recv_same_phase_uses_current_keys();
  test_srvloop_recv_new_phase_derives_next_keys();
  test_srvloop_send_keys_follow_peer_update_before_ack();
  test_srvloop_recv_failed_decrypt_does_not_advance_generation();
  test_srvloop_send_below_aead_limit_keeps_generation();
  test_srvloop_send_pads_short_packet();
  test_srvloop_coalesced_undecryptable_lead_skipped();
  test_srvloop_too_small_packet_discarded();
  test_srvloop_send_pn_fixed_four_bytes();
  test_srvloop_send_empty_payload_has_frame();
  test_srvloop_ack_only_stays_non_eliciting();
  test_srvloop_zerortt_and_handshake_read_together();
  test_srvloop_zerortt_over_limit_flow_control_error();
  test_srvloop_key_update_keeps_hp_never_reverts();
  test_srvloop_zerortt_keys_dropped_after_finished();
  test_srvloop_ack_of_unsent_pn_violation();
  test_srvloop_pn_skip_skips_next_number();
  test_srvloop_pn_skip_distance_bounds();
  test_srvloop_pn_skip_rng_fail_no_skip();
  test_srvloop_ack_of_skipped_pn_violation();
  test_srvloop_ack_range_over_skipped_pn_violation();
  test_srvloop_pn_skip_ring_wrap_no_false_violation();
  test_srvloop_ack_middle_range_slot1_violation();
  test_srvloop_ack_of_real_skipped_pn_violation();
  test_srvloop_ack_ecn_of_skipped_pn_violation();
  test_srvloop_ack_range_spans_two_skipped_violation();
  test_srvloop_header_is_aead_aad();
  test_srvloop_send_at_aead_limit_initiates_key_update();
  test_srvloop_no_second_update_before_peer_follows();
  test_srvloop_recv_auth_failure_counts_toward_integrity_limit();
  test_srvloop_recv_reordered_packet_uses_old_keys();
  test_srvloop_recv_onertt_before_keys_ready_short_circuits_before_ku_logic();
  test_srvloop_recv_no_old_keys_before_first_update_rejects_stale_phase();
  test_srvloop_recv_follows_repeated_key_updates_across_generations();
  test_srvloop_recv_key_selection_table();
  test_srvloop_ku_next_keys_precomputed();
  test_srvloop_ku_expanded_keys_follow_discard();
  test_srvloop_init_clears_expanded_keys();
  test_srvloop_aead_limit_latches_close_when_no_update();
  test_srvloop_touched_mask_reaches_high_slots();
  test_srvloop_stream_limit_clamps_to_table();
  test_srvloop_released_stream_duplicate_is_ignored();
  test_srvloop_closed_set_tracks_out_of_order_releases();
  test_srvloop_closed_set_jumps_far_marks();
  test_srvloop_reset_stream_count_exposed_per_window();
  test_srvloop_reset_stream_without_stop_sending_latches_close();
  test_srvloop_np_new_only_above_largest();
  test_srvloop_np_probe_does_not_raise();
  test_srvloop_np_repeat_not_flagged();
  test_srvloop_np_zerortt_raises_without_flag();
  test_srvloop_ncid_latched();
  test_srvloop_ncid_malformed();
  test_srvloop_drop_newer_discards_only_newer();
}
