/* libFuzzer harness for WebRTC peers: what strangers and a hostile browser
 * send after an offer was accepted. The input is records: an octet of flags,
 * a 2-byte length, and that many octets. Flags:
 *
 *   1, 2  which of four source addresses
 *   4     a check with the right password instead: the octets are its
 *         transaction ID and whether it nominates
 *   8     1 s passes, else 10 ms
 *   16    octets under the browser's keys: RTP, RTCP or an SCTP packet. The
 *         first one brings the peer up
 *
 * Without 16 the input proves no DTLS identity: nothing may be reported, no
 * address that was not nominated may get more than three times what it sent,
 * and all together neither; else abort. With or without, each peer must end
 * once and leave nothing. Random octets are the same in each run. Hosted
 * build only -- mirrors tests/run.c's unity-include style, but this file
 * itself may use the standard library since it lives outside src/. Seeds:
 * fuzz/corpus/fuzz_rtcpeer/, from captures of Chrome 159 and Firefox 152. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../tests/app/rtcsdp_offers.h"
#include "common/platform/rng/rng.h"

// clang-format off
#include "app/webrtc/dcep/rtcdc.c"
#include "app/webrtc/dcep/rtcdc_chan.c"
#include "app/webrtc/dcep/rtcdc_dcep.c"
#include "app/webrtc/dcep/rtcdc_ev.c"
#include "app/webrtc/ice/icelite.c"
#include "app/webrtc/ice/icelite_check.c"
#include "app/webrtc/ice/icelite_host.c"
#include "app/webrtc/ice/icelite_pair.c"
#include "app/webrtc/ice/icelite_path.c"
#include "app/webrtc/ice/icelite_reply.c"
#include "app/webrtc/peer/rtcpeer.c"
#include "app/webrtc/peer/rtcpeer_answer.c"
#include "app/webrtc/peer/rtcpeer_bind.c"
#include "app/webrtc/peer/rtcpeer_clash.c"
#include "app/webrtc/peer/rtcpeer_data.c"
#include "app/webrtc/peer/rtcpeer_dtls.c"
#include "app/webrtc/peer/rtcpeer_end.c"
#include "app/webrtc/peer/rtcpeer_fb.c"
#include "app/webrtc/peer/rtcpeer_hello.c"
#include "app/webrtc/peer/rtcpeer_ice.c"
#include "app/webrtc/peer/rtcpeer_in.c"
#include "app/webrtc/peer/rtcpeer_keep.c"
#include "app/webrtc/peer/rtcpeer_key.c"
#include "app/webrtc/peer/rtcpeer_line.c"
#include "app/webrtc/peer/rtcpeer_media.c"
#include "app/webrtc/peer/rtcpeer_member.c"
#include "app/webrtc/peer/rtcpeer_offer.c"
#include "app/webrtc/peer/rtcpeer_reoffer.c"
#include "app/webrtc/peer/rtcpeer_rep.c"
#include "app/webrtc/peer/rtcpeer_route.c"
#include "app/webrtc/peer/rtcpeer_rtcpin.c"
#include "app/webrtc/peer/rtcpeer_rtcpout.c"
#include "app/webrtc/peer/rtcpeer_rx.c"
#include "app/webrtc/peer/rtcpeer_tx.c"
#include "app/webrtc/rtp/opuspl.c"
#include "app/webrtc/rtp/rtcp.c"
#include "app/webrtc/rtp/rtcp_ccfb.c"
#include "app/webrtc/rtp/rtcp_ccfb_get.c"
#include "app/webrtc/rtp/rtcp_fb.c"
#include "app/webrtc/rtp/rtcp_get.c"
#include "app/webrtc/rtp/rtcp_put.c"
#include "app/webrtc/rtp/rtcptm.c"
#include "app/webrtc/rtp/rtp.c"
#include "app/webrtc/rtp/rtp_ext.c"
#include "app/webrtc/rtp/rtpjb.c"
#include "app/webrtc/rtp/rtpnack.c"
#include "app/webrtc/rtp/rtprx.c"
#include "app/webrtc/rtp/rtptx.c"
#include "app/webrtc/rtp/vp8pl.c"
#include "app/webrtc/sctp/sctp.c"
#include "app/webrtc/sctp/sctp_ack.c"
#include "app/webrtc/sctp/sctp_acked.c"
#include "app/webrtc/sctp/sctp_api.c"
#include "app/webrtc/sctp/sctp_cc.c"
#include "app/webrtc/sctp/sctp_collide.c"
#include "app/webrtc/sctp/sctp_cookie.c"
#include "app/webrtc/sctp/sctp_down.c"
#include "app/webrtc/sctp/sctp_drop.c"
#include "app/webrtc/sctp/sctp_fwd.c"
#include "app/webrtc/sctp/sctp_hb.c"
#include "app/webrtc/sctp/sctp_in.c"
#include "app/webrtc/sctp/sctp_initack.c"
#include "app/webrtc/sctp/sctp_lost.c"
#include "app/webrtc/sctp/sctp_param.c"
#include "app/webrtc/sctp/sctp_pkt.c"
#include "app/webrtc/sctp/sctp_rst.c"
#include "app/webrtc/sctp/sctp_rstout.c"
#include "app/webrtc/sctp/sctp_rstreq.c"
#include "app/webrtc/sctp/sctp_rtt.c"
#include "app/webrtc/sctp/sctp_rx.c"
#include "app/webrtc/sctp/sctp_rxblk.c"
#include "app/webrtc/sctp/sctp_rxmap.c"
#include "app/webrtc/sctp/sctp_rxmsg.c"
#include "app/webrtc/sctp/sctp_rxpurge.c"
#include "app/webrtc/sctp/sctp_rxq.c"
#include "app/webrtc/sctp/sctp_sackout.c"
#include "app/webrtc/sctp/sctp_setup.c"
#include "app/webrtc/sctp/sctp_stream.c"
#include "app/webrtc/sctp/sctp_t3.c"
#include "app/webrtc/sctp/sctp_tcb.c"
#include "app/webrtc/sctp/sctp_tx.c"
#include "app/webrtc/sctp/sctp_txq.c"
#include "app/webrtc/sdp/rtcsdp_answer.c"
#include "app/webrtc/sdp/rtcsdp_attr.c"
#include "app/webrtc/sdp/rtcsdp_lex.c"
#include "app/webrtc/sdp/rtcsdp_lines.c"
#include "app/webrtc/sdp/rtcsdp_mline.c"
#include "app/webrtc/sdp/rtcsdp_offer.c"
#include "app/webrtc/sdp/rtcsdp_put.c"
#include "app/webrtc/sdp/rtcsdp_rtp.c"
#include "app/webrtc/sdp/rtcsdp_section.c"
#include "app/webrtc/sdp/rtcsdp_settle.c"
#include "app/webrtc/sdp/rtcsdp_transport.c"
#include "app/webrtc/srtp/srtp.c"
#include "app/webrtc/srtp/srtp_cm.c"
#include "app/webrtc/srtp/srtp_gcm.c"
#include "app/webrtc/srtp/srtp_open.c"
#include "app/webrtc/srtp/srtp_win.c"
#include "app/webrtc/srtp/srtp_xf.c"
#include "app/webrtc/stun/stun.c"
#include "app/webrtc/stun/stun_mac.c"
#include "app/webrtc/stun/stun_srv.c"
#include "app/webrtc/stun/stun_write.c"
#include "common/bytes/crc/crc32.c"
#include "common/bytes/text/text.c"
#include "common/platform/debug/debug.c"
#include "crypto/asymmetric/ecc/cvecdsa/cvecdsa.c"
#include "crypto/asymmetric/ecc/cvecdsa/signed.c"
#include "crypto/asymmetric/ecc/ecdsasig/der_int.c"
#include "crypto/asymmetric/ecc/ecdsasig/sig_value.c"
#include "crypto/asymmetric/ecc/p256/ecdsa_verify.c"
#include "crypto/asymmetric/ecc/p256/p256_ecdhe.c"
#include "crypto/asymmetric/ecc/p256/p256_field.c"
#include "crypto/asymmetric/ecc/p256/p256_field_fe.c"
#include "crypto/asymmetric/ecc/p256/p256_field_fp.c"
#include "crypto/asymmetric/ecc/p256/p256_field_mont.c"
#include "crypto/asymmetric/ecc/p256/p256_field_p256.c"
#include "crypto/asymmetric/ecc/p256/p256_field_p256_fp.c"
#include "crypto/asymmetric/ecc/p256/p256_point.c"
#include "crypto/asymmetric/ecc/p256/p256_point_add.c"
#include "crypto/asymmetric/ecc/p256/p256_point_ec.c"
#include "crypto/asymmetric/ecc/p256/p256_point_fp.c"
#include "crypto/asymmetric/ecc/p256/p256_point_jac.c"
#include "crypto/asymmetric/ecc/p256fixed/p256fixed.c"
#include "crypto/asymmetric/ecc/p256fixed/p256fixed_table.c"
#include "crypto/asymmetric/ecc/p256sign/rfc6979.c"
#include "crypto/asymmetric/ecc/p256sign/sign.c"
#include "crypto/kdf/hkdf/hkdf.c"
#include "crypto/kdf/hkdf/hkdf_expand.c"
#include "crypto/pki/cert/certreq/certreq.c"
#include "crypto/pki/cert/selfcert/derenc.c"
#include "crypto/pki/encoding/asn1/der.c"
#include "crypto/pki/encoding/asn1/derseq.c"
#include "crypto/pki/encoding/asn1/derval.c"
#include "crypto/pki/encoding/x509/ec_pubkey.c"
#include "crypto/pki/encoding/x509/spki.c"
#include "crypto/pki/encoding/x509/x509.c"
#include "crypto/pki/encoding/x509/x509_cursor.c"
#include "crypto/pki/encoding/x509/x509_ext.c"
#include "crypto/pki/encoding/x509/x509_ext_crit.c"
#include "crypto/symmetric/aead/aes/aes.c"
#include "crypto/symmetric/aead/aes/aes_sbox.c"
#include "crypto/symmetric/aead/aes/aes_shift.c"
#include "crypto/symmetric/aead/gcm/gcm.c"
#include "crypto/symmetric/aead/gcm/gcm_ctr.c"
#include "crypto/symmetric/aead/gcm/gcm_gcm256.c"
#include "crypto/symmetric/aead/gcm/gcm_gcm256x86.c"
#include "crypto/symmetric/aead/gcm/gcm_key.c"
#include "crypto/symmetric/aead/gcm/gcm_open.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_aes.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_ctr.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_ghash.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_load.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_seal.c"
#include "crypto/symmetric/hash/hash/hmac.c"
#include "crypto/symmetric/hash/hash/hmac_sha1.c"
#include "crypto/symmetric/hash/hash/sha1.c"
#include "crypto/symmetric/hash/hash/sha256.c"
#include "crypto/symmetric/hash/hash/sha384.c"
#include "crypto/symmetric/hash/hash/sha512.c"
#include "crypto/symmetric/hash/hash/sha512_put.c"
#include "tls/dtls/dtls.c"
#include "tls/dtls/dtls12.c"
#include "tls/dtls/dtls12_hello.c"
#include "tls/dtls/dtls12_offer.c"
#include "tls/dtls/dtls13.c"
#include "tls/dtls/dtls13_flight.c"
#include "tls/dtls/dtls13_offer.c"
#include "tls/dtls/dtls_frag.c"
#include "tls/dtls/dtls_hello.c"
#include "tls/dtls/dtls_hs.c"
#include "tls/dtls/dtls_offer.c"
#include "tls/dtls/dtls_out.c"
#include "tls/dtls/dtls_peer.c"
#include "tls/dtls/dtls_post.c"
#include "tls/dtls/dtls_timer.c"
#include "tls/dtls/dtlsack.c"
#include "tls/dtls/dtlsfl.c"
#include "tls/dtls/dtlskdf.c"
#include "tls/dtls/dtlsmsg.c"
#include "tls/dtls/dtlsmsg_store.c"
#include "tls/dtls/dtlsrec.c"
#include "tls/dtls/dtlsrec_hdr13.c"
#include "tls/dtls/dtlsrec_v12.c"
#include "tls/dtls/dtlsrec_v13.c"
#include "tls/handshake/core/tls/cert.c"
#include "tls/handshake/core/tls/chguard.c"
#include "tls/handshake/core/tls/ext_algs.c"
#include "tls/handshake/core/tls/ext_keyshare.c"
#include "tls/handshake/core/tls/handshake.c"
#include "tls/handshake/core/tls/x25519.c"
#include "tls/handshake/core/tls/x25519_clamp.c"
#include "tls/handshake/core/tls/x25519_fe.c"
#include "tls/handshake/roles/sflight/certmsg.c"
// clang-format on

static wired_rtc      fz_r;
static wired_rtc_slot fz_slot[1];
static u64            fz_now, fz_rnd, fz_in[4], fz_out[4];
static int            fz_named[4], fz_known, fz_gone;

/* xorshift in place of getrandom(2): a crash must come again. */
int rng_bytes(u8* buf, usz len) {
  for (usz i = 0; i < len; i++) {
    fz_rnd ^= fz_rnd << 13;
    fz_rnd ^= fz_rnd >> 7;
    fz_rnd ^= fz_rnd << 17;
    buf[i] = (u8)(fz_rnd >> 32);
  }
  return 1;
}

static void fz_must(int ok) {
  if (!ok) {
    abort();
  }
}

/* ---- the application ---- */

static void fz_send(void* ctx, const rtcaddr* to, wired_span dg) {
  (void)ctx;
  fz_must(dg.n > 0 && dg.n <= WIRED_RTC_MTU && to->port < 4);
  fz_out[to->port] += dg.n;
}

static void fz_on_up(void* ctx, usz peer) {
  (void)ctx;
  fz_must(fz_known && peer == 0);
}

static void fz_on_gone(void* ctx, usz peer) {
  (void)ctx;
  fz_must(peer == 0 && fz_gone++ == 0);
}

static void fz_read(wired_span s) {
  static volatile u8 sink;
  for (usz i = 0; i < s.n; i++) {
    sink ^= s.p[i];
  }
}

static void fz_on_rtp(void* ctx, usz peer, usz m, const rtp_hdr* h) {
  (void)ctx;
  fz_must(fz_known && !fz_gone && m < RTCSDP_MEDIA_MAX);
  fz_read(h->payload);
  (void)wired_rtc_send_rtp(&fz_r, peer, m, h->ts, h->marker, h->payload);
}

static void fz_on_frame(void* ctx, usz peer, usz m, wired_span f, int key) {
  (void)ctx;
  (void)key;
  fz_must(fz_known && !fz_gone && m < RTCSDP_MEDIA_MAX);
  fz_read(f);
  (void)wired_rtc_send_rtp(
      &fz_r, peer, m, 1, 1, wired_span_of(f.p, u64_min(f.n, 1000)));
}

static void fz_on_keyreq(void* ctx, usz peer, usz m) {
  (void)ctx;
  fz_must(fz_known && !fz_gone);
  wired_rtc_ask_key(&fz_r, peer, m);
}

static void fz_on_msg(void* ctx, usz peer, int text, wired_span msg) {
  (void)ctx;
  fz_must(fz_known && !fz_gone);
  fz_read(msg);
  (void)wired_rtc_send_msg(&fz_r, peer, text, msg);
}

/* ---- records ---- */

static void fz_start(int firefox) {
  static const u8     priv[32]  = {1, 2, 3, 4};
  static const u8     cert[300] = {0x30, 0x82, 1, 0x28};
  static u8           ans[RTCSDP_ANSWER_MAX];
  const wired_rtc_cfg cfg = {
      .priv   = priv,
      .cert   = {cert, sizeof cert},
      .addr   = {{{192, 0, 2, 1}, 4433, 0}},
      .addr_n = 1,
      .send   = fz_send,
      .cb     = {
          .on_up     = fz_on_up,
          .on_gone   = fz_on_gone,
          .on_rtp    = fz_on_rtp,
          .on_frame  = fz_on_frame,
          .on_keyreq = fz_on_keyreq,
          .on_msg    = fz_on_msg}};
  const char* offer = firefox ? rtcsdpt_firefox : rtcsdpt_chrome;
  wired_obuf  o     = obuf_of(ans, sizeof ans);
  fz_slot[0].used   = 0;
  fz_slot[0].age    = 0;
  fz_rnd            = 0x9e3779b97f4a7c15u;
  fz_now            = 1000;
  fz_known = fz_gone = 0;
  memset(fz_in, 0, sizeof fz_in);
  memset(fz_out, 0, sizeof fz_out);
  memset(fz_named, 0, sizeof fz_named);
  fz_must(wired_rtc_init(&fz_r, &cfg, fz_slot, 1));
  fz_must(
      wired_rtc_accept(
          &fz_r, fz_now, wired_span_of((const u8*)offer, strlen(offer)), &o) ==
      0);
}

static rtcaddr fz_from(u8 flags) {
  return (rtcaddr){{198, 51, 100, 1}, flags & 3, 0};
}

/* In memory of exactly its size. */
static void fz_feed(u8 flags, const u8* b, usz n) {
  rtcaddr from = fz_from(flags);
  u8*     m    = malloc(n ? n : 1);
  fz_must(m != 0);
  memcpy(m, b, n);
  fz_in[flags & 3] += n;
  wired_rtc_on_udp(&fz_r, fz_now, &from, wired_mspan_of(m, n));
  free(m);
}

static void fz_check(u8 flags, const u8* b, usz n) {
  const icelite* a        = &fz_slot[0].g.ice;
  u8             tx[13]   = {0};
  u8             user[10] = {0};
  u8             out[200];
  wired_obuf     o = obuf_of(out, sizeof out);
  stun_w         w;
  memcpy(tx, b, n < 13 ? n : 13);
  memcpy(user, icelite_ufrag(a).p, 8);
  user[8] = ':';
  stun_w_open(&w, &o, STUN_BINDING_REQUEST, tx);
  stun_w_attr(&w, STUN_USERNAME, wired_span_of(user, 9));
  if (tx[12] & 1) {
    stun_w_attr(&w, STUN_USE_CANDIDATE, wired_span_of(0, 0));
    fz_named[flags & 3] = 1;
  }
  stun_w_mac(&w, STUN_MESSAGE_INTEGRITY, icelite_pwd(a));
  fz_must(stun_w_close(&w));
  fz_feed(flags, out, o.len);
}

static void fz_come_up(rtcpeer* p) {
  static const u8 key[16] = {1}, salt[14] = {2};
  rtcaddr         at;
  if (p->g.up || !icelite_selected(&p->g.ice, &at)) {
    return;
  }
  fz_known = 1;
  (void)srtp_init(&p->g.in, SRTP_PROFILE_CM80, key, salt);
  (void)srtp_init(&p->g.out, SRTP_PROFILE_CM80, key, salt);
  rtcpeer_up(p);
}

static void fz_plain(const u8* b, usz n) {
  rtcpeer*   p = &fz_slot[0];
  u8*        m = malloc(n ? n : 1);
  wired_span s = wired_span_of(m, n);
  fz_must(m != 0);
  memcpy(m, b, n);
  if (p->used && rtcpeer_begin(p)) {
    fz_come_up(p);
    if (!p->g.up) {
    } else if (n == 0 || b[0] < 128 || b[0] > 191) {
      rtcpeer_data_in(p, s);
    } else {
      rtcpeer_plains[rtp_is_rtcp(s)](p, s);
    }
  }
  if (p->used) {
    rtcpeer_end(p);
  }
  free(m);
}

static void fz_record(u8 flags, const u8* b, usz n) {
  if (!fz_slot[0].used) {
    fz_feed(flags, b, n);
  } else if (flags & 16) {
    fz_plain(b, n);
  } else if (flags & 4) {
    fz_check(flags, b, n);
  } else {
    fz_feed(flags, b, n);
  }
}

/* ---- what must hold ---- */

static void fz_bounded(void) {
  u64 in = 0, out = 0;
  for (int i = 0; i < 4; i++) {
    in += fz_in[i];
    out += fz_out[i];
    fz_must(fz_known || fz_named[i] || fz_out[i] <= 3 * fz_in[i]);
  }
  fz_must(fz_known || out <= 3 * in);
}

static void fz_end(void) {
  const u8* g = (const u8*)&fz_slot[0].g;
  u8        d = 0;
  wired_rtc_stop(&fz_r, fz_now);
  for (usz i = 0; i < sizeof fz_slot[0].g; i++) {
    d |= g[i];
  }
  fz_must(d == 0 && fz_gone == 1 && !fz_slot[0].used);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fz_start(size > 0 && data[0] & 1);
  for (usz at = 1; at + 3 <= size;) {
    u8  flags = data[at];
    usz n     = be_get_be16(data + at + 1);
    at += 3;
    n = n < size - at ? n : size - at;
    fz_now += flags & 8 ? 1000 : 10;
    fz_record(flags, data + at, n);
    wired_rtc_tick(&fz_r, fz_now);
    fz_bounded();
    at += n;
  }
  fz_end();
  return 0;
}
