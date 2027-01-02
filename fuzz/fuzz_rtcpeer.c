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
 *   32    another offer: an octet of what it does with o= and ICE, then one
 *         for each section. One that is refused must leave the peer as it was
 *
 * Without 16 the input proves no DTLS identity: nothing may be reported, no
 * address that was not nominated may get more than three times what it sent,
 * and all together neither; else abort. With 16, each RTP and RTCP datagram
 * must open at the browser, no number may be used for two packets, and an SR
 * must count the packets that left. With or without, each peer must end
 * once and leave nothing. Random octets are the same in each run. Hosted
 * build only -- mirrors tests/run.c's unity-include style, but this file
 * itself may use the standard library since it lives outside src/. Seeds:
 * fuzz/corpus/fuzz_rtcpeer/, from captures of Chrome 159 and Firefox 152. */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../tests/app/rtcsdp_offers.h"
#include "common/platform/rng/rng.h"

// clang-format off
#include "app/webrtc/cc/rcbreak.c"
#include "app/webrtc/cc/rcbreak_cong.c"
#include "app/webrtc/cc/rcmath.c"
#include "app/webrtc/cc/rcnada.c"
#include "app/webrtc/cc/rcnada_loss.c"
#include "app/webrtc/cc/rcnada_rate.c"
#include "app/webrtc/cc/rcrate.c"
#include "app/webrtc/cc/rcsent.c"
#include "app/webrtc/cc/rctfrc.c"
#include "app/webrtc/dcep/rtcdc.c"
#include "app/webrtc/dcep/rtcdc_chan.c"
#include "app/webrtc/dcep/rtcdc_dcep.c"
#include "app/webrtc/dcep/rtcdc_ev.c"
#include "app/webrtc/dcep/rtcdc_part.c"
#include "app/webrtc/ice/icelite.c"
#include "app/webrtc/ice/icelite_check.c"
#include "app/webrtc/ice/icelite_host.c"
#include "app/webrtc/ice/icelite_pair.c"
#include "app/webrtc/ice/icelite_path.c"
#include "app/webrtc/ice/icelite_reply.c"
#include "app/webrtc/peer/rtcpeer.c"
#include "app/webrtc/peer/rtcpeer_answer.c"
#include "app/webrtc/peer/rtcpeer_bind.c"
#include "app/webrtc/peer/rtcpeer_cc.c"
#include "app/webrtc/peer/rtcpeer_cc_admit.c"
#include "app/webrtc/peer/rtcpeer_cc_api.c"
#include "app/webrtc/peer/rtcpeer_cc_brk.c"
#include "app/webrtc/peer/rtcpeer_cc_budget.c"
#include "app/webrtc/peer/rtcpeer_cc_bw.c"
#include "app/webrtc/peer/rtcpeer_cc_cap.c"
#include "app/webrtc/peer/rtcpeer_cc_cut.c"
#include "app/webrtc/peer/rtcpeer_cc_est.c"
#include "app/webrtc/peer/rtcpeer_cc_fb.c"
#include "app/webrtc/peer/rtcpeer_cc_gen.c"
#include "app/webrtc/peer/rtcpeer_cc_leave.c"
#include "app/webrtc/peer/rtcpeer_cc_limit.c"
#include "app/webrtc/peer/rtcpeer_cc_q.c"
#include "app/webrtc/peer/rtcpeer_cc_rr.c"
#include "app/webrtc/peer/rtcpeer_cc_sdes.c"
#include "app/webrtc/peer/rtcpeer_cc_tcc.c"
#include "app/webrtc/peer/rtcpeer_cfg.c"
#include "app/webrtc/peer/rtcpeer_change.c"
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
#include "app/webrtc/peer/rtcpeer_qos.c"
#include "app/webrtc/peer/rtcpeer_reoffer.c"
#include "app/webrtc/peer/rtcpeer_rep.c"
#include "app/webrtc/peer/rtcpeer_route.c"
#include "app/webrtc/peer/rtcpeer_rtcpin.c"
#include "app/webrtc/peer/rtcpeer_rtcpout.c"
#include "app/webrtc/peer/rtcpeer_rx.c"
#include "app/webrtc/peer/rtcpeer_rxset.c"
#include "app/webrtc/peer/rtcpeer_tx.c"
#include "app/webrtc/rtp/opuspl.c"
#include "app/webrtc/rtp/rtcp.c"
#include "app/webrtc/rtp/rtcp_ccfb.c"
#include "app/webrtc/rtp/rtcp_ccfb_get.c"
#include "app/webrtc/rtp/rtcp_cclog.c"
#include "app/webrtc/rtp/rtcp_fb.c"
#include "app/webrtc/rtp/rtcp_get.c"
#include "app/webrtc/rtp/rtcp_put.c"
#include "app/webrtc/rtp/rtcp_remb.c"
#include "app/webrtc/rtp/rtcp_tcc.c"
#include "app/webrtc/rtp/rtcp_tcc_put.c"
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
#include "app/webrtc/sctp/sctp_fwdin.c"
#include "app/webrtc/sctp/sctp_hb.c"
#include "app/webrtc/sctp/sctp_in.c"
#include "app/webrtc/sctp/sctp_initack.c"
#include "app/webrtc/sctp/sctp_lost.c"
#include "app/webrtc/sctp/sctp_param.c"
#include "app/webrtc/sctp/sctp_pkt.c"
#include "app/webrtc/sctp/sctp_pmtu.c"
#include "app/webrtc/sctp/sctp_relieve.c"
#include "app/webrtc/sctp/sctp_rst.c"
#include "app/webrtc/sctp/sctp_rstask.c"
#include "app/webrtc/sctp/sctp_rstout.c"
#include "app/webrtc/sctp/sctp_rstreq.c"
#include "app/webrtc/sctp/sctp_rtt.c"
#include "app/webrtc/sctp/sctp_rx.c"
#include "app/webrtc/sctp/sctp_rxblk.c"
#include "app/webrtc/sctp/sctp_rxmap.c"
#include "app/webrtc/sctp/sctp_rxmsg.c"
#include "app/webrtc/sctp/sctp_rxorder.c"
#include "app/webrtc/sctp/sctp_rxpart.c"
#include "app/webrtc/sctp/sctp_rxpurge.c"
#include "app/webrtc/sctp/sctp_rxq.c"
#include "app/webrtc/sctp/sctp_sackout.c"
#include "app/webrtc/sctp/sctp_sched.c"
#include "app/webrtc/sctp/sctp_setup.c"
#include "app/webrtc/sctp/sctp_stream.c"
#include "app/webrtc/sctp/sctp_t3.c"
#include "app/webrtc/sctp/sctp_tcb.c"
#include "app/webrtc/sctp/sctp_tx.c"
#include "app/webrtc/sctp/sctp_txadd.c"
#include "app/webrtc/sctp/sctp_txq.c"
#include "app/webrtc/sctp/sctp_txsent.c"
#include "app/webrtc/sdp/rtcsdp_answer.c"
#include "app/webrtc/sdp/rtcsdp_attr.c"
#include "app/webrtc/sdp/rtcsdp_bw.c"
#include "app/webrtc/sdp/rtcsdp_ext.c"
#include "app/webrtc/sdp/rtcsdp_lex.c"
#include "app/webrtc/sdp/rtcsdp_lines.c"
#include "app/webrtc/sdp/rtcsdp_ls.c"
#include "app/webrtc/sdp/rtcsdp_mline.c"
#include "app/webrtc/sdp/rtcsdp_offer.c"
#include "app/webrtc/sdp/rtcsdp_param.c"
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
#include "tls/dtls/dtls_cookie.c"
#include "tls/dtls/dtls_cookie13.c"
#include "tls/dtls/dtls_frag.c"
#include "tls/dtls/dtls_hello.c"
#include "tls/dtls/dtls_hs.c"
#include "tls/dtls/dtls_offer.c"
#include "tls/dtls/dtls_out.c"
#include "tls/dtls/dtls_peer.c"
#include "tls/dtls/dtls_post.c"
#include "tls/dtls/dtls_timer.c"
#include "tls/dtls/dtlsack.c"
#include "tls/dtls/dtlsck.c"
#include "tls/dtls/dtlsfl.c"
#include "tls/dtls/dtlsfl_timer.c"
#include "tls/dtls/dtlskdf.c"
#include "tls/dtls/dtlsmsg.c"
#include "tls/dtls/dtlsmsg_store.c"
#include "tls/dtls/dtlspair.c"
#include "tls/dtls/dtlsrec.c"
#include "tls/dtls/dtlsrec_hdr13.c"
#include "tls/dtls/dtlsrec_v12.c"
#include "tls/dtls/dtlsrec_v13.c"
#include "tls/handshake/core/hrr/hrr_build.c"
#include "tls/handshake/core/tls/cert.c"
#include "tls/handshake/core/tls/chguard.c"
#include "tls/handshake/core/tls/ext_algs.c"
#include "tls/handshake/core/tls/ext_block.c"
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

/* ---- the browser's side ---- */

/* The keys both directions use here. */
static const u8 fz_key[16] = {1}, fz_salt[14] = {2};
static srtp     fz_cli;

/* A packet that came, by SSRC and number. */
typedef struct {
  u32 run, ssrc, sum;
  u16 seq;
} fz_pkt;

#define FZ_PKTS (1u << 18)
static fz_pkt fz_got[FZ_PKTS];
static u32    fz_run; /* entries of earlier inputs are empty */
static usz    fz_got_n;

/* What came of one stream. */
static struct {
  u32 ssrc, packets, octets;
} fz_strm[SRTP_SSRC_MAX];
static usz fz_strm_n;

static void fz_cli_start(void) {
  fz_run++;
  fz_got_n = fz_strm_n = 0;
  (void)srtp_init(&fz_cli, SRTP_PROFILE_CM80, fz_key, fz_salt);
}

static u32 fz_sum(wired_span s) {
  u32 h = 2166136261u;
  for (usz i = 0; i < s.n; i++) {
    h = (h ^ s.p[i]) * 16777619u;
  }
  return h;
}

/* The entry of the packet, or the free one where it goes. */
static fz_pkt* fz_pkt_at(u32 ssrc, u16 seq) {
  u32 i = (ssrc * 2654435761u + seq * 40503u) % FZ_PKTS;
  while (fz_got[i].run == fz_run &&
         (fz_got[i].ssrc != ssrc || fz_got[i].seq != seq)) {
    i = (i + 1) % FZ_PKTS;
  }
  return &fz_got[i];
}

static usz fz_strm_of(u32 ssrc) {
  usz i = 0;
  while (i < fz_strm_n && fz_strm[i].ssrc != ssrc) {
    i++;
  }
  return i;
}

static void fz_count(const rtp_hdr* h) {
  usz i = fz_strm_of(h->ssrc);
  fz_must(i < SRTP_SSRC_MAX);
  if (i == fz_strm_n) {
    fz_strm_n++;
    fz_strm[i].ssrc    = h->ssrc;
    fz_strm[i].packets = fz_strm[i].octets = 0;
  }
  fz_strm[i].packets++;
  fz_strm[i].octets += (u32)h->payload.n;
}

/* A packet is sent again octet for octet: another one under its number would
 * repeat an IV (RFC 3711 9.1). */
static void fz_open_rtp(wired_span dg, u8* b, usz n) {
  rtp_hdr h;
  u32     sum = fz_sum(dg);
  fz_pkt* k;
  fz_must(rtp_parse(dg, &h));
  k = fz_pkt_at(h.ssrc, h.seq);
  if (k->run == fz_run) {
    fz_must(k->sum == sum);
    return;
  }
  fz_must(++fz_got_n < FZ_PKTS / 2);
  *k = (fz_pkt){fz_run, h.ssrc, sum, h.seq};
  fz_must(srtp_unprotect(&fz_cli, b, &n));
  fz_must(rtp_parse(wired_span_of(b, n), &h));
  fz_count(&h);
}

/* RFC 3550 6.4.1 */
static void fz_check_sr(const rtcp_pkt* k) {
  rtcp_sr sr;
  usz     i;
  if (!rtcp_get_sr(k, &sr)) {
    return;
  }
  i = fz_strm_of(sr.ssrc);
  fz_must(i < fz_strm_n);
  fz_must(sr.packets == fz_strm[i].packets);
  fz_must(sr.octets == fz_strm[i].octets);
}

static void fz_open_rtcp(u8* b, usz n) {
  rtcp_pkt k;
  usz      off = 0;
  fz_must(srtcp_unprotect(&fz_cli, b, &n));
  while (rtcp_next(wired_span_of(b, n), &off, &k)) {
    fz_check_sr(&k);
  }
}

static void fz_open(wired_span dg) {
  u8 b[WIRED_RTC_SEND_MAX];
  memcpy(b, dg.p, dg.n);
  if (rtp_is_rtcp(dg)) {
    fz_open_rtcp(b, dg.n);
  } else {
    fz_open_rtp(dg, b, dg.n);
  }
}

/* ---- the application ---- */

static void fz_send(void* ctx, const rtcaddr* to, u8 dscp, wired_span dg) {
  (void)ctx;
  fz_must(dscp < 64);
  fz_must(dg.n > 0 && dg.n <= WIRED_RTC_SEND_MAX && to->port < 4);
  fz_out[to->port] += dg.n;
  if (dg.p[0] >= 128 && dg.p[0] < 192) {
    fz_must(fz_known);
    fz_open(dg);
  }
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

/* A frame goes out again in packets. Its last octet tells how many, and how
 * many numbers are left out after each: so video waits. */
static void fz_relay(usz peer, usz m, wired_span f) {
  u8  b[1001] = {0x10}; /* RFC 7741 4.2: the start of a partition */
  u8  how     = f.p[f.n - 1];
  usz n       = u64_min(f.n, 1000);
  memcpy(b + 1, f.p, n);
  for (int i = 0; i <= (how & 31); i++) {
    (void)wired_rtc_send_rtp(
        &fz_r, peer, m, 1, i == (how & 31), wired_span_of(b, n + 1));
    b[0] = 0;
    for (int k = 0; k < how >> 5; k++) {
      wired_rtc_skip_seq(&fz_r, peer, m);
    }
  }
}

static void fz_on_frame(void* ctx, usz peer, usz m, wired_span f, int key) {
  (void)ctx;
  (void)key;
  fz_must(fz_known && !fz_gone && m < RTCSDP_MEDIA_MAX);
  fz_read(f);
  if (f.n) {
    fz_relay(peer, m, f);
  }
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
  rtcaddr at;
  if (p->g.up || !icelite_selected(&p->g.ice, &at)) {
    return;
  }
  fz_known = 1;
  fz_cli_start();
  (void)srtp_init(&p->g.in, SRTP_PROFILE_CM80, fz_key, fz_salt);
  (void)srtp_init(&p->g.out, SRTP_PROFILE_CM80, fz_key, fz_salt);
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

/* ---- another offer ---- */

static char fz_sdp[20000];
static usz  fz_sdp_n;

static void fz_put(const char* fmt, ...) {
  va_list a;
  va_start(a, fmt);
  fz_sdp_n +=
      (usz)vsnprintf(fz_sdp + fz_sdp_n, sizeof fz_sdp - fz_sdp_n, fmt, a);
  va_end(a);
  fz_must(fz_sdp_n < sizeof fz_sdp);
}

static void fz_put_ice(const rtcpeer* p, u8 how) {
  const icelite_remote* r = &p->g.ice.remote;
  fz_put("a=ice-options:%s\r\n", how & 16 ? "ice2" : "trickle");
  fz_put("a=ice-ufrag:%.*s%s\r\n", r->ufrag_n, r->ufrag, how & 8 ? "x" : "");
  fz_put("a=ice-pwd:%.*s\r\na=fingerprint:sha-256 ", r->pwd_n, r->pwd);
  for (int i = 0; i < 32; i++) {
    fz_put(i ? ":%02X" : "%02X", p->g.peer_fp[i]);
  }
  fz_put("\r\na=setup:actpass\r\n");
}

/* k: 0-1 kind, 2 rejected, 3-4 direction, 5 another mid, 6 another number, 7
 * NACK */
static void fz_put_section(u8 k, unsigned i) {
  static const char* const dir[4] = {
      "sendrecv", "sendonly", "recvonly", "inactive"};
  int      port = k & 4 ? 0 : 9;
  unsigned mid = i + (k & 32 ? 20 : 0), pt = k & 64 ? 112 : 111;
  if ((k & 3) == 3) {
    fz_put(
        "m=application %d UDP/DTLS/SCTP webrtc-datachannel\r\n"
        "c=IN IP4 0.0.0.0\r\na=mid:%u\r\na=sctp-port:%u\r\n",
        port, mid, k & 64 ? 5002 : 5000);
    return;
  }
  pt -= (k & 3) == 1 ? 10 : 0;
  fz_put(
      "m=%s %d UDP/TLS/RTP/SAVPF %u\r\nc=IN IP4 0.0.0.0\r\na=mid:%u\r\n"
      "a=rtcp-mux\r\na=%s\r\na=rtpmap:%u %s\r\n",
      (k & 3) == 1 ? "video" : "audio", port, pt, mid, dir[k >> 3 & 3], pt,
      (k & 3) == 1 ? "VP8/90000" : "opus/48000/2");
  if (k & 128) {
    fz_put("a=rtcp-fb:%u nack\r\n", pt);
  }
}

static void fz_offer_again(const rtcpeer* p, const u8* b, usz n) {
  u8 how   = n ? b[0] : 0;
  fz_sdp_n = 0;
  n        = n > 1 ? n - 1 : 0;
  fz_put(
      "v=0\r\no=- %llu %llu IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
      "a=group:BUNDLE",
      (unsigned long long)p->g.offer_id,
      (unsigned long long)p->g.offer_ver + (how & 3));
  for (usz i = 0; i < n; i++) {
    if (!(b[1 + i] & 4)) {
      fz_put(" %u", (unsigned)i + (b[1 + i] & 32 ? 20 : 0));
    }
  }
  fz_put("\r\n");
  fz_put_ice(p, how);
  for (usz i = 0; i < n; i++) {
    fz_put_section(b[1 + i], (unsigned)i);
  }
}

static void fz_reoffer(const u8* b, usz n) {
  static u8          ans[RTCSDP_ANSWER_MAX];
  static rtcpeer_gen was;
  rtcpeer*           p = &fz_slot[0];
  wired_obuf         o = obuf_of(ans, n && b[0] & 4 ? 700 : sizeof ans);
  fz_offer_again(p, b, n < 20 ? n : 20);
  memcpy(&was, &p->g, sizeof was);
  if (!wired_rtc_reoffer(
          &fz_r, fz_now, (usz)p->age * WIRED_RTC_PEERS_MAX,
          wired_span_of((const u8*)fz_sdp, fz_sdp_n), &o)) {
    fz_must(o.len == 0);
    fz_must(!p->used || !memcmp(&was, &p->g, sizeof was));
  }
}

static void fz_record(u8 flags, const u8* b, usz n) {
  if (!fz_slot[0].used) {
    fz_feed(flags, b, n);
  } else if (flags & 32) {
    fz_reoffer(b, n);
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
