/* libFuzzer harness for what a WebRTC peer can put in an SRTP datagram: the
 * RTP header and its extension elements (RFC 3550 5.1, RFC 8285), RTCP
 * compounds with every reader of their packets (RFC 3550 6, RFC 4585 6,
 * RFC 8888), the VP8 and Opus payload formats (RFC 7741, RFC 7587), the
 * reorder buffer, and SRTP / SRTCP unprotect (RFC 3711, RFC 7714). Views
 * handed out must lie inside the input, a header that parses must write
 * back to one that parses the same, and a packet nobody protected must not
 * pass or leave state behind; else abort. Hosted build only -- mirrors
 * tests/run.c's unity-include style, but this file itself may use the
 * standard library since it lives outside src/. Seeds:
 * fuzz/corpus/fuzz_rtp/. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "app/webrtc/rtp/opuspl.c"
#include "app/webrtc/rtp/rtcp.c"
#include "app/webrtc/rtp/rtcp_ccfb_get.c"
#include "app/webrtc/rtp/rtcp_fb.c"
#include "app/webrtc/rtp/rtcp_get.c"
#include "app/webrtc/rtp/rtcp_put.c"
#include "app/webrtc/rtp/rtp.c"
#include "app/webrtc/rtp/rtp_ext.c"
#include "app/webrtc/rtp/rtpjb.c"
#include "app/webrtc/rtp/vp8pl.c"
#include "app/webrtc/srtp/srtp.c"
#include "app/webrtc/srtp/srtp_cm.c"
#include "app/webrtc/srtp/srtp_gcm.c"
#include "app/webrtc/srtp/srtp_open.c"
#include "app/webrtc/srtp/srtp_win.c"
#include "app/webrtc/srtp/srtp_xf.c"
#include "common/bytes/text/text.c"
#include "crypto/symmetric/aead/aes/aes.c"
#include "crypto/symmetric/aead/aes/aes_sbox.c"
#include "crypto/symmetric/aead/aes/aes_shift.c"
#include "crypto/symmetric/aead/gcm/gcm.c"
#include "crypto/symmetric/aead/gcm/gcm_ctr.c"
#include "crypto/symmetric/aead/gcm/gcm_key.c"
#include "crypto/symmetric/aead/gcm/gcm_open.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_aes.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_ctr.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_ghash.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_load.c"
#include "crypto/symmetric/aead/gcmx86/gcmx86_seal.c"
#include "crypto/symmetric/hash/hash/hmac_sha1.c"
#include "crypto/symmetric/hash/hash/sha1.c"

#define FZR_SLOTS 8

static void fzr_need(int ok) {
  if (!ok) {
    abort();
  }
}

static void fzr_inside(wired_span v, wired_span in) {
  fzr_need(v.n == 0 || (v.p >= in.p && v.p + v.n <= in.p + in.n));
}

static void fzr_exts(const rtp_hdr* h) {
  wired_span v;
  for (int id = 0; id < 256; id++) {
    if (rtp_ext_find(h, (u8)id, &v)) {
      fzr_inside(v, h->ext);
    }
  }
}

/* CSRCs, padding and an extension with profile 0 (which rtp_hdr uses for
 * none) are not written, so the octets may differ. */
static void fzr_rewrite(const rtp_hdr* h, size_t size) {
  u8*        b   = malloc(size + 1);
  wired_obuf out = obuf_of(b, size);
  rtp_hdr    r;
  fzr_need(b != 0 && rtp_write(h, &out) != 0);
  fzr_need(rtp_parse(wired_span_of(b, out.len), &r));
  fzr_need(r.pt == h->pt && r.marker == h->marker && r.seq == h->seq);
  fzr_need(r.ts == h->ts && r.ssrc == h->ssrc);
  fzr_need(r.ext.n == (h->ext_profile ? h->ext.n : 0));
  fzr_need(r.ext_profile == h->ext_profile);
  fzr_need(bytes_span_eq(r.payload, h->payload));
  free(b);
}

static void fzr_rtp(wired_span in) {
  rtp_hdr h;
  if (rtp_parse(in, &h)) {
    fzr_inside(h.ext, in);
    fzr_inside(h.payload, in);
    fzr_exts(&h);
    fzr_rewrite(&h, in.n);
  }
  fzr_need(opuspl_samples(in) <= OPUSPL_SAMPLES_MAX);
}

static void fzr_reports(const rtcp_pkt* p, wired_span in) {
  rtcp_sr    sr;
  rtcp_rb    rb;
  wired_span text;
  u32        ssrc = p->body.n >= 4 ? be_get_be32(p->body.p) : 0;
  (void)rtcp_get_sr(p, &sr);
  for (usz i = 0; i < 33; i++) {
    (void)rtcp_get_rb(p, i, &rb);
    (void)rtcp_get_bye(p, i, &ssrc);
  }
  if (rtcp_get_sdes(p, ssrc, RTCP_SDES_CNAME, &text)) {
    fzr_inside(text, in);
  }
  (void)rtcp_get_sender(p, &ssrc);
}

static void fzr_feedback(const rtcp_pkt* p, wired_span in) {
  rtcp_fb  fb;
  rtcp_fir fir;
  u32      pos = 0;
  u16      seq;
  if (rtcp_get_fb(p, p->pt, p->count, &fb)) {
    fzr_inside(fb.fci, in);
    for (usz n = 0; rtcp_nack_next(&fb, &pos, &seq); n++) {
      fzr_need(n < fb.fci.n / 4 * 17);
    }
    for (usz i = 0; rtcp_get_fir(&fb, i, &fir); i++) {
    }
  }
}

static void fzr_ccfb(const rtcp_pkt* p, wired_span in) {
  rtcp_cc_block  b;
  rtcp_cc_metric m;
  u32            rts;
  (void)rtcp_cc_time(p, &rts);
  for (usz off = 0; rtcp_cc_next(p, &off, &b);) {
    fzr_inside(b.metrics, in);
    for (usz i = 0; rtcp_cc_get(&b, i, &m); i++) {
    }
  }
}

static void fzr_rtcp(wired_span in) {
  rtcp_pkt p;
  usz      off = 0;
  int      ok  = rtcp_check(in, 1);
  fzr_need(ok || !rtcp_check(in, 0));
  while (rtcp_next(in, &off, &p)) {
    fzr_inside(p.body, in);
    fzr_reports(&p, in);
    fzr_feedback(&p, in);
    fzr_ccfb(&p, in);
  }
  fzr_need(!ok || off == in.n);
}

/* Small, so frames that do not fit are reachable. */
static u8         fzr_frame[64];
static vp8pl_rx   fzr_vp8;
static rtpjb      fzr_jb;
static rtpjb_slot fzr_slots[FZR_SLOTS];

typedef struct {
  int live;
  u16 seq;
} fzr_order;

static void fzr_on_frame(void* ctx, wired_span f, u32 ts, int key) {
  (void)ctx;
  (void)ts;
  fzr_need(f.p == fzr_frame && f.n <= sizeof fzr_frame);
  fzr_need(key == vp8pl_is_key(f));
}

/* Packets come out in order, and a hole is announced. */
static void fzr_on_rtp(void* ctx, const rtp_hdr* h, int gap) {
  fzr_order*       o = ctx;
  const vp8pl_sink s = {0, fzr_on_frame};
  if (o->live) {
    fzr_need(rtp_seq_diff(h->seq, o->seq) > 0);
    fzr_need(gap == (h->seq != (u16)(o->seq + 1)));
  }
  *o = (fzr_order){1, h->seq};
  vp8pl_rx_push(&fzr_vp8, h, gap, &s);
}

/* The input as a stream: per packet a step of the sequence number, flags
 * (marker, new timestamp, tick), a length, then that much payload. */
static void fzr_stream(const u8* p, size_t n) {
  fzr_order  o    = {0, 0};
  rtpjb_sink sink = {&o, fzr_on_rtp};
  rtp_hdr    h    = {0};
  u64        now  = 0;
  u8         b[RTP_FIXED_HDR + 31];
  rtpjb_init(&fzr_jb, fzr_slots, FZR_SLOTS, 20);
  vp8pl_rx_init(&fzr_vp8, wired_mspan_of(fzr_frame, sizeof fzr_frame));
  while (n >= 3) {
    usz        len = (usz)u64_min(p[2] & 31, n - 3);
    wired_obuf out = obuf_of(b, sizeof b);
    h.seq          = (u16)(h.seq + (signed char)p[0]);
    h.marker       = p[1] & 1;
    h.ts += p[1] >> 1 & 1;
    h.payload = wired_span_of(p + 3, len);
    now += p[1] >> 2;
    (void)rtp_write(&h, &out);
    rtpjb_push(&fzr_jb, now, wired_span_of(b, out.len), &sink);
    rtpjb_tick(&fzr_jb, now, &sink);
    fzr_need(fzr_jb.held < FZR_SLOTS);
    p += 3 + len;
    n -= 3 + len;
  }
}

static srtp fzr_tx;
static srtp fzr_rx;

/* The input as it is: its tag cannot be right. */
static void fzr_forged(const u8* data, size_t size) {
  u8* p = malloc(size + 1);
  usz n = size;
  fzr_need(p != 0);
  memcpy(p, data, size);
  fzr_need(!srtp_unprotect(&fzr_rx, p, &n) && n == size);
  memcpy(p, data, size);
  fzr_need(!srtcp_unprotect(&fzr_rx, p, &n) && n == size);
  fzr_need(fzr_rx.n == 0);
  free(p);
}

typedef int (*fzr_seal)(srtp* s, u8* p, usz* n, usz cap);
typedef int (*fzr_open)(srtp* s, u8* p, usz* n);

/* The input protected by us opens once, to the same octets. */
static void fzr_round(const u8* data, size_t size, fzr_seal seal, fzr_open op) {
  usz cap = size + SRTP_OVERHEAD_MAX, n = size;
  u8* p = malloc(cap);
  u8* q = malloc(cap);
  fzr_need(p != 0 && q != 0);
  memcpy(p, data, size);
  if (seal(&fzr_tx, p, &n, cap)) {
    usz m = n;
    memcpy(q, p, n);
    fzr_need(op(&fzr_rx, p, &n) && n == size && !memcmp(p, data, size));
    fzr_need(!op(&fzr_rx, q, &m));
  }
  free(p);
  free(q);
}

static void fzr_srtp(u16 profile, const u8* data, size_t size) {
  static const u8 key[16] = {1}, salt[SRTP_SALT_LEN] = {2};
  fzr_need(srtp_init(&fzr_tx, profile, key, salt));
  fzr_need(srtp_init(&fzr_rx, profile, key, salt));
  fzr_forged(data, size);
  fzr_round(data, size, srtp_protect, srtp_unprotect);
  fzr_round(data, size, srtcp_protect, srtcp_unprotect);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  u8* p = malloc(size ? size : 1);
  if (!p) {
    return 0;
  }
  memcpy(p, data, size);
  fzr_rtp(wired_span_of(p, size));
  fzr_rtcp(wired_span_of(p, size));
  fzr_stream(p, size);
  fzr_srtp(SRTP_PROFILE_CM80, p, size);
  fzr_srtp(SRTP_PROFILE_GCM128, p, size);
  free(p);
  return 0;
}
