#include "app/webrtc/sdp/rtcsdp_impl.h"
#include "common/platform/debug/debug.h"

/* Writing the parts of an answer. Once something did not fit, w->full stays
 * set and the caller undoes the rest. */

void rtcsdp_put(rtcsdp_w* w, wired_span s) {
  if (!obuf_fits(w->out, s.n)) {
    w->full = 1;
    return;
  }
  (void)wired_obuf_put(w->out, s);
}

void rtcsdp_puts(rtcsdp_w* w, const char* s) {
  rtcsdp_put(w, wired_span_cstr(s));
}

void rtcsdp_putn(rtcsdp_w* w, u64 v) {
  char             d[20];
  usz              n  = 0;
  wired_fmt_u64_in in = {v, 1};
  wired_fmt_u64(d, &n, &in);
  rtcsdp_put(w, wired_span_of((const u8*)d, n));
}

/* "a=name:" value CRLF. */
void rtcsdp_put_attr(rtcsdp_w* w, const char* head, wired_span v) {
  rtcsdp_puts(w, head);
  rtcsdp_put(w, v);
  rtcsdp_puts(w, "\r\n");
}

void rtcsdp_put_num(rtcsdp_w* w, const char* head, u64 v) {
  rtcsdp_puts(w, head);
  rtcsdp_putn(w, v);
  rtcsdp_puts(w, "\r\n");
}

static void rtcsdp_put_hex(rtcsdp_w* w, u32 v) {
  static const u8 digits[] = "0123456789ABCDEF";
  rtcsdp_put(w, wired_span_of(&digits[v & 15], 1));
}

/* Upper case, colons between (RFC 8122 5). */
void rtcsdp_put_fp(rtcsdp_w* w, const u8 fp[32]) {
  rtcsdp_puts(w, "a=fingerprint:sha-256 ");
  for (usz i = 0; i < 32; i++) {
    rtcsdp_puts(w, i ? ":" : "");
    rtcsdp_put_hex(w, fp[i] >> 4);
    rtcsdp_put_hex(w, fp[i]);
  }
  rtcsdp_puts(w, "\r\n");
}

static u32 rtcsdp_hex_len(u32 v) {
  u32 n = 1;
  while (v >>= 4) {
    n++;
  }
  return n;
}

static void rtcsdp_put_hex16(rtcsdp_w* w, u32 v) {
  for (u32 n = rtcsdp_hex_len(v); n; n--) {
    rtcsdp_put_hex(w, v >> 4 * (n - 1));
  }
}

static void rtcsdp_put_group_at(rtcsdp_w* w, const rtcaddr* a, usz i) {
  static const char* const seps[] = {".", ":"};
  rtcsdp_puts(w, i ? seps[a->v6] : "");
  if (a->v6) {
    rtcsdp_put_hex16(w, be_get_be16(a->addr + 2 * i));
  } else {
    rtcsdp_putn(w, a->addr[i]);
  }
}

/* Dotted IPv4, or all eight groups of IPv6 (RFC 4291 2.2 form 1). */
void rtcsdp_put_ip(rtcsdp_w* w, const rtcaddr* a) {
  usz n = a->v6 ? 8 : 4;
  for (usz i = 0; i < n; i++) {
    rtcsdp_put_group_at(w, a, i);
  }
}

/* Host candidates, the first preferred (RFC 8445 5.1.2.1). */
void rtcsdp_put_cands(rtcsdp_w* w) {
  for (usz i = 0; i < w->l->cand_n; i++) {
    const rtcaddr* a = &w->l->cand[i];
    rtcsdp_puts(w, "a=candidate:");
    rtcsdp_putn(w, i + 1);
    rtcsdp_puts(w, " 1 udp ");
    rtcsdp_putn(w, (126u << 24) + ((65535u - i) << 8) + 255u);
    rtcsdp_puts(w, " ");
    rtcsdp_put_ip(w, a);
    rtcsdp_puts(w, " ");
    rtcsdp_putn(w, a->port);
    rtcsdp_puts(w, " typ host\r\n");
  }
  rtcsdp_puts(w, "a=end-of-candidates\r\n");
}
