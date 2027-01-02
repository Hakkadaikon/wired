#include "app/webrtc/sdp/rtcsdp_impl.h"
#include "common/bytes/util/lines.h"
#include "common/bytes/util/uri.h"

wired_span rtcsdp_word(wired_span s, usz* off) {
  usz b = *off;
  usz e = bytes_find(s, b, ' ');
  *off  = e + 1;
  return b < s.n ? bytes_sub(s, b, e) : wired_span_of(s.p, 0);
}

usz rtcsdp_words(wired_span s) {
  usz off = 0, n = 0;
  while (off <= s.n) {
    if (!rtcsdp_word(s, &off).n) {
      return 0;
    }
    n++;
  }
  return n;
}

int rtcsdp_all(wired_span s, int (*ok)(u8 c)) {
  usz i = 0;
  while (i < s.n && ok(s.p[i])) {
    i++;
  }
  return i == s.n;
}

static int rtcsdp_digit(u8 c) { return ascii_dec(c) >= 0; }

int rtcsdp_digits(wired_span s) { return s.n && rtcsdp_all(s, rtcsdp_digit); }

/* *v = *v * 10 + d, unless that is over max. */
static int rtcsdp_digit_in(u64* v, u64 d, u64 max) {
  if (d > max || *v > (max - d) / 10) {
    return 0;
  }
  *v = *v * 10 + d;
  return 1;
}

static int rtcsdp_value(wired_span s, u64 max, u64* v) {
  usz i = 0;
  while (i < s.n && rtcsdp_digit_in(v, (u64)ascii_dec(s.p[i]), max)) {
    i++;
  }
  return i == s.n;
}

int rtcsdp_num(wired_span s, u64 max, u64* out) {
  u64 v = 0;
  if (!rtcsdp_digits(s) || !rtcsdp_value(s, max, &v)) {
    return 0;
  }
  *out = v;
  return 1;
}

static int rtcsdp_visible_char(u8 c) { return c > 0x20 && c < 0x7f; }

static int rtcsdp_token_char(u8 c) {
  return rtcsdp_visible_char(c) && !bytes_in("\"(),/:;<=>?@[\\]", c);
}

int rtcsdp_token(wired_span s) {
  return s.n && rtcsdp_all(s, rtcsdp_token_char);
}

int rtcsdp_visible(wired_span s) { return rtcsdp_all(s, rtcsdp_visible_char); }

static int rtcsdp_line_char(u8 c) { return c == ' ' || rtcsdp_visible_char(c); }

usz rtcsdp_visible_words(wired_span s) {
  return rtcsdp_all(s, rtcsdp_line_char) ? rtcsdp_words(s) : 0;
}

wired_span rtcsdp_before(wired_span s, u8 c) {
  return bytes_sub(s, 0, bytes_find(s, 0, c));
}

wired_span rtcsdp_after(wired_span s, u8 c) {
  usz at = bytes_find(s, 0, c);
  return at < s.n ? bytes_sub(s, at + 1, s.n) : wired_span_of(s.p, 0);
}

static int rtcsdp_cr_ended(wired_span l) { return l.n && l.p[l.n - 1] == '\r'; }

wired_span rtcsdp_line(wired_span s, usz* off) {
  wired_span l = bytes_next_line(s, off);
  return rtcsdp_cr_ended(l) ? bytes_sub(l, 0, l.n - 1) : l;
}

int rtcsdp_fmt_at(wired_span fmts, u64 pt) {
  usz off = 0;
  for (int i = 0; off < fmts.n; i++) {
    u64 v = 128;
    (void)rtcsdp_num(rtcsdp_word(fmts, &off), 127, &v);
    if (v == pt) {
      return i;
    }
  }
  return -1;
}

int rtcsdp_lead_num(wired_span v, u64 max, u64* out, wired_span* rest) {
  *rest = rtcsdp_after(v, ' ');
  return rest->n && rtcsdp_num(rtcsdp_before(v, ' '), max, out);
}
