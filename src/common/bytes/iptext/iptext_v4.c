#include "common/bytes/iptext/iptext_impl.h"

static int iptext4_len_ok(wired_span d);
static int iptext4_no_lead0(wired_span d);
static int iptext4_shape_ok(wired_span d);
static int iptext4_digits(wired_span d, u32* out);
static int iptext4_octet_value(wired_span d, u32* out);
static int iptext4_octet(wired_span s, usz* off, u8* out);

/* d.n is a valid octet digit-run length: 1 to 3 octets. */
static int iptext4_len_ok(wired_span d) { return d.n >= 1 && d.n <= 3; }

/* d has no leading '0' unless d is the single digit "0". */
static int iptext4_no_lead0(wired_span d) { return d.n == 1 || d.p[0] != '0'; }

/* d.n in [1,3], and no leading '0' unless d is the single digit "0". */
static int iptext4_shape_ok(wired_span d) {
  if (!iptext4_len_ok(d)) {
    return 0;
  }
  return iptext4_no_lead0(d);
}

/* Decimal value of d's digits, requiring every octet to be a digit.
 * Returns 1 ok, 0 on a non-digit. */
static int iptext4_digits(wired_span d, u32* out) {
  u32 v = 0;
  for (usz i = 0; i < d.n; i++) {
    int dv = ascii_dec(d.p[i]);
    if (dv < 0) {
      return 0;
    }
    v = v * 10 + (u32)dv;
  }
  *out = v;
  return 1;
}

/* Decimal value of one octet's digits (span.n in [1,3]), rejecting a leading
 * '0' on any but a single "0" digit, and any non-digit. Returns 1 ok. */
static int iptext4_octet_value(wired_span d, u32* out) {
  if (!iptext4_shape_ok(d)) {
    return 0;
  }
  return iptext4_digits(d, out);
}

/* One dot-separated IPv4 octet starting at *off, ending at a '.' or the
 * span's end. Advances *off one past that end, as if a '.' always followed,
 * so the whole text is consumed exactly when *off reaches s.n + 1 (a
 * trailing '.' after the fourth octet leaves it at s.n). Returns 1 ok, 0
 * if the digits are malformed or out of range. */
static int iptext4_octet(wired_span s, usz* off, u8* out) {
  usz start = *off;
  usz end   = bytes_find(s, start, '.');
  u32 v;
  if (!iptext4_octet_value(wired_span_of(s.p + start, end - start), &v)) {
    return 0;
  }
  if (v > 255) {
    return 0;
  }
  *off = end + 1;
  *out = (u8)v;
  return 1;
}

/* RFC 791 3.1-shaped dotted-decimal text -> 4 octets. Rejects a leading zero
 * on any octet wider than one digit, out-of-range octets, and anything not
 * exactly 4 dot-separated octets (a DNS name or an IPv6 literal included). */
int iptext_v4_parse(wired_span host, u8 out[IPTEXT_V4_LEN]) {
  usz off = 0;
  for (usz i = 0; i < IPTEXT_V4_LEN; i++) {
    if (!iptext4_octet(host, &off, &out[i])) {
      return 0;
    }
  }
  return off == host.n + 1;
}
