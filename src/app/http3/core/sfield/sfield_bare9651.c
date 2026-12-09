#include "app/http3/core/sfield/sfield_dict_impl.h"
#include "common/bytes/text/utf8.h"
#include "common/bytes/util/bytes.h"

/* RFC 9651 bare items for the WebTransport list fields: RFC 8941's set plus
 * Date (3.3.7) and Display String (3.3.8). Priority (RFC 9218) keeps
 * RFC 8941 and never reaches this file. */

/* RFC 9651 4.2.9: "@" then an Integer (a Decimal fails). The value is
 * validated only; it is reported as SFIELD_OTHER. */
static int sfd_date(sfield_iter* it, sfield_item* v) {
  int ok;
  it->off++;
  ok      = sfd_number(it, v) && v->kind == SFIELD_INTEGER;
  v->kind = SFIELD_OTHER;
  return ok;
}

/* Append one decoded byte to the pending UTF-8 sequence; a sequence that
 * became valid resets it (UTF-8 is prefix-free, so the shortest valid
 * prefix is the character). 0 once 4 bytes are pending with none valid. */
static int sfd_ds_push(u8* seq, usz* k, u8 b) {
  seq[(*k)++] = b;
  if (utf8_valid(wired_span_of(seq, *k))) {
    *k = 0;
  }
  return *k < 4;
}

/* 4.2.10: only lowercase hex; bit 0x20 is set for '0'-'9' and 'a'-'f' but
 * clear for 'A'-'F'. Value 0-15, or -1. */
static int sfd_lchex(u8 c) { return (c & 0x20) ? ascii_hex(c) : -1; }

/* After a '%': two lowercase hex digits, one decoded byte. */
static int sfd_ds_pct(sfield_iter* it, u8* seq, usz* k) {
  int hi, lo;
  if (it->off + 2 > it->n) {
    return 0;
  }
  hi = sfd_lchex(it->p[it->off]);
  lo = sfd_lchex(it->p[it->off + 1]);
  it->off += 2;
  if ((hi | lo) < 0) {
    return 0;
  }
  return sfd_ds_push(seq, k, (u8)(hi * 16 + lo));
}

/* A literal byte: %x20-7E only (the end of input, -1, fails too). It joins
 * a pending sequence like a decoded one, so it never restarts it. */
static int sfd_ds_lit(int c, u8* seq, usz* k) {
  return sfd_printable(c) && sfd_ds_push(seq, k, (u8)c);
}

/* One Display String position: 2 the closing DQUOTE, 1 a byte, 0 invalid. */
static int sfd_ds_step(sfield_iter* it, u8* seq, usz* k) {
  int c = sfd_take(it);
  if (c == '"') {
    return 2;
  }
  if (c == '%') {
    return sfd_ds_pct(it, seq, k);
  }
  return sfd_ds_lit(c, seq, k);
}

/* Content through the closing DQUOTE; no character may be left open. */
static int sfd_ds_body(sfield_iter* it) {
  u8  seq[4];
  usz k = 0;
  int r = 1;
  while (r == 1) {
    r = sfd_ds_step(it, seq, &k);
  }
  return r == 2 && k == 0;
}

/* RFC 9651 4.2.10: "%" DQUOTE *( unescaped / "%" 2lchex ) DQUOTE, decoding
 * to UTF-8. Validated only (the text is not kept). */
static int sfd_display(sfield_iter* it, sfield_item* v) {
  it->off++;
  v->kind = SFIELD_OTHER;
  return sfd_eat(it, '"') && sfd_ds_body(it);
}

int sfd_bare9651(sfield_iter* it, sfield_item* v) {
  int c = sfd_peek(it);
  if (c == '@') {
    return sfd_date(it, v);
  }
  if (c == '%') {
    return sfd_display(it, v);
  }
  return sfd_bare(it, v);
}
