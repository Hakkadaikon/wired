#include "app/qpack/qpack/huffman.h"
#include "app/qpack/qpack/literal.h"
#include "app/qpack/qpack/string.h"
#include "test.h"

static int hf_eq(const u8* a, usz alen, const char* b, usz blen) {
  if (alen != blen) {
    return 0;
  }
  for (usz i = 0; i < alen; i++) {
    if (a[i] != (u8)b[i]) {
      return 0;
    }
  }
  return 1;
}

/* RFC 7541 C.4.1: "www.example.com" Huffman-codes to these 12 octets. */
static void test_huffman_rfc_vector(void) {
  const u8   enc[] = {0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a,
                      0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
  u8         out[32];
  wired_obuf ob = obuf_of(out, sizeof(out));
  CHECK(qpack_huffman_decode(wired_span_of(enc, sizeof(enc)), &ob));
  CHECK(hf_eq(out, ob.len, "www.example.com", 15));
}

/* A curl/quiche-style user-agent and authority decode back to their text. */
static void test_huffman_curl_headers(void) {
  const u8   ua[]   = {0x25, 0xb6, 0x50, 0xc3, 0xcb, 0xba, 0xb8, 0x7f};
  const u8   host[] = {0x2f, 0x95, 0xc8, 0x7a, 0x7f};
  u8         out[32];
  wired_obuf ob = obuf_of(out, sizeof(out));
  CHECK(qpack_huffman_decode(wired_span_of(ua, sizeof(ua)), &ob));
  CHECK(hf_eq(out, ob.len, "curl/8.7.1", 10));
  CHECK(qpack_huffman_decode(wired_span_of(host, sizeof(host)), &ob));
  CHECK(hf_eq(out, ob.len, "ex.com", 6));
}

/* RFC 7541 5.2: padding up to 7 bits of the EOS prefix (all ones) is dropped;
 * "/index" pads to a full final octet of 0x3f and decodes cleanly. */
static void test_huffman_padding(void) {
  const u8   enc[] = {0x60, 0xd5, 0x48, 0x5f, 0x3f};
  u8         out[16];
  wired_obuf ob = obuf_of(out, sizeof(out));
  CHECK(qpack_huffman_decode(wired_span_of(enc, sizeof(enc)), &ob));
  CHECK(hf_eq(out, ob.len, "/index", 6));
}

/* RFC 7541 5.2: a trailing pad that is not all-ones is a decoding error
 * (0x18 = 'a' code 00011 followed by non-ones padding 000). */
static void test_huffman_bad_padding(void) {
  const u8   enc[] = {0x18};
  u8         out[8];
  wired_obuf ob = obuf_of(out, sizeof(out));
  CHECK(qpack_huffman_decode(wired_span_of(enc, sizeof(enc)), &ob) == 0);
}

/* RFC 7541 5.2 (7541-017): "A padding strictly longer than 7 bits MUST be
 * treated as a decoding error" -- all-ones runs too short to be the 30-bit
 * EOS reach that check: 'a' (00011) + 3 ones decodes, 'a' + 11 ones and 8
 * lone ones do not. */
static void test_huffman_padding_over_7_bits(void) {
  const u8   a3[] = {0x1f}, a11[] = {0x1f, 0xff}, ones8[] = {0xff};
  u8         out[8];
  wired_obuf ob = obuf_of(out, sizeof(out));
  CHECK(qpack_huffman_decode(wired_span_of(a3, sizeof(a3)), &ob) == 1);
  CHECK(ob.len == 1 && out[0] == 'a');
  ob = obuf_of(out, sizeof(out));
  CHECK(qpack_huffman_decode(wired_span_of(a11, sizeof(a11)), &ob) == 0);
  ob = obuf_of(out, sizeof(out));
  CHECK(qpack_huffman_decode(wired_span_of(ones8, sizeof(ones8)), &ob) == 0);
}

/* RFC 7541 5.2: padding of 8 or more bits, or an explicit EOS symbol, is an
 * error. 0xff*4 carries a 30-bit EOS code, never a valid string. */
static void test_huffman_eos_rejected(void) {
  const u8   enc[] = {0xff, 0xff, 0xff, 0xff};
  u8         out[8];
  wired_obuf ob = obuf_of(out, sizeof(out));
  CHECK(qpack_huffman_decode(wired_span_of(enc, sizeof(enc)), &ob) == 0);
}

/* A dst smaller than the decoded length fails rather than overflowing. */
static void test_huffman_overflow(void) {
  const u8   enc[] = {0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a,
                      0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
  u8         out[4];
  wired_obuf ob = obuf_of(out, sizeof(out));
  CHECK(qpack_huffman_decode(wired_span_of(enc, sizeof(enc)), &ob) == 0);
}

/* string_decode routes H=1 to the Huffman path; H=0 still copies raw. */
static void test_huffman_string_h1(void) {
  u8         buf[16] = {0x80 | 12, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a,
                        0x6b,      0xa0, 0xab, 0x90, 0xf4, 0xff};
  u8         out[32];
  wired_obuf ob = obuf_of(out, sizeof(out));
  usz        r  = qpack_string_decode(wired_span_of(buf, 13), &ob);
  CHECK(r == 13 && hf_eq(out, ob.len, "www.example.com", 15));

  const u8 raw[] = {'h', 'i'};
  u8       rbuf[8];
  usz      w = qpack_string_encode(
      wired_mspan_of(rbuf, sizeof(rbuf)), wired_span_of(raw, 2));
  CHECK(w != 0);
  CHECK(qpack_string_decode(wired_span_of(rbuf, w), &ob) == w);
  CHECK(hf_eq(out, ob.len, "hi", 2));
}

/* RFC 9204 4.5.6: a Literal Field Line With Literal Name whose H bit is set
 * carries a Huffman-coded name. curl/quiche emit such lines for fields not in
 * the static table; the name and value both decode. The line below is
 * 0x2c (001 0 1 100: litname, H=1, name length 4), the Huffman code for
 * ":path", then 0x82 (value length 2) and the Huffman code for "/p". */
static void test_huffman_litname_hname(void) {
  const u8       line[] = {0x2c, 0xb9, 0x58, 0xd3, 0x3f, 0x82, 0x62, 0xbf};
  u8             nm[32], val[32];
  int            never = 0;
  qpack_fieldbuf fb    = {obuf_of(nm, sizeof(nm)), obuf_of(val, sizeof(val))};
  usz            c =
      qpack_literal_name_decode(wired_span_of(line, sizeof(line)), &never, &fb);
  CHECK(c == sizeof(line));
  CHECK(hf_eq(nm, fb.name.len, ":path", 5));
  CHECK(hf_eq(val, fb.value.len, "/p", 2));
}

/* Pinning: RFC 9204 7 (see [QPACK] SS7 field-compression abuse) -- Huffman
 * decode cost must stay linear in the bounded input length (V-0448): each
 * symbol takes at least 5 bits and at most 26 length steps. This pins that a
 * large all-0xFF input is refused at its first symbol (EOS);
 * test_huffman_long_run_of_long_codes runs the long codes to the end. */
static void test_qpack_huffman_decode_cost_bounded(void) {
  u8 src[256];
  for (usz i = 0; i < sizeof src; i++) {
    src[i] = 0xff;
  }
  u8         out[256];
  wired_obuf ob = obuf_of(out, sizeof out);
  /* 0xff repeated is not a valid Huffman stream (EOS prefix) -- decode must
   * terminate (fail closed) rather than spin, within this one call. */
  CHECK(qpack_huffman_decode(wired_span_of(src, sizeof src), &ob) == 0);
}

/* Huffman-encode the C string t and compare with the want octets. */
static int hf_enc_is(const char* t, const u8* want, usz wn) {
  u8  out[64];
  usz n = qpack_huffman_encode(
      wired_span_of((const u8*)t, wired_cstr_len(t)),
      wired_mspan_of(out, sizeof out));
  return hf_eq(out, n, (const char*)want, wn);
}

/* RFC 7541 C.4.1-C.4.3 / C.6.1 encoder vectors, re-derived from the
 * Appendix B table (HSYM/HFIRST/HCNT) independently of the decoder. */
static void test_huffman_encode_rfc_vectors(void) {
  static const u8 www[]  = {0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a,
                            0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
  static const u8 nc[]   = {0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf};
  static const u8 ckey[] = {0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f};
  static const u8 cval[] = {0x25, 0xa8, 0x49, 0xe9, 0x5b,
                            0xb8, 0xe8, 0xb4, 0xbf};
  static const u8 s302[] = {0x64, 0x02};
  static const u8 priv[] = {0xae, 0xc3, 0x77, 0x1a, 0x4b};
  CHECK(hf_enc_is("www.example.com", www, sizeof www));
  CHECK(hf_enc_is("no-cache", nc, sizeof nc));
  CHECK(hf_enc_is("custom-key", ckey, sizeof ckey));
  CHECK(hf_enc_is("custom-value", cval, sizeof cval));
  CHECK(hf_enc_is("302", s302, sizeof s302));
  CHECK(hf_enc_is("private", priv, sizeof priv));
}

/* Encode src then decode it back; 1 iff the round trip is exact. */
static int hf_roundtrip(const u8* src, usz n) {
  u8         enc[1024], dec[256];
  wired_obuf ob = obuf_of(dec, sizeof dec);
  usz        e  = qpack_huffman_encode(
      wired_span_of(src, n), wired_mspan_of(enc, sizeof enc));
  return e <= sizeof enc && qpack_huffman_decode(wired_span_of(enc, e), &ob) &&
         hf_eq(dec, ob.len, (const char*)src, n);
}

/* Property: every octet value 0..255 survives encode -> decode, alone (each
 * pads differently) and all together in one string. */
static void test_huffman_encode_roundtrip_all_bytes(void) {
  u8 all[256];
  for (usz i = 0; i < 256; i++) {
    all[i] = (u8)i;
    CHECK(hf_roundtrip(&all[i], 1));
  }
  CHECK(hf_roundtrip(all, sizeof all));
}

/* Property: every octet value decodes from every bit offset within an octet
 * ('0' is five zero bits, so k of them start it at bit 5k mod 8), and what
 * follows it stays in step. */
static void test_huffman_every_symbol_every_offset(void) {
  u8 s[9] = {'0', '0', '0', '0', '0', '0', '0', '0', '0'};
  for (usz i = 0; i < 256; i++) {
    for (usz k = 0; k < 8; k++) {
      s[k] = (u8)i;
      CHECK(hf_roundtrip(s, k + 2));
      s[k] = '0';
    }
  }
}

/* RFC 7541 5.2: a code cut at an octet boundary leaves 8 or more bits that
 * are no whole symbol: an error for every octet value coded in 2 octets or
 * more. */
static void test_huffman_cut_code_rejected(void) {
  for (usz i = 0; i < 256; i++) {
    u8         c  = (u8)i, enc[4], out[8];
    wired_obuf ob = obuf_of(out, sizeof out);
    usz        e  = qpack_huffman_encode(
        wired_span_of(&c, 1), wired_mspan_of(enc, sizeof enc));
    CHECK(e == 1 || qpack_huffman_decode(wired_span_of(enc, e - 1), &ob) == 0);
  }
}

/* n octets holding k '0' symbols (5k zero bits), then ones to the end. */
static void hf_zeros_then_ones(u8* b, usz n, usz k) {
  for (usz i = 0; i < 8 * n; i++) {
    u8 bit   = (u8)(0x80 >> (i & 7));
    b[i / 8] = i < 5 * k ? (u8)(b[i / 8] & ~bit) : (u8)(b[i / 8] | bit);
  }
}

/* RFC 7541 5.2, every run length of trailing ones up to 64 bits: 0..7 is
 * padding; 8..29 is too long a padding and 30 or more holds the EOS symbol,
 * both errors. A padding whose last bit is 0 is an error at each length. */
static void test_huffman_trailing_ones_every_length(void) {
  for (usz k = 0; k < 8; k++) {
    for (usz n = (5 * k + 7) / 8; n <= 8; n++) {
      u8         b[8] = {0}, out[16];
      wired_obuf ob   = obuf_of(out, sizeof out);
      usz        ones = 8 * n - 5 * k;
      hf_zeros_then_ones(b, n, k);
      CHECK(qpack_huffman_decode(wired_span_of(b, n), &ob) == (ones < 8));
      if (ones - 1 < 7) {
        CHECK(ob.len == k);
        b[n - 1] ^= 1;
        CHECK(qpack_huffman_decode(wired_span_of(b, n), &ob) == 0);
      }
    }
  }
}

/* 0x06 is '0' (00000) and padding 110: a refused tail leaves no octet that
 * was never coded in dst. */
static void test_huffman_refused_tail_writes_nothing(void) {
  const u8   enc[]  = {0x06};
  u8         out[2] = {0xaa, 0xaa};
  wired_obuf ob     = obuf_of(out, sizeof out);
  CHECK(qpack_huffman_decode(wired_span_of(enc, sizeof enc), &ob) == 0);
  CHECK(out[0] == '0' && out[1] == 0xaa);
}

/* The dearest input that decodes: 256 times octet 0x02, whose code has 28
 * bits (RFC 7541 Appendix B), so each symbol takes 24 length steps. */
static void test_huffman_long_run_of_long_codes(void) {
  u8 run[256];
  for (usz i = 0; i < sizeof run; i++) {
    run[i] = 0x02;
  }
  CHECK(
      qpack_huffman_encode(
          wired_span_of(run, sizeof run), wired_mspan_of(run, 0)) ==
      sizeof run * 28 / 8);
  CHECK(hf_roundtrip(run, sizeof run));
}

/* An empty dst only sizes the code; a short dst is never written past. */
static void test_huffman_encode_sizing(void) {
  u8         out[4] = {0xaa, 0xaa, 0xaa, 0xaa};
  wired_span www    = wired_span_of((const u8*)"www.example.com", 15);
  CHECK(qpack_huffman_encode(www, wired_mspan_of(out, 0)) == 12);
  CHECK(qpack_huffman_encode(www, wired_mspan_of(out, 3)) == 12);
  CHECK(out[2] == 0xc2 && out[3] == 0xaa);
}

/* RFC 7541 5.2: the string literal takes the Huffman form (H=1) only when
 * it is shorter -- "www.example.com" 0x8c + 12 octets; "\0\0" (13-bit codes,
 * 4 octets coded) stays raw (H=0). */
static void test_huffman_string_picks_shorter(void) {
  u8         b[32];
  const u8   z[] = {0, 0};
  u8         out[32];
  wired_obuf ob = obuf_of(out, sizeof out);
  usz        w  = qpack_string_encode(
      wired_mspan_of(b, sizeof b),
      wired_span_of((const u8*)"www.example.com", 15));
  CHECK(w == 13 && b[0] == 0x8c && b[1] == 0xf1 && b[12] == 0xff);
  CHECK(qpack_string_decode(wired_span_of(b, w), &ob) == w);
  CHECK(hf_eq(out, ob.len, "www.example.com", 15));
  w = qpack_string_encode(wired_mspan_of(b, sizeof b), wired_span_of(z, 2));
  CHECK(w == 3 && b[0] == 0x02 && b[1] == 0 && b[2] == 0);
  CHECK(
      qpack_string_encode(
          wired_mspan_of(b, 5),
          wired_span_of((const u8*)"www.example.com", 15)) == 0);
}

void test_qpack_huffman(void) {
  test_huffman_encode_rfc_vectors();
  test_huffman_encode_roundtrip_all_bytes();
  test_huffman_every_symbol_every_offset();
  test_huffman_cut_code_rejected();
  test_huffman_trailing_ones_every_length();
  test_huffman_refused_tail_writes_nothing();
  test_huffman_long_run_of_long_codes();
  test_huffman_encode_sizing();
  test_huffman_string_picks_shorter();
  test_huffman_rfc_vector();
  test_huffman_curl_headers();
  test_huffman_padding();
  test_huffman_bad_padding();
  test_huffman_padding_over_7_bits();
  test_huffman_eos_rejected();
  test_huffman_overflow();
  test_huffman_string_h1();
  test_huffman_litname_hname();
  test_qpack_huffman_decode_cost_bounded();
}
