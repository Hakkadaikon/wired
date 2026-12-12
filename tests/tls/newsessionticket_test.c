#include "test.h"

static void fill_nst_key(u8 key[TICKET_KEY_LEN], u8 v) {
  for (usz i = 0; i < TICKET_KEY_LEN; i++) {
    key[i] = v;
  }
}

static ticket nst_sample_ticket(void) {
  ticket t = {0}; /* ticket_seal encrypts every field */
  for (usz i = 0; i < TICKET_SECRET_LEN; i++) {
    t.secret[i] = (u8)(i + 1);
  }
  t.issued_at     = 1720000000ULL;
  t.lifetime_secs = 7200;
  t.age_add       = 0; /* overwritten by tls_new_session_ticket_encode */
  t.alpn          = 0;
  t.ticket_nonce  = 0;
  return t;
}

/* be32 read of the wire ticket_age_add field, right after the handshake
 * header(4) and ticket_lifetime(4). */
static u32 nst_wire_age_add(const u8* out) {
  const u8* p = out + 4 + 4;
  return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3];
}

/* The encoded message starts with the NewSessionTicket handshake type and a
 * self-consistent 24-bit length (RFC 9846 4 handshake framing). */
static void test_nst_header(void) {
  u8     key[TICKET_KEY_LEN];
  ticket t = nst_sample_ticket();
  u8     out[256];
  usz    n;
  fill_nst_key(key, 0x11);
  n = tls_new_session_ticket_encode(out, sizeof out, &t, key, 0);
  CHECK(n > 4);
  CHECK(out[0] == HS_NEW_SESSION_TICKET);
  usz body = ((usz)out[1] << 16) | ((usz)out[2] << 8) | out[3];
  CHECK(4 + body == n);
}

/* Too small a buffer is rejected, not overrun. */
static void test_nst_no_room(void) {
  u8     key[TICKET_KEY_LEN];
  ticket t = nst_sample_ticket();
  u8     out[8];
  fill_nst_key(key, 0x22);
  CHECK(tls_new_session_ticket_encode(out, sizeof out, &t, key, 0) == 0);
}

/* RFC 9846 4.3.10 / RFC 9001 4.6.1: max_early_data_size != 0 appends the
 * early_data extension (type 0x002a, 4-byte body) after the fixed prefix;
 * tlsext_early_data_nst_parse recovers the same value from the
 * extensions block. QUIC always advertises 0xffffffff here (RFC 9001 4.6.1 --
 * QUIC bounds 0-RTT via transport parameters, not this TLS field). */
static void test_nst_early_data_ext(void) {
  u8     key[TICKET_KEY_LEN];
  ticket t = nst_sample_ticket();
  u8     out[256];
  usz    n;
  u32    got;
  fill_nst_key(key, 0x66);
  n = tls_new_session_ticket_encode(out, sizeof out, &t, key, 0xffffffff);
  CHECK(n > 4);
  usz body = ((usz)out[1] << 16) | ((usz)out[2] << 8) | out[3];
  CHECK(4 + body == n);
  /* extensions_len(2) + early_data ext(4+4) = 10 trailing bytes, right after
   * the fixed 12-byte prefix + sealed ticket. */
  usz ext_off = 4 + 12 + TICKET_SEALED_LEN + 2;
  CHECK(ext_off < n);
  CHECK(tlsext_early_data_nst_parse(out + ext_off, n - ext_off, &got));
  CHECK(got == 0xffffffff);
}

/* max_early_data_size 0 (the default) omits the extension: extensions_len
 * stays 0, matching the pre-existing wire format exactly. */
static void test_nst_no_early_data_ext(void) {
  u8     key[TICKET_KEY_LEN];
  ticket t = nst_sample_ticket();
  u8     out[256];
  usz    n;
  fill_nst_key(key, 0x77);
  n               = tls_new_session_ticket_encode(out, sizeof out, &t, key, 0);
  usz ext_len_off = 4 + 12 + TICKET_SEALED_LEN;
  CHECK(n == ext_len_off + 2);
  CHECK(out[ext_len_off] == 0 && out[ext_len_off + 1] == 0);
}

/* Parsing the encoded message back out and opening the sealed ticket with the
 * same key restores the original secret/lifetime (the field this SDK needs
 * for later resumption); a bogus key must reject it. */
static void test_nst_roundtrip(void) {
  u8         key[TICKET_KEY_LEN];
  ticket     t = nst_sample_ticket();
  u8         out[256];
  usz        n;
  wired_span sealed;
  ticket     opened;
  u8         wrong_key[TICKET_KEY_LEN];

  fill_nst_key(key, 0x33);
  n = tls_new_session_ticket_encode(out, sizeof out, &t, key, 0);
  CHECK(n > 0);

  CHECK(tls_new_session_ticket_parse(wired_span_of(out, n), &sealed) == 1);
  CHECK(ticket_open(sealed, key, &opened) == 1);
  CHECK(opened.lifetime_secs == t.lifetime_secs);
  CHECK(opened.issued_at == t.issued_at);
  for (usz i = 0; i < TICKET_SECRET_LEN; i++) {
    CHECK(opened.secret[i] == t.secret[i]);
  }
  /* RFC 9846 4.7.1: the wire ticket_age_add and the value sealed inside the
   * ticket (recovered here via ticket_open) are the same random draw,
   * so the server can later reverse obfuscated_ticket_age using only the
   * opened ticket -- see nst_wire_age_add's doc. */
  CHECK(opened.age_add == nst_wire_age_add(out));

  fill_nst_key(wrong_key, 0x44);
  CHECK(ticket_open(sealed, wrong_key, &opened) == 0);
}

/* RFC 9846 4.7.1 / 8446-080: ticket_age_add MUST be a fresh random value per
 * ticket -- two tickets issued back to back must not share it (a collision
 * is statistically negligible for a 32-bit random draw, so a single mismatch
 * proves randomness without flaking). */
static void test_nst_age_add_random(void) {
  u8     key[TICKET_KEY_LEN];
  ticket t = nst_sample_ticket();
  u8     out1[256], out2[256];
  fill_nst_key(key, 0x88);
  CHECK(tls_new_session_ticket_encode(out1, sizeof out1, &t, key, 0) > 0);
  CHECK(tls_new_session_ticket_encode(out2, sizeof out2, &t, key, 0) > 0);
  CHECK(nst_wire_age_add(out1) != nst_wire_age_add(out2));
}

/* RFC 9846 4.7.1 / 8446-079: "Servers MUST NOT use any value greater than
 * 604800 seconds (7 days)." A ticket built with a longer lifetime_secs is
 * clamped to 604800 on the wire, not passed through verbatim. */
static void test_nst_lifetime_clamped_to_7days(void) {
  u8         key[TICKET_KEY_LEN];
  ticket     t = nst_sample_ticket();
  u8         out[256];
  usz        n;
  wired_span sealed;
  ticket     opened;
  t.lifetime_secs = 604800 + 12345;
  fill_nst_key(key, 0x99);
  n = tls_new_session_ticket_encode(out, sizeof out, &t, key, 0);
  CHECK(n > 0);
  CHECK(tls_new_session_ticket_parse(wired_span_of(out, n), &sealed) == 1);
  CHECK(ticket_open(sealed, key, &opened) == 1);
  CHECK(opened.lifetime_secs == 604800);
}

/* A lifetime already within the 7-day bound passes through unchanged --
 * the clamp must not shorten a compliant ticket. */
static void test_nst_lifetime_within_bound_unchanged(void) {
  u8         key[TICKET_KEY_LEN];
  ticket     t = nst_sample_ticket();
  u8         out[256];
  usz        n;
  wired_span sealed;
  ticket     opened;
  t.lifetime_secs = 3600;
  fill_nst_key(key, 0xaa);
  n = tls_new_session_ticket_encode(out, sizeof out, &t, key, 0);
  CHECK(n > 0);
  CHECK(tls_new_session_ticket_parse(wired_span_of(out, n), &sealed) == 1);
  CHECK(ticket_open(sealed, key, &opened) == 1);
  CHECK(opened.lifetime_secs == 3600);
}

/* A truncated message (shorter than its own header claims) is rejected. */
static void test_nst_parse_truncated(void) {
  u8         key[TICKET_KEY_LEN];
  ticket     t = nst_sample_ticket();
  u8         out[256];
  usz        n;
  wired_span sealed;
  fill_nst_key(key, 0x55);
  n = tls_new_session_ticket_encode(out, sizeof out, &t, key, 0);
  CHECK(tls_new_session_ticket_parse(wired_span_of(out, n - 1), &sealed) == 0);
  /* RFC 9846 4.7.1: ticket<1..2^16-1> of exactly the sealed size, after an
   * opaque ticket_nonce<0..255> the body must hold. */
  out[4 + 11] ^= 1; /* ticket length (nonce_len 1, so at body 10..11) */
  CHECK(tls_new_session_ticket_parse(wired_span_of(out, n), &sealed) == 0);
  {
    u8 m[4 + 11] = {HS_NEW_SESSION_TICKET, 0, 0, 11};
    m[4 + 8]     = 200; /* ticket_nonce length past the 11-byte body */
    CHECK(
        tls_new_session_ticket_parse(wired_span_of(m, sizeof m), &sealed) == 0);
    m[3] = 10; /* body shorter than the fixed 11-byte prefix */
    CHECK(tls_new_session_ticket_parse(wired_span_of(m, 14), &sealed) == 0);
  }
}

/* RFC 9846 4.7.1: the ticket carries a one-byte ticket_nonce on the wire
 * (ticket_nonce_len 1 right after ticket_age_add), and the same value is
 * sealed inside the ticket so the server derives the PSK from it later. */
static void test_nst_ticket_nonce(void) {
  u8         key[TICKET_KEY_LEN];
  ticket     t = nst_sample_ticket();
  u8         out[256];
  usz        n;
  wired_span sealed;
  ticket     opened;
  t.ticket_nonce = 7;
  fill_nst_key(key, 0xbb);
  n = tls_new_session_ticket_encode(out, sizeof out, &t, key, 0);
  CHECK(out[4 + 8] == 1 && out[4 + 9] == 7);
  CHECK(tls_new_session_ticket_parse(wired_span_of(out, n), &sealed) == 1);
  CHECK(ticket_open(sealed, key, &opened) == 1);
  CHECK(opened.ticket_nonce == 7);
}

/* No NewSessionTicket when either RNG draw fails: ticket_age_add (the
 * first draw, RFC 9846 4.7.1) or the sealing nonce (the second). */
static usz nst_encode_rng_fail_after(int n) {
  u8     key[TICKET_KEY_LEN];
  u8     out[256];
  ticket t = nst_sample_ticket();
  usz    w;
  fill_nst_key(key, 0x55);
  rng_test_fail_after(n);
  w = tls_new_session_ticket_encode(out, sizeof out, &t, key, 0);
  rng_test_fail_after(-1);
  return w;
}

static void test_nst_rng_failure_no_ticket(void) {
  CHECK(nst_encode_rng_fail_after(0) == 0);
  CHECK(nst_encode_rng_fail_after(1) == 0);
  CHECK(nst_encode_rng_fail_after(2) != 0);
}

void test_newsessionticket(void) {
  test_nst_rng_failure_no_ticket();
  test_nst_ticket_nonce();
  test_nst_header();
  test_nst_no_room();
  test_nst_roundtrip();
  test_nst_parse_truncated();
  test_nst_early_data_ext();
  test_nst_no_early_data_ext();
  test_nst_age_add_random();
  test_nst_lifetime_clamped_to_7days();
  test_nst_lifetime_within_bound_unchanged();
}
