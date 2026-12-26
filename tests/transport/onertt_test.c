#include "test.h"

static void onertt_keys(initial_keys* k, aes128* hp) {
  const u8 dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
  initial_derive(wired_span_of(dcid, 8), 1, VERSION_1, k);
  aes128_init(hp, k->hp);
}

/* RFC 9000 17.3 / RFC 9001 5: build a 1-RTT packet, then open it with the
 * same keys; the payload comes back byte-for-byte. */
static void test_onertt_roundtrip(void) {
  initial_keys k;
  aes128       hp;
  const u8     dcid[5]  = {0xaa, 0xbb, 0xcc, 0xdd, 0xee};
  const u8     frames[] = {0x08, 'd', 'a', 't', 'a'}; /* STREAM-ish payload */
  onertt_keys(&k, &hp);

  u8                pkt[64];
  protect_keys      pk = {&k, &hp, 0};
  hspkt_onertt_desc d  = {wired_span_of(dcid, 5),
                          12,
                          wired_span_of(frames, sizeof(frames)),
                          0,
                          0,
                          0,
                          0};
  wired_obuf        o  = obuf_of(pkt, sizeof(pkt));
  CHECK(hspkt_onertt_build(&pk, &d, &o));
  CHECK(o.len == 5u + 5u + sizeof(frames) + 16u); /* byte0+dcid+pn+ct+tag */

  wired_span             out;
  hspkt_onertt_open_desc od = {wired_mspan_of(pkt, o.len), 5, 0, 0};
  CHECK(hspkt_onertt_open(&pk, &od, &out));
  CHECK(out.n == sizeof(frames));
  for (usz i = 0; i < sizeof(frames); i++) {
    CHECK(out.p[i] == frames[i]);
  }
}

/* RFC 9000 17.3: short-header form has the high bit of byte0 clear. After
 * header protection the low 5 bits are masked, but the high bit stays 0. */
static void test_onertt_byte0(void) {
  initial_keys k;
  aes128       hp;
  const u8     dcid[4]  = {1, 2, 3, 4};
  const u8     frames[] = {0x08, 'X'};
  onertt_keys(&k, &hp);

  u8                pkt[64];
  protect_keys      pk = {&k, &hp, 0};
  hspkt_onertt_desc d  = {wired_span_of(dcid, 4),
                          1,
                          wired_span_of(frames, sizeof(frames)),
                          0,
                          0,
                          0,
                          0};
  wired_obuf        o  = obuf_of(pkt, sizeof(pkt));
  CHECK(hspkt_onertt_build(&pk, &d, &o));
  CHECK((pkt[0] & 0x80) == 0x00); /* short header form */
}

/* A tampered ciphertext byte makes open fail (AEAD authentication). */
static void test_onertt_tamper(void) {
  initial_keys k;
  aes128       hp;
  const u8     dcid[4]  = {9, 8, 7, 6};
  const u8     frames[] = {0x08, 'h', 'i'};
  onertt_keys(&k, &hp);

  u8                pkt[64];
  protect_keys      pk = {&k, &hp, 0};
  hspkt_onertt_desc d  = {wired_span_of(dcid, 4),
                          5,
                          wired_span_of(frames, sizeof(frames)),
                          0,
                          0,
                          0,
                          0};
  wired_obuf        o  = obuf_of(pkt, sizeof(pkt));
  CHECK(hspkt_onertt_build(&pk, &d, &o));
  pkt[o.len - 1] ^= 0x01;
  wired_span             out;
  hspkt_onertt_open_desc od = {wired_mspan_of(pkt, o.len), 4, 0, 0};
  CHECK(!hspkt_onertt_open(&pk, &od, &out));
}

/* Seal a 1-RTT packet whose packet number is TRUNCATED to pn_len bytes (curl
 * does this: a non-zero PN sent in 1-2 bytes). The AEAD nonce uses the FULL pn,
 * the header carries only its low pn_len bytes. Mirrors onertt_build but with a
 * short PN. RFC 9000 17.3 / A.2, RFC 9001 5.3/5.4. */
static usz seal_truncated(
    const initial_keys* k,
    const aes128*       hp,
    const u8*           dcid,
    u8                  dcid_len,
    u64                 full_pn,
    usz                 pn_len,
    const u8*           pl,
    usz                 pl_len,
    u8*                 out) {
  u8     nonce[INITIAL_IV], mask[5];
  aes128 aead;
  usz    pn_off  = 1u + dcid_len;
  usz    hdr_len = pn_off + pn_len;
  usz    i;
  out[0] = 0x40u | (u8)(pn_len - 1u); /* short header, fixed bit, pn length */
  for (i = 0; i < dcid_len; i++) {
    out[1 + i] = dcid[i];
  }
  pnum_encode(out + pn_off, full_pn, pn_len);
  protect_nonce(k->iv, full_pn, nonce);
  aes128_init(&aead, k->key);
  gcm_ctx g = {&aead, nonce, {out, hdr_len}};
  gcm_seal(&g, wired_span_of(pl, pl_len), out + hdr_len);
  hp_mask(hp, out + pn_off + 4, mask);
  hp_fields hf = {&out[0], out + pn_off, pn_len, HP_SHORT_MASK};
  hp_apply(mask, &hf);
  return hdr_len + pl_len + GCM_TAG;
}

/* RFC 9000 A.3: a 1-RTT packet sealed with a non-zero PN that is truncated to
 * one byte opens only when the receiver recovers the FULL packet number from
 * largest_pn before building the nonce. The truncated header byte (44) differs
 * from the real PN (300); decoding against largest_pn=299 lifts it back to 300
 * so the nonce matches. With largest_pn=0 the recovery yields 44 and open
 * fails — proving the recovery, not the truncated value, is what authenticates.
 */
static void test_onertt_truncated_pn(void) {
  initial_keys k;
  aes128       hp;
  const u8     dcid[5]  = {0xaa, 0xbb, 0xcc, 0xdd, 0xee};
  const u8     frames[] = {0x08, 'c', 'u', 'r', 'l'};
  u8           pkt[64];
  wired_span   out;
  usz          total;
  protect_keys pk = {&k, &hp, 0};
  onertt_keys(&k, &hp);

  total = seal_truncated(&k, &hp, dcid, 5, 300, 1, frames, sizeof frames, pkt);
  /* truncated byte (300 & 0xff == 44) != real PN 300, so largest_pn matters */
  hspkt_onertt_open_desc od = {wired_mspan_of(pkt, total), 5, 299, 0};
  CHECK(hspkt_onertt_open(&pk, &od, &out));
  CHECK(out.n == sizeof frames);
  for (usz i = 0; i < sizeof frames; i++) {
    CHECK(out.p[i] == frames[i]);
  }

  /* Without the right baseline the recovered PN is 44, the nonce is wrong,
   * and authentication fails — confirms the test exercises PN recovery. */
  total = seal_truncated(&k, &hp, dcid, 5, 300, 1, frames, sizeof frames, pkt);
  hspkt_onertt_open_desc o0 = {wired_mspan_of(pkt, total), 5, 0, 0};
  CHECK(!hspkt_onertt_open(&pk, &o0, &out));
}

/* Chrome's ACK-only 1-RTT packets are the minimum length whose header-
 * protection sample still fits: byte0(1) + dcid(6) + pn(1) + frames(3) +
 * tag(16) = 27 bytes. The open path must not demand room for a 4-byte packet
 * number -- the PN length is the sender's choice (RFC 9000 17.3.1) and only
 * the HP sample bound (RFC 9001 5.4.2) limits how small a packet can be.
 * Rejecting these dropped every ACK Chrome sent after its CONNECT and the
 * connection blackholed. */
static void test_onertt_min_length_short_pn(void) {
  initial_keys k;
  aes128       hp;
  const u8     dcid[6]  = {1, 2, 3, 4, 5, 6};
  const u8     frames[] = {0x01, 0x01, 0x01}; /* PING PING PING */
  u8           pkt[64];
  wired_span   out;
  usz          total;
  protect_keys pk = {&k, &hp, 0};
  onertt_keys(&k, &hp);
  total = seal_truncated(&k, &hp, dcid, 6, 42, 1, frames, sizeof frames, pkt);
  CHECK(total == 27); /* the exact shape Chrome sends */
  hspkt_onertt_open_desc od = {wired_mspan_of(pkt, total), 6, 30, 0};
  CHECK(hspkt_onertt_open(&pk, &od, &out));
  CHECK(out.n == sizeof frames);
  for (usz i = 0; i < sizeof frames; i++) {
    CHECK(out.p[i] == frames[i]);
  }
}

/* RFC 9001 A.5: the ChaCha20-Poly1305 keys and packet number. */
#define ONERTT_A5_PN 654360564u
static const initial_keys g_onertt_a5 = {
    .key = {0xc6, 0xd9, 0x8f, 0xf3, 0x44, 0x1c, 0x3f, 0xe1, 0xb2, 0x18, 0x20,
            0x94, 0xf6, 0x9c, 0xaa, 0x2e, 0xd4, 0xb7, 0x16, 0xb6, 0x54, 0x88,
            0x96, 0x0a, 0x7a, 0x98, 0x49, 0x79, 0xfb, 0x23, 0xe1, 0xc8},
    .iv =
        {0xe0, 0x45, 0x9b, 0x34, 0x74, 0xbd, 0xd0, 0xe4, 0x4a, 0x41, 0xc1,
         0x44},
    .hp = {0x25, 0xa2, 0x82, 0xb9, 0xe8, 0x2f, 0x06, 0xf2, 0x1f, 0x48, 0x89,
           0x17, 0xa4, 0xfc, 0x8f, 0x1b, 0x73, 0x57, 0x36, 0x85, 0x60, 0x85,
           0x97, 0xd0, 0xef, 0xcb, 0x07, 0x6b, 0x0a, 0xb7, 0xa7, 0xa4}};

/* The PING of RFC 9001 A.5 on a path (RFC 10069 2.4). a5 has the appendix's
 * 3-byte packet number: the path 0 packet is the published one. pn4 is the
 * same packet as hspkt_onertt_build_suite writes it, with 4 bytes. All but
 * the published packet were computed by a separate ChaCha20-Poly1305, which
 * reproduces that one. */
static const struct {
  u32 path_id;
  u8  a5[21];
  u8  pn4[22];
} g_onertt_mp[] = {
    {0,
     {0x4c, 0xfe, 0x41, 0x89, 0x65, 0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6,
      0x90, 0x80, 0x57, 0x5d, 0x79, 0x99, 0xc2, 0x5a, 0x5b, 0xfb},
     {0x56, 0xb2, 0xe7, 0x52, 0x91, 0x65, 0x55, 0xae, 0xcf, 0x98, 0xb7,
      0xd2, 0xdc, 0x65, 0x8f, 0x0d, 0x85, 0x2e, 0x15, 0x07, 0x86, 0xa7}},
    {1,
     {0x50, 0xb3, 0xb5, 0x97, 0xfd, 0x62, 0x51, 0x81, 0xf4, 0x37, 0xd2,
      0x89, 0x26, 0xc2, 0x9c, 0x96, 0x1c, 0xa4, 0x48, 0xbc, 0x88},
     {0x54, 0xc7, 0xe0, 0xcb, 0x8a, 0xfd, 0x15, 0xf6, 0xb8, 0x3b, 0xd6,
      0xa8, 0xa9, 0xf4, 0x8f, 0xfd, 0x54, 0xd4, 0x3d, 0xe1, 0x1b, 0x42}},
    {3,
     {0x4b, 0x12, 0xce, 0xac, 0xcc, 0x28, 0xac, 0x6b, 0xe0, 0x4d, 0x62,
      0x39, 0x97, 0xf2, 0x3e, 0xe2, 0x64, 0x85, 0xba, 0x34, 0x32},
     {0x56, 0x17, 0x9e, 0x20, 0x2a, 0xcc, 0xc2, 0x04, 0x5f, 0xa1, 0xbe,
      0x08, 0x2e, 0xa5, 0x19, 0x3e, 0x12, 0x19, 0x5f, 0x26, 0xec, 0x76}}};
#define ONERTT_MP_N (sizeof g_onertt_mp / sizeof g_onertt_mp[0])

/* 1 when packet i of the table opens to a PING on path_id. */
static int onertt_mp_opens(usz i, u32 path_id) {
  protect_keys           pk = {&g_onertt_a5, 0, 0};
  u8                     pkt[21];
  wired_span             out = {0, 0};
  hspkt_onertt_open_desc od  = {
      wired_mspan_of(pkt, 21), 0, ONERTT_A5_PN - 1, path_id};
  bytes_memcpy(pkt, g_onertt_mp[i].a5, 21);
  return hspkt_onertt_open_suite(
             TLS_CHACHA20_POLY1305_SHA256, &pk, &od, &out) &&
         out.n == 1 && out.p[0] == 0x01;
}

static void test_onertt_mp_seal(void) {
  static const u8 ping[1] = {0x01};
  protect_keys    pk      = {&g_onertt_a5, 0, 0};
  for (usz i = 0; i < ONERTT_MP_N; i++) {
    u8                pkt[22];
    wired_obuf        o = obuf_of(pkt, sizeof pkt);
    hspkt_onertt_desc d = {{0, 0}, ONERTT_A5_PN,          {ping, 1}, 0, 0,
                           0,      g_onertt_mp[i].path_id};
    CHECK(
        hspkt_onertt_build_suite(TLS_CHACHA20_POLY1305_SHA256, &pk, &d, &o) ==
        1);
    CHECK(o.len == 22 && ct_diffn(pkt, g_onertt_mp[i].pn4, 22) == 0);
    CHECK(onertt_mp_opens(i, g_onertt_mp[i].path_id));
  }
}

/* RFC 10069 2.4: the nonce of one path does not open a packet of another. */
static void test_onertt_mp_wrong_path(void) {
  CHECK(!onertt_mp_opens(1, 0));
  CHECK(!onertt_mp_opens(1, 3));
  CHECK(!onertt_mp_opens(0, 1));
}

/* The functions without a suite argument use the path ID too. */
static void test_onertt_mp_aes(void) {
  initial_keys      k;
  aes128            hp;
  static const u8   ping[1] = {0x01};
  u8                pkt[64], again[64];
  wired_obuf        o  = obuf_of(pkt, sizeof pkt);
  protect_keys      pk = {&k, &hp, 0};
  wired_span        out;
  hspkt_onertt_desc d = {{0, 0}, 9, {ping, 1}, 0, 0, 0, 2};
  onertt_keys(&k, &hp);
  CHECK(hspkt_onertt_build(&pk, &d, &o));
  bytes_memcpy(again, pkt, sizeof again);
  {
    hspkt_onertt_open_desc p2 = {wired_mspan_of(pkt, o.len), 0, 0, 2};
    hspkt_onertt_open_desc p0 = {wired_mspan_of(again, o.len), 0, 0, 0};
    CHECK(hspkt_onertt_open(&pk, &p2, &out));
    CHECK(!hspkt_onertt_open(&pk, &p0, &out));
  }
}

void test_onertt(void) {
  test_onertt_mp_seal();
  test_onertt_mp_wrong_path();
  test_onertt_mp_aes();
  test_onertt_roundtrip();
  test_onertt_byte0();
  test_onertt_tamper();
  test_onertt_truncated_pn();
  test_onertt_min_length_short_pn();
}
