#include "crypto/asymmetric/ecc/p384/p384_point.h"

#include "test.h"

/* Known multiples kG generated with Python from the P-384 domain parameters. */
static const u8 pp_k2_x[48] = {
    0x08, 0xd9, 0x99, 0x05, 0x7b, 0xa3, 0xd2, 0xd9, 0x69, 0x26, 0x00, 0x45,
    0xc5, 0x5b, 0x97, 0xf0, 0x89, 0x02, 0x59, 0x59, 0xa6, 0xf4, 0x34, 0xd6,
    0x51, 0xd2, 0x07, 0xd1, 0x9f, 0xb9, 0x6e, 0x9e, 0x4f, 0xe0, 0xe8, 0x6e,
    0xbe, 0x0e, 0x64, 0xf8, 0x5b, 0x96, 0xa9, 0xc7, 0x52, 0x95, 0xdf, 0x61};
static const u8 pp_k2_y[48] = {
    0x8e, 0x80, 0xf1, 0xfa, 0x5b, 0x1b, 0x3c, 0xed, 0xb7, 0xbf, 0xe8, 0xdf,
    0xfd, 0x6d, 0xba, 0x74, 0xb2, 0x75, 0xd8, 0x75, 0xbc, 0x6c, 0xc4, 0x3e,
    0x90, 0x4e, 0x50, 0x5f, 0x25, 0x6a, 0xb4, 0x25, 0x5f, 0xfd, 0x43, 0xe9,
    0x4d, 0x39, 0xe2, 0x2d, 0x61, 0x50, 0x1e, 0x70, 0x0a, 0x94, 0x0e, 0x80};
static const u8 pp_k7_x[48] = {
    0x28, 0x3c, 0x1d, 0x73, 0x65, 0xce, 0x47, 0x88, 0xf2, 0x9f, 0x8e, 0xbf,
    0x23, 0x4e, 0xdf, 0xfe, 0xad, 0x6f, 0xe9, 0x97, 0xfb, 0xea, 0x5f, 0xfa,
    0x2d, 0x58, 0xcc, 0x9d, 0xfa, 0x7b, 0x1c, 0x50, 0x8b, 0x05, 0x52, 0x6f,
    0x55, 0xb9, 0xeb, 0xb2, 0x04, 0x0f, 0x05, 0xb4, 0x8f, 0xb6, 0xd0, 0xe1};
static const u8 pp_k7_y[48] = {
    0x94, 0x75, 0xc9, 0x90, 0x61, 0xe4, 0x1b, 0x88, 0xba, 0x52, 0xef, 0xdb,
    0x8c, 0x16, 0x90, 0x47, 0x1a, 0x61, 0xd8, 0x67, 0xed, 0x79, 0x97, 0x29,
    0xd9, 0xc9, 0x2c, 0xd0, 0x1d, 0xbd, 0x22, 0x56, 0x30, 0xd8, 0x4e, 0xde,
    0x32, 0xa7, 0x8f, 0x9e, 0x64, 0x66, 0x4c, 0xda, 0xc5, 0x12, 0xef, 0x8c};

/* The group order n; nG must be the point at infinity. */
static const u8 pp_n[48] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2,
    0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73};

/* A small scalar as 48-byte big-endian. */
static void pp_scalar(u8 k[48], u8 v) {
  for (usz i = 0; i < 48; i++) {
    k[i] = 0;
  }
  k[47] = v;
}

static void pp_expect(const ec_point384* r, const u8* x, const u8* y) {
  u8 gx[48], gy[48];
  CHECK(r->inf == 0);
  fp384_to_be(gx, r->x);
  fp384_to_be(gy, r->y);
  for (usz i = 0; i < 48; i++) {
    CHECK(gx[i] == x[i]);
  }
  for (usz i = 0; i < 48; i++) {
    CHECK(gy[i] == y[i]);
  }
}

/* G is on the curve. */
static void test_p384_g_on_curve(void) {
  CHECK(p384_point_on_curve(&p384_g) == 1);
}

/* 2G and 7G match the known multiples and stay on the curve. */
static void test_p384_scalar(void) {
  ec_point384 r;
  u8          k[48];
  pp_scalar(k, 2);
  p384_point_mul(&r, k, &p384_g);
  pp_expect(&r, pp_k2_x, pp_k2_y);
  CHECK(p384_point_on_curve(&r) == 1);
  pp_scalar(k, 7);
  p384_point_mul(&r, k, &p384_g);
  pp_expect(&r, pp_k7_x, pp_k7_y);
}

/* nG is the point at infinity. */
static void test_p384_order(void) {
  ec_point384 r;
  p384_point_mul(&r, pp_n, &p384_g);
  CHECK(r.inf == 1);
}

/* point_add(G,G) == point_mul(2, G). */
static void test_p384_double_eq_add(void) {
  ec_point384 a;
  p384_point_add(&a, &p384_g, &p384_g);
  pp_expect(&a, pp_k2_x, pp_k2_y);
}

/* The point at infinity: on the curve by convention, G + O == G. */
static void test_p384_point_infinity_ops(void) {
  ec_point384 o = {{0}, {0}, 1};
  ec_point384 r = {{0}, {0}, 0};
  CHECK(p384_point_on_curve(&o) == 1);
  p384_point_add(&r, &p384_g, &o);
  CHECK(r.inf == 0);
  CHECK(fp384_eq(r.x, p384_g.x) == 1);
  CHECK(fp384_eq(r.y, p384_g.y) == 1);
}

static void pp_hb48(const char* hex, u8 out[48]) {
  for (int i = 0; i < 48; i++) {
    u8 hi = (u8)hex[2 * i], lo = (u8)hex[2 * i + 1];
    out[i] = (u8)(((hi <= '9' ? hi - '0' : hi - 'a' + 10) << 4) |
                  (lo <= '9' ? lo - '0' : lo - 'a' + 10));
  }
}

static int pp_on_curve_hex(const char* xh, const char* yh) {
  u8          xb[48], yb[48];
  ec_point384 q = {{0}, {0}, 0};
  pp_hb48(xh, xb);
  pp_hb48(yh, yb);
  fp384_from_be(q.x, xb);
  fp384_from_be(q.y, yb);
  return p384_point_on_curve(&q);
}

/* SP 800-186 D.1.1.1: both coordinates of Q lie in [0, p-1]. */
static void test_p384_on_curve_coord_range(void) {
  static const char zero[] =
      "000000000000000000000000000000000000000000000000"
      "000000000000000000000000000000000000000000000000";
  static const char p[] =
      "ffffffffffffffffffffffffffffffffffffffffffffffff"
      "fffffffffffffffeffffffff0000000000000000ffffffff";
  static const char pm1[] =
      "ffffffffffffffffffffffffffffffffffffffffffffffff"
      "fffffffffffffffeffffffff0000000000000000fffffffe";
  static const char y0[] =
      "c306610fb0ae5a159cf45c06069f22a6c5eb3641c602d42d"
      "ea2c4b4f75550793406d80d2b91ad54f9048bd487af1ade1";
  static const char y1[] =
      "8cdeadbbd04911a3c1931e26df3fa6439dca9c7eb286fbd4"
      "6fc319f0e2bb780232baf57825fc0c1912ada2fefe84024c";
  CHECK(pp_on_curve_hex(zero, y0) == 1);
  CHECK(pp_on_curve_hex(p, y0) == 0); /* x = p aliases x = 0 */
  CHECK(pp_on_curve_hex(pm1, y1) == 1);
  CHECK(pp_on_curve_hex(zero, p) == 0);
}

void test_p384_point(void) {
  test_p384_on_curve_coord_range();
  test_p384_g_on_curve();
  test_p384_scalar();
  test_p384_order();
  test_p384_double_eq_add();
  test_p384_point_infinity_ops();
}
