#include "test.h"

/* The server reflects the peer's spin; the client inverts it. */
static void test_spin_roles(void) {
  CHECK(spin_outgoing(1, 0) == 0); /* server reflects 0 */
  CHECK(spin_outgoing(1, 1) == 1); /* server reflects 1 */
  CHECK(spin_outgoing(0, 0) == 1); /* client inverts 0 */
  CHECK(spin_outgoing(0, 1) == 0); /* client inverts 1 */
}

/* The spin bit reads back from and writes into a short-header first byte. */
static void test_spin_byte(void) {
  u8 b = 0x40; /* short header fixed bit, spin clear */
  CHECK(spin_get(b) == 0);
  u8 set = spin_set(b, 1);
  CHECK(spin_get(set) == 1 && (set & 0x40) == 0x40); /* other bits kept */
  CHECK(spin_get(spin_set(set, 0)) == 0);
}

/* A client-server exchange flips the bit once per round trip. */
static void test_spin_cycle(void) {
  int spin       = 0;                            /* start of round */
  int client_out = spin_outgoing(0, spin);       /* client inverts -> 1 */
  int server_out = spin_outgoing(1, client_out); /* server reflects -> 1 */
  int next       = spin_outgoing(0, server_out); /* client inverts -> 0 */
  CHECK(client_out == 1 && server_out == 1 && next == 0); /* back to start */
}

/* spin_outgoing_ex matches spin_outgoing when not disabled, and sends the
 * per-CID random value (ignoring the peer's bit) when disabled. */
static void test_spin_outgoing_ex(void) {
  CHECK(spin_outgoing_ex(1, 0, 0, 1) == spin_outgoing(1, 0));
  CHECK(spin_outgoing_ex(1, 1, 0, 0) == spin_outgoing(1, 1));
  CHECK(spin_outgoing_ex(0, 0, 0, 0) == spin_outgoing(0, 0));
  CHECK(spin_outgoing_ex(1, 1, 1, 0) == 0); /* disabled: the random value */
  CHECK(spin_outgoing_ex(1, 0, 1, 1) == 1);
  CHECK(spin_outgoing_ex(0, 1, 1, 1) == 1);
}

/* Exactly 1/8 of the byte value space selects disablement (RFC 9312 3.8.2
 * "at least one eighth"; also meets RFC 9000 17.4 "at least one in 16"). */
static void test_spin_disabled_selects_one_in_8(void) {
  int count = 0;
  for (int v = 0; v < 256; v++) {
    if (spin_disabled((u8)v)) {
      count++;
    }
  }
  CHECK(count == 32); /* 256/8 */
}

/* RFC 9000 17.4: the random value sent while disabled comes from a bit the
 * 1-in-8 decision does not use, so half the disabled draws send 1. */
static void test_spin_random_independent_of_disable(void) {
  int ones = 0;
  for (int v = 0; v < 256; v++) {
    ones += spin_disabled((u8)v) & spin_random((u8)v);
  }
  CHECK(ones == 16);
}

/* With the client's own independent 1/8 draw the combined disable rate is
 * 1 - (7/8)^2 = 15/64; the server alone already reaches 1/8 even when the
 * client spins on every connection. */
static void test_spin_disabled_combined_rate(void) {
  int client_disabled = 0, either_disabled = 0;
  for (int c = 0; c < 256; c++) {
    for (int s = 0; s < 256; s++) {
      int cd = spin_disabled((u8)c);
      int sd = spin_disabled((u8)s);
      if (cd) {
        client_disabled++;
      }
      if (cd || sd) {
        either_disabled++;
      }
    }
  }
  CHECK(client_disabled == 32 * 256); /* 1/8 of the client's own draws */
  /* 256*256 - 224*224 = 15360 = 60*256. */
  CHECK(either_disabled == 60 * 256);
}

void test_spin(void) {
  test_spin_roles();
  test_spin_byte();
  test_spin_cycle();
  test_spin_outgoing_ex();
  test_spin_disabled_selects_one_in_8();
  test_spin_disabled_combined_rate();
  test_spin_random_independent_of_disable();
}
