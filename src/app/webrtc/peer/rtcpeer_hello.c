#include "app/webrtc/peer/rtcpeer_impl.h"

/* Handshakes that start over. */

/* Handshakes started over per peer. Each costs a key share and a
 * signature, and whoever can write the browser's address as the source of a
 * ClientHello can ask for one. */
#define RTCPEER_ARMS_PER_S 5
#define RTCPEER_ARMS_BURST 10

int rtcpeer_arm(rtcpeer* p) {
  int ok = tokbucket_take(
      &p->g.arms, p->r->now_ms, RTCPEER_ARMS_PER_S, RTCPEER_ARMS_BURST);
  if (ok) {
    rtcpeer_dtls_init(p);
  }
  return ok;
}

/* Datagrams read per peer while a ClientHello is what DTLS waits for, or what
 * it answers again. One costs up to a key exchange and a flight, whether it is
 * new, repeated or refused. A browser sends its own in two datagrams and
 * repeats it a few times. */
#define RTCPEER_HELLOS_PER_S 20
#define RTCPEER_HELLOS_BURST 20

/* A ClientHello in the clear at the start of dg: a record (13 octets) of
 * epoch 0 with a first fragment (12), then the version and the random. */
#define RTCPEER_HELLO_RANDOM 27

static int rtcpeer_is_hello(wired_span dg) {
  static const u8 at[7]   = {0, 3, 4, 13, 19, 20, 21};
  static const u8 want[7] = {22, 0, 0, 1, 0, 0, 0};
  u8              diff    = 0;
  if (dg.n < RTCPEER_HELLO_RANDOM + 32) {
    return 0;
  }
  for (usz i = 0; i < sizeof at; i++) {
    diff |= dg.p[at[i]] ^ want[i];
  }
  return diff == 0;
}

static int rtcpeer_same_hello(const rtcpeer* p, const u8* rnd) {
  return p->g.hello_any &&
         bytes_span_eq(wired_span_of(rnd, 32), wired_span_of(p->g.hello, 32));
}

/* Nothing in the answer so far came from someone who read our flight. */
static int rtcpeer_unproven(const rtcpeer* p) {
  return p->g.dtls.step == 0 && !p->g.dtls.validated;
}

static int rtcpeer_new_hello(rtcpeer* p, const u8* rnd) {
  if (p->g.hello_any && !rtcpeer_arm(p)) {
    return 0;
  }
  p->g.hello_any = 1;
  bytes_memcpy(p->g.hello, rnd, 32);
  return 1;
}

/* A ClientHello that is not the one being answered replaces it: the first
 * one to come may be forged, and the browser's must not be lost to it. The
 * same one again only asks for the flight again. @return 0 = drop it */
static int rtcpeer_meet_hello(rtcpeer* p, const u8* rnd) {
  if (rtcpeer_same_hello(p, rnd)) {
    return 1;
  }
  return rtcpeer_new_hello(p, rnd);
}

static int rtcpeer_hello_due(rtcpeer* p) {
  return tokbucket_take(
      &p->g.hellos, p->r->now_ms, RTCPEER_HELLOS_PER_S, RTCPEER_HELLOS_BURST);
}

static int rtcpeer_hello_ok(rtcpeer* p, wired_span dg) {
  return !rtcpeer_is_hello(dg) ||
         rtcpeer_meet_hello(p, dg.p + RTCPEER_HELLO_RANDOM);
}

int rtcpeer_dtls_welcome(rtcpeer* p, wired_span dg) {
  return !rtcpeer_unproven(p) ||
         (rtcpeer_hello_due(p) && rtcpeer_hello_ok(p, dg));
}
