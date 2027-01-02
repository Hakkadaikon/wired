#include "tls/dtls/dtlspair.h"

#include "common/bytes/util/be.h"
#include "tls/dtls/dtls_impl.h"

/* RFC 9147 5.11, RFC 6347 4.2.8. */

void dtlspair_init(dtlspair* p, const dtls_cfg* cfg) {
  p->cfg = *cfg;
  p->cur = 0;
  dtls_init(&p->d[0], cfg);
  dtls_init(&p->d[1], cfg);
}

static dtls* dtlspair_next(dtlspair* p) { return &p->d[!p->cur]; }

/* Up already in a callback that it makes itself. */
dtls* dtlspair_now(dtlspair* p) {
  dtls* next = dtlspair_next(p);
  return dtls_state(next) == DTLS_UP ? next : &p->d[p->cur];
}

/* A handshake record in the clear; an association that is up ignores it. */
static int dtlspair_clear_hs(wired_span dg) {
  return dg.n >= DTLSREC_HDR && dg.p[0] == DTLSREC_HS &&
         be_get_be16(dg.p + 3) == 0;
}

/* The successor gets what may begin it and, once it has begun, everything:
 * only trying tells whose a protected record is. */
static int dtlspair_takes(const dtls* next, wired_span dg) {
  return dtls_stepping(next) || dtlspair_clear_hs(dg);
}

/* Nothing can follow an association that is still being made. */
static int dtlspair_follows(dtlspair* p, wired_span dg) {
  return dtls_state(&p->d[p->cur]) != DTLS_HANDSHAKE &&
         dtlspair_takes(dtlspair_next(p), dg);
}

static void dtlspair_renew(dtlspair* p) {
  dtls_wipe(dtlspair_next(p), DTLS_CLOSED);
  dtls_init(dtlspair_next(p), &p->cfg);
}

/* The successor has the client's Finished, or has failed. */
static int dtlspair_settle(dtlspair* p) {
  int st = dtls_state(dtlspair_next(p));
  int up = st == DTLS_UP;
  p->cur ^= up;
  if (st != DTLS_HANDSHAKE) {
    dtlspair_renew(p);
  }
  return up;
}

int dtlspair_on_dgram(
    dtlspair* p, u64 now_ms, wired_mspan dg, const dtls_io* io) {
  int more = dtlspair_follows(p, wired_span_of(dg.p, dg.n));
  dtls_on_dgram(&p->d[p->cur], now_ms, dg, io);
  if (more) {
    dtls_on_dgram(dtlspair_next(p), now_ms, dg, io);
  }
  return dtlspair_settle(p);
}

void dtlspair_tick(dtlspair* p, u64 now_ms, const dtls_io* io) {
  dtls_tick(&p->d[0], now_ms, io);
  dtls_tick(&p->d[1], now_ms, io);
  dtlspair_settle(p);
}
