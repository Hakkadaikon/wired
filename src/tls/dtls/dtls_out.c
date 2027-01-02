#include "common/bytes/util/bytes.h"
#include "common/bytes/util/num.h"
#include "tls/dtls/dtls_impl.h"

/* Everything that leaves: single records, alerts, ACKs and flights. */

/* RFC 9147 5.1: at most three times what came in, until the client has
 * shown that it receives. A datagram over the limit counts as lost. */
static int dtls_may_send(dtls* d, usz n) {
  if (d->validated | d->reached) {
    return 1;
  }
  return u64_sub_ok(d->credit, n, &d->credit);
}

/* send may close the association, and a wiped one has no credit: what the
 * caller still had to send then stays here. */
static void dtls_out_dg(dtls_run* r, const u8* p, usz n) {
  if (n && dtls_may_send(r->d, n)) {
    r->io->send(r->io->ctx, wired_span_of(p, n));
  }
}

void dtls_record(dtls_run* r, u8 type, u64 epoch, wired_span body) {
  u8  dg[DTLS_DGRAM_MAX];
  u64 seq;
  dtls_out_dg(r, dg, dtlsrec_write(&r->d->rec, epoch, type, body, dg, &seq));
}

void dtls_alert(dtls_run* r, u8 level, u8 desc) {
  u8 b[2] = {level, desc};
  dtls_record(r, DTLSREC_ALERT, r->d->tx_epoch, wired_span_of(b, 2));
}

void dtls_wipe(dtls* d, int state) {
  bytes_wipe(d, sizeof *d);
  d->state = state;
}

/* The alert is made first, and sent when the association has already ended:
 * send may call dtls_close, which finds nothing to close then. */
void dtls_end(dtls_run* r, u8 level, u8 desc, int state) {
  u8  b[2] = {level, desc}, dg[DTLSREC_OVERHEAD + 2];
  u64 seq;
  usz n = dtlsrec_write(
      &r->d->rec, r->d->tx_epoch, DTLSREC_ALERT, wired_span_of(b, 2), dg, &seq);
  int ok = n && dtls_may_send(r->d, n);
  dtls_wipe(r->d, state);
  if (ok) {
    r->io->send(r->io->ctx, wired_span_of(dg, n));
  }
}

void dtls_fail(dtls_run* r, u8 desc) {
  dtls_end(r, DTLS_A_FATAL, desc, DTLS_FAILED);
}

/* After the handshake every record is acknowledged once; during it the
 * list keeps covering the whole flight (RFC 9147 7). */
void dtls_send_ack(dtls_run* r) {
  dtlsack* a = &r->d->ack;
  u8       b[DTLSACK_LEN];
  a->now = 0;
  a->at  = 0;
  if (a->n == 0) {
    return;
  }
  dtls_record(
      r, DTLSREC_ACK, r->d->tx_epoch, wired_span_of(b, dtlsack_write(a, b)));
  if (r->d->state == DTLS_UP) {
    a->n = 0;
  }
}

/* A datagram being filled with a flight's records. */
typedef struct {
  u8  dg[DTLS_MTU];
  usz n;
} dtls_pack;

static usz dtls_flight_mtu(const dtls* d) {
  return d->out.small ? DTLSFL_SMALL_MTU : DTLS_MTU;
}

static void dtls_pack_add(
    dtls_run* r, dtls_pack* p, usz k, const dtlsfl_chunk* c, const u8* body) {
  dtlsack_rn rn = {c->epoch, 0};
  if (p->n + c->n + DTLSREC_OVERHEAD > dtls_flight_mtu(r->d)) {
    dtls_out_dg(r, p->dg, p->n);
    p->n = 0;
  }
  p->n += dtlsrec_write(
      &r->d->rec, c->epoch, c->type, wired_span_of(body, c->n), p->dg + p->n,
      &rn.seq);
  dtlsfl_note(&r->d->out, k, c->units, rn);
}

static void dtls_flight_send(dtls_run* r) {
  dtls_pack    p;
  dtlsfl_chunk c;
  u8           body[DTLSMSG_HDR + DTLSFL_FRAG];
  p.n = 0;
  for (usz k = 0; dtlsfl_get(&r->d->out, k, body, &c); k += c.units) {
    if (!dtlsfl_acked(&r->d->out, k)) {
      dtls_pack_add(r, &p, k, &c, body);
    }
  }
  dtls_out_dg(r, p.dg, p.n);
}

static int dtls_may_repeat(const dtlsfl* f) {
  return f->live && f->rounds < DTLSFL_ROUNDS;
}

/* RFC 6347 4.2.4: the server's last 1.2 flight has no timer; the client
 * asks for it again by repeating its own. */
static int dtls_timed(const dtls* d) {
  return d->rec.mode == DTLSREC_MODE_13 || d->state == DTLS_HANDSHAKE;
}

void dtls_flight(dtls_run* r) {
  dtlsfl* f = &r->d->out;
  if (!dtls_may_repeat(f)) {
    return;
  }
  dtlsfl_sending(f, r->now);
  f->at = dtls_timed(r->d) ? r->now + f->rto : 0;
  dtls_flight_send(r);
}
