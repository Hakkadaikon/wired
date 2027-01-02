#include "common/bytes/util/bytes.h"
#include "tls/dtls/dtls_impl.h"
#include "tls/handshake/core/tls/handshake.h"

/* Handshake records of both versions: what to store, what a repetition
 * means, what to acknowledge. */

/* RFC 9147 7.1: a quarter of the retransmission timeout. */
#define DTLS_ACK_DELAY (DTLSFL_RTO / 4)

/* DTLS 1.2 sends most of the handshake in the clear. */
static int dtls_clear12(const dtls* d, const dtlsmsg_frag* f) {
  return f->epoch == 0 && dtls_stepping(d) && !dtls_is13(d);
}

/* Fragments worth holding. Before the version is known only the
 * ClientHello is: a client sends nothing else until it is answered. */
static int dtls_wanted(const dtls* d, const dtlsmsg_frag* f) {
  if (d->rec.mode == DTLSREC_MODE_NONE) {
    return f->seq == d->in.next;
  }
  return f->epoch == d->rx_epoch || dtls_clear12(d, f);
}

/* RFC 9147 5.8.1: a repeated ClientHello asks for our flight again, any
 * other repeated message for its ACK. */
static void dtls_dup13(dtls_run* r, const dtlsmsg_frag* f) {
  if (f->epoch) {
    r->d->ack.now = 1;
  } else if (r->d->state == DTLS_HANDSHAKE) {
    r->d->resend = 1;
  }
}

/* RFC 6347 4.2.4. A repeated Finished asks for ours. A protected ClientHello is
 * a renegotiation: it starts over at message_seq 0. */
static void dtls_dup12_up(dtls_run* r, u8 type) {
  if (type == HS_FINISHED) {
    r->d->resend = 1;
  } else if (type == HS_CLIENT_HELLO) {
    dtls_alert(r, DTLS_A_WARNING, DTLS_A_NO_RENEG);
  }
}

/* During the handshake a repeated ClientHello does. */
static void dtls_dup12_hs(dtls_run* r, u8 type) {
  r->d->resend |= type == HS_CLIENT_HELLO;
}

static void dtls_dup12(dtls_run* r, const dtlsmsg_frag* f) {
  int up = r->d->state == DTLS_UP;
  if (f->epoch != (u64)up) {
    return;
  }
  if (up) {
    dtls_dup12_up(r, f->type);
  } else {
    dtls_dup12_hs(r, f->type);
  }
}

/* Once per message: on its last fragment. */
static void dtls_dup(dtls_run* r, const dtlsmsg_frag* f) {
  if (f->off + f->flen != f->len) {
    return;
  }
  if (dtls_is13(r->d)) {
    dtls_dup13(r, f);
  } else {
    dtls_dup12(r, f);
  }
}

/* RFC 9147 7.2: anything of the client's 1.3 answer acknowledges our whole
 * flight. 1.2 waits for the full answer (RFC 6347 4.2.4). */
static void dtls_kept(dtls_run* r, const dtlsmsg_frag* f) {
  dtls* d = r->d;
  (void)f;
  if (dtls_is13(d) && d->state == DTLS_HANDSHAKE) {
    dtlsfl_answered(&d->out, r->now);
  }
}

/* RFC 9147 7.1: out of order, so something is missing. */
static void dtls_gap(dtls_run* r, const dtlsmsg_frag* f) {
  dtls_kept(r, f);
  r->d->ack.now = 1;
}

static void dtls_refused(dtls_run* r, const dtlsmsg_frag* f) {
  (void)r;
  (void)f;
}

/* Bytes that changed mean a broken client only when they are authentic (RFC
 * 9147 5.5). In the clear anyone could have sent either version, so the
 * message starts over with the newer: a forged fragment then costs the
 * client one retransmission, not the handshake. */
static void dtls_conflict(dtls_run* r, const dtlsmsg_frag* f) {
  if (f->epoch) {
    dtls_fail(r, DTLS_A_ILLEGAL);
  } else {
    dtlsmsg_replace(&r->d->in, f);
  }
}

typedef void (*dtls_frag_fn_t)(dtls_run* r, const dtlsmsg_frag* f);

static const dtls_frag_fn_t dtls_frag_fn[] = {
    [DTLSMSG_KEPT]     = dtls_kept,
    [DTLSMSG_GAP]      = dtls_gap,
    [DTLSMSG_OLD]      = dtls_dup,
    [DTLSMSG_REFUSED]  = dtls_refused,
    [DTLSMSG_CONFLICT] = dtls_conflict};

/* A server that keeps no state knows a ClientHello's number only from the
 * ClientHello. */
static void dtls_follow(dtls* d, const dtlsmsg_frag* f) {
  if (dtls_listening(d) && f->seq != d->in.next) {
    dtlsmsg_seek(&d->in, f->seq);
  }
}

static int dtls_store(dtls* d, const dtlsmsg_frag* f) {
  dtls_follow(d, f);
  if (f->seq >= d->in.next && !dtls_wanted(d, f)) {
    return DTLSMSG_REFUSED;
  }
  return dtlsmsg_add(&d->in, f);
}

/* Returns 1 when the fragment is held or was processed before, the
 * condition for acknowledging its record (RFC 9147 7). */
static int dtls_on_frag(dtls_run* r, const dtlsmsg_frag* f) {
  int rc = dtls_store(r->d, f);
  dtls_frag_fn[rc](r, f);
  return rc <= DTLSMSG_OLD;
}

/* The fragments of a record; dtls_frags returns 1 when all were taken. */
static int dtls_frag_next(
    dtls_run* r, const dtlsrec_rec* rec, usz* at, dtlsmsg_frag* f) {
  return dtls_alive(r->d) && dtlsmsg_take(rec->body, at, f);
}

static int dtls_frags(dtls_run* r, const dtlsrec_rec* rec) {
  usz          at = 0;
  int          ok = 1;
  dtlsmsg_frag f;
  f.epoch = rec->epoch;
  while (dtls_frag_next(r, rec, &at, &f)) {
    ok &= dtls_on_frag(r, &f);
  }
  return ok && at == rec->body.n;
}

static int dtls_ackable(const dtls* d, const dtlsrec_rec* rec) {
  return dtls_is13(d) && rec->epoch > 0;
}

static void dtls_note_ack(dtls_run* r, const dtlsrec_rec* rec) {
  dtlsack* a = &r->d->ack;
  if (!dtls_ackable(r->d, rec)) {
    return;
  }
  dtlsack_add(a, (dtlsack_rn){rec->epoch, rec->seq});
  a->at = a->at ? a->at : r->now + DTLS_ACK_DELAY;
}

static int dtls_msg_next(const dtls* d, dtlsmsg_whole* m) {
  return dtls_alive(d) && dtlsmsg_ready(&d->in, m);
}

/* RFC 6347 4.2.1: the answer to a ClientHello has its record number, so that
 * none is used twice however many cookies are sent without a memory of them.
 * 1.3 clients check for replays alike. */
static void dtls_renumber(dtls* d, const dtlsrec_rec* rec) {
  if (dtls_listening(d)) {
    d->rec.seq0 = rec->seq;
  }
}

void dtls_on_handshake(dtls_run* r, const dtlsrec_rec* rec) {
  dtlsmsg_whole m;
  dtls_renumber(r->d, rec);
  if (dtls_frags(r, rec)) {
    dtls_note_ack(r, rec);
  }
  while (dtls_msg_next(r->d, &m)) {
    dtls_deliver(r, &m);
  }
}
