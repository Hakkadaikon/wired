#include "tls/dtls/dtls.h"

#include "common/bytes/util/bytes.h"
#include "tls/dtls/dtls_impl.h"

void dtls_init(dtls* d, const dtls_cfg* cfg) {
  bytes_memset(d, 0, sizeof *d);
  d->cfg     = *cfg;
  d->state   = DTLS_HANDSHAKE;
  d->out.rto = DTLSFL_RTO;
  sha256_init(&d->th);
}

/* A flight sent again keeps its timer: the loss says more about the path
 * than one round trip does (RFC 9147 5.8.2). */
static int dtls_rtt_news(const dtls* d, u32 rtt_ms) {
  return rtt_ms && d->out.rounds <= 1;
}

void dtls_set_path(dtls* d, u32 rtt_ms, int valid) {
  if (dtls_rtt_news(d, rtt_ms)) {
    d->out.rto = dtlsfl_timer(rtt_ms);
  }
  d->reached |= valid != 0;
}

void dtls_new_path(dtls* d, u32 rtt_ms) {
  if (d->out.at) {
    dtlsfl_restart(&d->out, rtt_ms);
  }
}

int dtls_state(const dtls* d) { return d->state; }

/* Alerts that count: protected ones, and for 1.2, whose handshake is in
 * the clear, those before the keys. A forged plaintext alert must not end
 * a 1.3 connection; a client that gives up there simply goes silent. */
static int dtls_clear_alerts(const dtls* d) {
  return d->rec.mode == DTLSREC_MODE_12 && d->state == DTLS_HANDSHAKE;
}

static int dtls_alert_ok(const dtls* d, const dtlsrec_rec* rec) {
  return rec->body.n == 2 && (rec->epoch > 0 || dtls_clear_alerts(d));
}

/* RFC 9846 6: in 1.3 the level means nothing. */
static int dtls_alert_fatal(const dtls* d, const u8* a) {
  if (d->rec.mode == DTLSREC_MODE_13) {
    return a[1] != DTLS_A_USER_CANCELED;
  }
  return a[0] == DTLS_A_FATAL;
}

static void dtls_take_alert(dtls_run* r, const u8* a) {
  if (a[1] == DTLS_A_CLOSE) {
    dtls_close(r->d, r->io);
  } else if (dtls_alert_fatal(r->d, a)) {
    dtls_wipe(r->d, DTLS_FAILED);
  }
}

static void dtls_on_alert(dtls_run* r, const dtlsrec_rec* rec) {
  if (dtls_alert_ok(r->d, rec)) {
    dtls_take_alert(r, rec->body.p);
  }
}

/* Application data under application keys only: epoch 1 of 1.2, epoch 3
 * and up of 1.3, and only after the client's Finished. */
static u64 dtls_app_epoch(const dtls* d) {
  return d->rec.mode == DTLSREC_MODE_13 ? 3 : 1;
}

static int dtls_app_ok(const dtls* d, const dtlsrec_rec* rec) {
  return d->state == DTLS_UP && rec->epoch >= dtls_app_epoch(d) &&
         rec->body.n > 0;
}

static void dtls_on_app(dtls_run* r, const dtlsrec_rec* rec) {
  if (dtls_app_ok(r->d, rec)) {
    r->io->on_data(r->io->ctx, rec->body);
  }
}

/* RFC 5246 7.1: the epoch in the record says which keys apply, so a
 * ChangeCipherSpec switches nothing and an early one does no harm. */
static void dtls_on_ccs(dtls_run* r, const dtlsrec_rec* rec) {
  (void)r;
  (void)rec;
}

typedef void (*dtls_rec_fn)(dtls_run* r, const dtlsrec_rec* rec);

static dtls_rec_fn dtls_rec_by_type(u8 type) {
  static const dtls_rec_fn fn[8] = {
      [DTLSREC_CCS - 20]   = dtls_on_ccs,
      [DTLSREC_ALERT - 20] = dtls_on_alert,
      [DTLSREC_HS - 20]    = dtls_on_handshake,
      [DTLSREC_APP - 20]   = dtls_on_app,
      [DTLSREC_ACK - 20]   = dtls_on_ack};
  u8          i = (u8)(type - 20);
  dtls_rec_fn f = i < 8 ? fn[i] : 0;
  return f ? f : dtls_on_ccs;
}

/* A protected record could only be made by someone who read our flight,
 * the random in it above all. */
static void dtls_on_rec(dtls_run* r, const dtlsrec_rec* rec) {
  r->d->validated |= rec->epoch > 0;
  dtls_rec_by_type(rec->type)(r, rec);
}

static int dtls_reads_on(const dtls_run* r) {
  return dtls_alive(r->d) && !r->refused;
}

/* One record; 0 when the datagram is done. */
static int dtls_next_rec(dtls_run* r, wired_mspan dg, usz* at) {
  dtlsrec_rec rec;
  int         rc = dtlsrec_read(&r->d->rec, dg, at, &rec);
  if (rc == DTLSREC_GOT) {
    dtls_on_rec(r, &rec);
  }
  return rc != DTLSREC_STOP && dtls_reads_on(r);
}

/* What the datagram as a whole called for. */
static void dtls_resend(dtls_run* r) {
  if (r->d->resend) {
    r->d->resend = 0;
    dtls_flight(r);
  }
}

static void dtls_settle(dtls_run* r) {
  if (r->d->ack.now) {
    dtls_send_ack(r);
  }
  dtls_resend(r);
  if (dtlsrec_worn(&r->d->rec)) {
    dtls_fail(r, DTLS_A_BAD_MAC);
  }
}

static void dtls_drain(dtls_run* r, wired_mspan dg) {
  usz at = 0;
  while (dtls_next_rec(r, dg, &at)) {
  }
}

static void dtls_earn(dtls* d, usz n) {
  if (!d->validated) {
    d->credit += 3 * (u64)n;
  }
}

void dtls_on_dgram(dtls* d, u64 now_ms, wired_mspan dg, const dtls_io* io) {
  dtls_run r = {d, now_ms, io, 0};
  if (!dtls_alive(d)) {
    return;
  }
  dtls_earn(d, dg.n);
  dtls_drain(&r, dg);
  if (dtls_alive(d)) {
    dtls_settle(&r);
  }
}

static int dtls_app_size_ok(usz n) { return n > 0 && n <= DTLS_APP_MAX; }

int dtls_send(dtls* d, wired_span app, const dtls_io* io) {
  dtls_run r = {d, 0, io, 0};
  if (d->state != DTLS_UP || !dtls_app_size_ok(app.n)) {
    return 0;
  }
  dtls_record(&r, DTLSREC_APP, d->tx_epoch, app);
  return 1;
}

int dtls_srtp_keys(const dtls* d, dtls_srtp* out) {
  if (d->state != DTLS_UP || d->srtp.profile == 0) {
    return 0;
  }
  *out = d->srtp;
  return 1;
}

void dtls_close(dtls* d, const dtls_io* io) {
  dtls_run r = {d, 0, io, 0};
  if (dtls_alive(d)) {
    dtls_alert(&r, DTLS_A_WARNING, DTLS_A_CLOSE);
    dtls_wipe(d, DTLS_CLOSED);
  }
}
