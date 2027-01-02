#include "common/bytes/util/bytes.h"
#include "tls/dtls/dtls_impl.h"
#include "tls/handshake/core/tls/handshake.h"

/* The client's messages in order, for both versions, and the transcript. */

#define DTLS_HS_KEX12 16 /* ClientKeyExchange */

int dtls_alive(const dtls* d) { return d->state <= DTLS_UP; }

int dtls_is13(const dtls* d) { return d->rec.mode == DTLSREC_MODE_13; }

wired_span dtls_body(const dtlsmsg_whole* m) {
  return bytes_sub(m->raw, DTLSMSG_HDR, m->raw.n);
}

/* RFC 6347 4.2.6: 1.2 hashes the DTLS header; RFC 9147 5.2: 1.3 leaves out
 * message_seq and the fragment fields. */
void dtls_th_add(dtls* d, wired_span raw) {
  usz head = dtls_is13(d) ? 4 : DTLSMSG_HDR;
  sha256_update(&d->th, raw.p, head);
  sha256_update(&d->th, raw.p + DTLSMSG_HDR, raw.n - DTLSMSG_HDR);
}

void dtls_th_hash(const dtls* d, u8 out[32]) {
  sha256_ctx c = d->th;
  sha256_final(&c, out);
}

void dtls_emit(dtls* d, usz tls_n, u64 epoch) {
  wired_span raw = dtlsfl_add(&d->out, tls_n, epoch);
  if (raw.n) {
    dtls_th_add(d, raw);
  }
}

static int dtls_cert_fits(const dtls* d) {
  return d->cfg.cert.n > 0 && d->cfg.cert.n <= DTLS_CERT_MAX;
}

static int dtls_accept(dtls_run* r, dtls_ch* ch, const dtlsmsg_whole* m) {
  return dtls_ch_version(ch) == DTLS_V13 ? dtls13_accept(r, ch, m)
                                         : dtls12_accept(r, ch, m);
}

static int dtls_choose(dtls_run* r, dtls_ch* ch, const dtlsmsg_whole* m) {
  int a = dtls_need(dtls_ch_version(ch) != 0, DTLS_A_VERSION);
  a     = a ? a : dtls_ch_media(ch);
  return a ? a : dtls_accept(r, ch, m);
}

static int dtls_cfg_ok(const dtls* d) {
  return dtls_cert_fits(d) && dtls_cookie_ready(d);
}

static int dtls_first_ok(const dtls* d, const dtlsmsg_whole* m) {
  if (m->type != HS_CLIENT_HELLO) {
    return DTLS_A_UNEXPECTED;
  }
  return dtls_need(dtls_cfg_ok(d), DTLS_A_INTERNAL);
}

static int dtls_hello(dtls_run* r, const dtlsmsg_whole* m) {
  dtls_ch ch;
  int     a = dtls_first_ok(r->d, m);
  a         = a ? a : dtls_ch_read(dtls_body(m), &ch);
  return a ? a : dtls_choose(r, &ch, m);
}

/* The client's messages after its ClientHello, each with the epoch that
 * must protect it. */
typedef struct {
  u8          type;
  u8          epoch;
  dtls_msg_fn fn;
} dtls_step;

static const dtls_step dtls_steps[2][4] = {
    {{HS_CERTIFICATE, 0, dtls12_cert},
     {DTLS_HS_KEX12, 0, dtls12_kex},
     {HS_CERTIFICATE_VERIFY, 0, dtls12_verify},
     {HS_FINISHED, 1, dtls12_finished}},
    {{HS_CERTIFICATE, 2, dtls13_cert},
     {HS_CERTIFICATE_VERIFY, 2, dtls13_verify},
     {HS_FINISHED, 2, dtls13_finished}}};

/* Handshake steps apply: the version is known and the peer not done. */
int dtls_stepping(const dtls* d) {
  return d->rec.mode != DTLSREC_MODE_NONE && d->state == DTLS_HANDSHAKE;
}

static const dtls_step* dtls_step_now(const dtls* d) {
  return &dtls_steps[dtls_is13(d)][d->step];
}

static int dtls_expected(dtls_run* r, const dtlsmsg_whole* m) {
  const dtls_step* s = dtls_step_now(r->d);
  if (m->type != s->type) {
    return DTLS_A_UNEXPECTED;
  }
  r->d->step++;
  return s->fn(r, m);
}

static int dtls_late(dtls_run* r, const dtlsmsg_whole* m) {
  return dtls_is13(r->d) ? dtls_on_update(r, m) : dtls12_late(r, m);
}

static int dtls_handle(dtls_run* r, const dtlsmsg_whole* m) {
  if (r->d->state == DTLS_UP) {
    return dtls_late(r, m);
  }
  return dtls_stepping(r->d) ? dtls_expected(r, m) : dtls_hello(r, m);
}

/* A second ClientHello in the clear is not our client's. */
static int dtls_clear_hello(const dtlsmsg_whole* m) {
  return m->epoch == 0 && m->type == HS_CLIENT_HELLO;
}

/* A Finished sent in the clear, say, is thrown away, and the protected one
 * still awaited (RFC 5246 7.4.9). */
static int dtls_epoch_ok(const dtls* d, const dtlsmsg_whole* m) {
  if (!dtls_stepping(d)) {
    return 1;
  }
  return m->epoch == dtls_step_now(d)->epoch && !dtls_clear_hello(m);
}

/* A ClientHello that cannot be accepted gets its alert, but anyone may have
 * sent it: the wait for the real client goes on. What else is in the
 * datagram is dropped, or one could ask for a key exchange per record. */
static void dtls_refuse(dtls_run* r, int a) {
  if (r->d->rec.mode == DTLSREC_MODE_NONE) {
    r->refused = 1;
    dtls_alert(r, DTLS_A_FATAL, (u8)a);
    dtlsmsg_init(&r->d->in);
  } else {
    dtls_fail(r, (u8)a);
  }
}

void dtls_deliver(dtls_run* r, const dtlsmsg_whole* m) {
  int ok = dtls_epoch_ok(r->d, m);
  int a;
  dtlsmsg_pop(&r->d->in, ok);
  a = ok ? dtls_handle(r, m) : 0;
  if (a) {
    dtls_refuse(r, a);
  }
}
