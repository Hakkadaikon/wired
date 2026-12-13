#include "common/bytes/util/bytes.h"
#include "common/platform/rng/rng.h"
#include "tls/handshake/core/tls/clienthello.h"
#include "tls/handshake/core/tls/x25519.h"
#include "tls/handshake/roles/tcpclient/tlsc_impl.h"

int tlsc_at_boundary(const tlsc* c) { return c->msg_off == c->msg_n; }

static int tlsc_cfg_ok(const tlsc_cfg* cfg) {
  return cfg->host.n - 1 < TLSC_HOST_MAX && cfg->now != 0 &&
         tlsc_alpn_cfg_ok(cfg->alpn);
}

/* RFC 9846 4.2.2: the ClientHello, sent in a plaintext record and folded
 * into the transcript. */
static int tlsc_hello(tlsc* c, const u8* random, wired_obuf* out) {
  u8         pub[32], ch[512];
  wired_obuf chb = obuf_of(ch, sizeof(ch));
  usz        n;
  wired_x25519_base(pub, c->priv);
  n = tls_client_hello_tcp(
      &(clienthello_tcp_in){
          random, pub, wired_span_of(c->host, c->host_n),
          wired_span_of(c->alpn_off, c->alpn_off_n)},
      &chb);
  transcript_add(&c->tr, ch, n);
  return n != 0 &&
         tlsrec_put_plain(TLSREC_HANDSHAKE, 1, wired_span_of(ch, n), out) != 0;
}

int tlsc_start_seeded(
    tlsc* c, const tlsc_cfg* cfg, const u8 seed[64], wired_obuf* out) {
  bytes_memset(c, 0, sizeof(*c));
  c->state = TLSC_ERR;
  if (!tlsc_cfg_ok(cfg)) {
    return 0;
  }
  c->state  = TLSC_HANDSHAKE;
  c->trust  = cfg->trust;
  c->now    = cfg->now;
  c->host_n = cfg->host.n;
  bytes_memcpy(c->host, cfg->host.p, cfg->host.n);
  bytes_memcpy(c->priv, seed + 32, 32);
  tlsc_alpn_init(c, cfg->alpn);
  transcript_init(&c->tr);
  /* nothing is connected yet and tlsc_take never runs: no alert */
  return tlsc_hello(c, seed, out) || tlsc_fail(c, TLSC_ERR, TLSC_AL_NONE);
}

int tlsc_start(tlsc* c, const tlsc_cfg* cfg, wired_obuf* out) {
  u8  seed[64];
  int ok;
  if (!rng_bytes(seed, sizeof(seed))) {
    bytes_memset(c, 0, sizeof(*c)); /* alert TLSC_AL_NONE, nothing sent */
    c->state = TLSC_ERR;
    bytes_wipe(seed, sizeof(seed)); /* a failed read may be partial */
    return 0;
  }
  ok = tlsc_start_seeded(c, cfg, seed, out);
  bytes_wipe(seed, sizeof(seed));
  return ok;
}

wired_mspan tlsc_room(tlsc* c) {
  return wired_mspan_of(c->rx + c->rx_n, sizeof(c->rx) - c->rx_n);
}

/* Consume the record at the head of rx if it is whole. Returns 1 when one
 * was consumed. */
static int tlsc_next(tlsc* c, tlsc_io* io) {
  i64 len = tlsrec_deframe(wired_span_of(c->rx, c->rx_n));
  if (len < 0) {
    return tlsc_fail(c, TLSC_ERR, TLSC_AL_RECORD_OVERFLOW);
  }
  if (len == 0) {
    return 0;
  }
  tlsc_record(c, wired_mspan_of(c->rx, (usz)len), io);
  c->rx_n -= (usz)len;
  bytes_move_down(c->rx, c->rx + len, c->rx_n);
  return 1;
}

/* n more bytes in rx; more than tlsc_room offered is a caller bug, not
 * the peer's: no alert. */
static int tlsc_fill(tlsc* c, usz n) {
  if (n > sizeof(c->rx) - c->rx_n) {
    return tlsc_fail(c, TLSC_ERR, TLSC_AL_NONE);
  }
  c->rx_n += n;
  return 1;
}

int tlsc_take(tlsc* c, usz n, wired_obuf* out, wired_obuf* app) {
  tlsc_io io = {out, app};
  tlsc_fill(c, n);
  while (tlsc_live(c) && tlsc_next(c, &io)) {
  }
  tlsc_alert_flush(c, out);
  return c->state;
}

usz tlsc_seal(tlsc* c, wired_span pt, wired_obuf* out) {
  if (c->state != TLSC_OPEN || c->wr_shut) { /* RFC 9846 6.1: after close */
    return 0;
  }
  return tlsrec_seal(&c->wr, TLSREC_APPDATA, pt, out);
}
