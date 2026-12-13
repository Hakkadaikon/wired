#include "app/http3/server/srvrun/srvrun_impl.h"

static int srvrun_drain_tick(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs, u64 end_ms);
static u64  srvrun_close_grease_id(void);
static void srvrun_close_drained(const srvrun_cfg* cfg, srvrun_state* st);
static int  srvrun_wt_close_tick(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs, u64 end_ms);
static void srvrun_wt_close_and_wait(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs);

/* Drain phase (RFC 9114 5.2): GOAWAY already sent to every live connection:
 * poll with a timeout instead of blocking forever, so the loop keeps making
 * progress toward the deadline even if the peer sends nothing more.
 * Returns 1 once every connection has drained or the deadline end_ms has
 * passed (the caller should stop), 0 to keep draining. */
static int srvrun_drain_tick(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs, u64 end_ms) {
  if (poll_wait_readable(cfg->fd, SRVRUN_DRAIN_TICK_MS) > 0) {
    srvrun_step(cfg, st, bufs, SRVRUN_RX_BATCH);
  }
  /* shortcut: while UDP is silent the TCP side moves once per tick (200
   * ms), well inside its 3 s drain; wait on its fds here too if a drain
   * ever needs faster turns. */
  srvrun_qx_step(cfg);
  return srvrun_drain_over(cfg, st, end_ms);
}

/* The drain ends once every connection (the TCP side's too) is down or
 * the monotonic clock reached end_ms (SRVRUN_DRAIN_MS after GOAWAY). */
int srvrun_drain_over(
    const srvrun_cfg* cfg, const srvrun_state* st, u64 end_ms) {
  return (srvrun_all_drained(st) && qxsrv_drained(cfg->env->qx)) ||
         srvrun_now_ms(cfg) >= end_ms;
}

/* draft-ietf-webtrans-http3-16 6 (WTH3-081): after WT_CLOSE_SESSION went
 * out, keep serving (receive, or tick the slots so the capsules and their
 * resends go out) until the peer closed every CONNECT stream, bounded by
 * SRVRUN_WT_CLOSE_MS. Returns 1 when the wait is over. */
static int srvrun_wt_close_tick(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs, u64 end_ms) {
  if (poll_wait_readable(cfg->fd, SRVRUN_DRAIN_TICK_MS) > 0) {
    srvrun_step(cfg, st, bufs, SRVRUN_RX_BATCH);
  } else {
    srvrun_fire_ptos(cfg, st);
  }
  return srvrun_wt_close_over(cfg, st, end_ms);
}

/* The wait after WT_CLOSE_SESSION ends once no CONNECT stream is still
 * open or the monotonic clock reached end_ms (SRVRUN_WT_CLOSE_MS later). */
int srvrun_wt_close_over(
    const srvrun_cfg* cfg, const srvrun_state* st, u64 end_ms) {
  return !srvrun_wt_close_waiting(st) || srvrun_now_ms(cfg) >= end_ms;
}

/* WT_CLOSE_SESSION on every live session, pushed out now, then the
 * bounded wait for the peers' CONNECT-stream closes (srvrun_wt_close_tick). */
static void srvrun_wt_close_and_wait(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs) {
  u64 end_ms = srvrun_now_ms(cfg) + SRVRUN_WT_CLOSE_MS;
  srvrun_wt_close_all_live(cfg, st);
  srvrun_fire_ptos(cfg, st);
  while (!srvrun_wt_close_tick(cfg, st, bufs, end_ms)) {
    /* each tick serves; the deadline ends it */
  }
}

/* RFC 9114 8.1 / 9114-077: when about to close with H3_NO_ERROR, occasionally
 * substitute a reserved (grease) error code instead, so a peer's handling of
 * an unrecognized-but-valid code (9114-075: treated as equivalent to
 * H3_NO_ERROR) gets exercised on the wire -- same one-random-byte shape as
 * control_settings_grease_id (control_settings.c), applied to the error-code
 * space instead of the SETTINGS-identifier space. A failed RNG read skips
 * greasing, same fallback. */
static u64 srvrun_close_grease_id(void) {
  u8 b;
  if (!rng_bytes(&b, 1)) {
    return 0;
  }
  if (b & 1) {
    return 0;
  }
  return h3_grease_value(b);
}

/* RFC 9114 5.2: once the drain grace period ends, any connection still up
 * (the peer never finished on its own) is closed by the server with an
 * application-level CONNECTION_CLOSE carrying H3_NO_ERROR -- the graceful
 * shutdown's own completion, distinct from GOAWAY (which merely announces
 * the intent to stop accepting new requests on it). h3_error_send_value
 * substitutes an occasional grease code per connection (9114-077, above). */
static void srvrun_close_drained(const srvrun_cfg* cfg, srvrun_state* st) {
  for (usz i = 0; i < WIRED_CONNTABLE_CAP; i++) {
    if (st->conns[i].up) {
      srvrun_send_app_close(
          cfg, &st->conns[i],
          h3_error_send_value(H3_NO_ERROR, srvrun_close_grease_id()),
          wired_span_of(0, 0));
    }
  }
}

/* Shutdown requested: send GOAWAY to every live connection once, drain for
 * a bounded grace period (RFC 9114 5.2), close the WebTransport sessions,
 * then close whatever is still up. */
void srvrun_shut_drain(
    const srvrun_cfg* cfg, srvrun_state* st, mmsg_buf* bufs) {
  u64 end_ms;
  srvrun_goaway_all(cfg, st);
  end_ms = srvrun_now_ms(cfg) + SRVRUN_DRAIN_MS;
  while (!srvrun_drain_tick(cfg, st, bufs, end_ms)) {
    /* each tick serves; the deadline ends it */
  }
  srvrun_wt_close_and_wait(cfg, st, bufs);
  srvrun_close_drained(cfg, st);
}
