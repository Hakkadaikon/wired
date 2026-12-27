#include "app/http3/server/srvrun/srvrun_impl.h"

static int srvrun_path_in_use(
    const srvrun_cfg* cfg, const srvrun_conn* c, const pathsel_key* k);
static void srvrun_path_valid(
    const srvrun_cfg* cfg, srvrun_conn* c, const pathsel_key* k);
static int srvrun_path_strands(
    const srvrun_cfg*  cfg,
    const srvrun_conn* c,
    const pathsel_key* k,
    int                target);
static void srvrun_path_failed(
    const srvrun_cfg* cfg, srvrun_conn* c, const pathsel_key* k);
static void srvrun_path_revalidate(
    const srvrun_cfg* cfg, srvrun_conn* c, const pathsel_key* k);
static u64 srvrun_path_pto_ms(const srvrun_conn* c);

/* RFC 9000 8.2.3/9.3: k validated. The target or the send path becomes the
 * path to revert to, and a gated target becomes the send path (9.6.2). */
static int srvrun_path_in_use(
    const srvrun_cfg* cfg, const srvrun_conn* c, const pathsel_key* k) {
  pathsel_key t = srvrun_target_key(cfg, c), s = srvrun_send_key(cfg, c);
  return pathsel_key_eq(k, &t) || pathsel_key_eq(k, &s);
}

/* The path has no validated address yet, and k answered instead of the one it
 * sends to. After a non-probing packet from there (srvrun_path_switch) the path
 * stays, and k is the address to return to (RFC 9000 9.3, 9.3.2); before one, a
 * NAT moved the client to k. */
static int srvrun_path_first(
    const srvrun_cfg* cfg, srvrun_conn* c, const pathsel_key* k) {
  pathsel*    p = &c->pth[c->l.txp].path;
  pathsel_key s = srvrun_send_key(cfg, c);
  if (pathsel_key_eq(&p->target, &s)) {
    p->last_valid = *k;
    srvrun_mp_validated(c);
    return 0;
  }
  srvrun_path_move(cfg, c, k);
  return 1;
}

/* k is in use, or becomes the address of a path that has none yet. */
static int srvrun_path_adopts(
    const srvrun_cfg* cfg, srvrun_conn* c, const pathsel_key* k) {
  if (srvrun_path_in_use(cfg, c, k)) {
    return 1;
  }
  return c->mp.slot[c->l.txp].st == MPATH_VALIDATING &&
         srvrun_path_first(cfg, c, k);
}

static void srvrun_path_valid(
    const srvrun_cfg* cfg, srvrun_conn* c, const pathsel_key* k) {
  pathsel* p = &c->pth[c->l.txp].path;
  if (!srvrun_path_adopts(cfg, c, k)) {
    return;
  }
  srvrun_path_cc_restart(cfg, c, k);
  p->last_valid = *k;
  srvrun_mp_validated(c);
  if (!srvrun_path_is_gated_target(c, k)) {
    return;
  }
  p->gated = 0;
  srvrun_path_move(cfg, c, k);
}

/* RFC 9000 8.2.2: a matching PATH_RESPONSE, whatever path it arrived on,
 * validates its slot's path; mismatching data is ignored. Consumes the
 * step's latch. */
void srvrun_apply_path_response(const srvrun_cfg* cfg, srvrun_conn* c) {
  pathsel_key k;
  if (!c->l.path_response_seen_flag) {
    return;
  }
  c->l.path_response_seen_flag = 0;
  if (!pathsel_match(&c->pth[c->l.txp].path, c->l.path_response_data, &k)) {
    return;
  }
  srvrun_path_valid(cfg, c, &k);
  srvrun_path_revalidate(cfg, c, &k);
}

/* RFC 9000 8.2.1/8.2.3: a path validated by a challenge sent below 1200
 * bytes (the anti-amplification limit allowed no more) is challenged again,
 * now validated and so expanded to full size, before its MTU is trusted. */
static void srvrun_path_revalidate(
    const srvrun_cfg* cfg, srvrun_conn* c, const pathsel_key* k) {
  pathsel* p = &c->pth[c->l.txp].path;
  if (!p->matched_small || !srvrun_path_is_valid(c, k)) {
    return;
  }
  srvrun_path_arm(cfg, c, pathsel_claim(p, k, k), c->l.now_ms);
}

/* A failure of k moves the send path back: k is the gated target or the
 * send path itself. */
static int srvrun_path_strands(
    const srvrun_cfg*  cfg,
    const srvrun_conn* c,
    const pathsel_key* k,
    int                target) {
  pathsel_key s = srvrun_send_key(cfg, c);
  return target || pathsel_key_eq(k, &s);
}

/* RFC 10069 3.1: the address the path has come to rest on, which was validated
 * once, does not answer, or carries no 1200 bytes. */
static int srvrun_path_dead(
    const srvrun_cfg* cfg, const srvrun_conn* c, const pathsel_key* k) {
  pathsel_key s = srvrun_send_key(cfg, c);
  return pathsel_key_eq(k, &s) && srvrun_path_is_valid(c, k);
}

/* RFC 9000 9.3.2: k's validation failed. A gated target reverts, and the
 * send path returns to the last validated path with its peer ID; any other
 * path just lost its slot. */
static void srvrun_path_revert(
    const srvrun_cfg* cfg, srvrun_conn* c, const pathsel_key* k) {
  pathsel* p      = &c->pth[c->l.txp].path;
  int      target = srvrun_path_is_gated_target(c, k);
  if (target) {
    p->gated = 0;
  }
  if (srvrun_path_strands(cfg, c, k, target)) {
    srvrun_path_move(cfg, c, &p->last_valid);
  }
}

/* 1 if k was the path's last hope and another path is open. */
static int srvrun_path_drop_dead(
    const srvrun_cfg* cfg, srvrun_conn* c, const pathsel_key* k) {
  return srvrun_path_dead(cfg, c, k) && srvrun_mp_poor(cfg, c, c->l.txp);
}

/* A path that was never validated has nothing to return to: it is given up
 * once no challenge is left (srvrun_mp_check_validation). */
static void srvrun_path_failed(
    const srvrun_cfg* cfg, srvrun_conn* c, const pathsel_key* k) {
  if (c->mp.slot[c->l.txp].st == MPATH_VALIDATING) {
    return;
  }
  if (!srvrun_path_drop_dead(cfg, c, k)) {
    srvrun_path_revert(cfg, c, k);
  }
}

/* RFC 9000 8.2.4: the larger of the current PTO and the PTO a new path
 * starts with (kInitialRtt). */
static u64 srvrun_path_pto_ms(const srvrun_conn* c) {
  rtt     r;
  pto_rtt init;
  rtt_init(&r);
  init = (pto_rtt){r.smoothed_rtt, r.rttvar};
  return u64_max(
      srvrun_pto_deadline_ms(c, c->l.txp, 0),
      pto_duration(init, srvrun_peer_max_ack_delay_us(c), 0) / 1000);
}

/* RFC 9000 8.2.4: three times srvrun_path_pto_ms. */
u64 srvrun_path_abandon_ms(const srvrun_conn* c) {
  return 3 * srvrun_path_pto_ms(c);
}

void srvrun_path_expire(const srvrun_cfg* cfg, srvrun_conn* c, u64 now) {
  pathsel_key k;
  while (pathsel_expire(
      &c->pth[c->l.txp].path, now, srvrun_path_abandon_ms(c), &k)) {
    srvrun_path_failed(cfg, c, &k);
  }
}

/* RFC 9000 9.4: resend an unanswered challenge one PTO (floored like the
 * abandon timer) after it went out, doubling per try (RFC 9002 6.2.1), in
 * the same slot with fresh data; the previous data still matches. */
void srvrun_path_resend(const srvrun_cfg* cfg, srvrun_conn* c, u64 now) {
  pathsel_slot* s =
      pathsel_resend_due(&c->pth[c->l.txp].path, now, srvrun_path_pto_ms(c));
  if (!s) {
    return;
  }
  s->tries++;
  srvrun_path_challenge(cfg, c, s, now);
}
