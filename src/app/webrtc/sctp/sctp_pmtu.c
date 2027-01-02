#include "app/webrtc/sctp/sctp_impl.h"
#include "common/platform/rng/rng.h"

/* Path MTU discovery with probes only (RFC 8899, RFC 8261 6.1): a HEARTBEAT
 * filled up with PAD to the size probed (RFC 4820 3, RFC 8899 6.2.1.2), and
 * nothing else is larger than what was confirmed. DATA chunks always fit a
 * packet of SCTP_MTU, so what a path no longer carries can go out again in
 * smaller packets. */

/* Packets that fill the usual MTUs (RFC 8899 5.3.2), IPv6 and IPv4, after
 * IP, UDP and DTLS: 1280, 1400, 1420, 1492 and 1500. */
static const u16 sctp_pm_sizes[] = {1192, 1212, 1312, 1332, 1352,
                                    1404, 1412, 1424, 1432};

#define SCTP_PM_NSIZES (sizeof sctp_pm_sizes / sizeof sctp_pm_sizes[0])

/* MAX_PLPMTU. */
static u16 sctp_pm_max(const sctp* s) {
  return (u16)u64_min(s->cfg.max_pkt & ~3u, SCTP_PKT_MAX);
}

/* The next size to try, 0 = there is none. */
static u16 sctp_pm_usual(u16 above) {
  usz i = 0;
  while (i < SCTP_PM_NSIZES - 1 && sctp_pm_sizes[i] <= above) {
    i++;
  }
  return sctp_pm_sizes[i];
}

static u16 sctp_pm_larger(const sctp* s) {
  u16 max = sctp_pm_max(s);
  return s->plpmtu < max ? (u16)u64_min(sctp_pm_usual(s->plpmtu), max) : 0;
}

static void sctp_pm_enter(sctp* s, int st) {
  s->pm_st    = (u8)st;
  s->pm_size  = 0;
  s->pm_count = 0;
  s->pm_big   = 0;
  s->pm_hit   = 0;
}

/* Back to BASE_PLPMTU, to be confirmed at the next tick. */
static void sctp_pm_base(sctp* s) {
  s->plpmtu = SCTP_MTU;
  sctp_pm_enter(s, SCTP_PM_BASE);
  s->tm[SCTP_TPMTU] = 1;
}

void sctp_pm_reset(sctp* s) {
  s->plpmtu = SCTP_MTU;
  sctp_pm_enter(s, SCTP_PM_OFF);
}

/* RFC 8899 6.2.3.1: once SCTP connectivity has been confirmed. */
void sctp_pm_start(sctp_call* c) {
  if (sctp_pm_max(c->s) > SCTP_MTU) {
    sctp_pm_base(c->s);
  }
}

void sctp_path_changed(sctp* s) {
  sctp_cc_path(s);
  if (s->pm_st != SCTP_PM_OFF) {
    sctp_pm_base(s);
  }
}

/* ---- probes ---- */

#define SCTP_PM_INFO (4 + sizeof((sctp*)0)->pm_tag)

/* Alone in its packet: a lost probe must cost nothing else (RFC 8899
 * 4.1). */
static void sctp_pm_probe(sctp_call* c, u16 size) {
  sctp* s = c->s;
  u8*   p;
  sctp_arm(c, SCTP_TPMTU, SCTP_PM_PROBE_MS);
  if (!rng_bytes(s->pm_tag, sizeof s->pm_tag)) {
    return;
  }
  sctp_flush(c);
  c->cap = size;
  p      = sctp_add(c, SCTP_C_HB, 0, SCTP_PM_INFO);
  sctp_put_tlv(p, 1, SCTP_PM_INFO);
  bytes_memcpy(p + 4, s->pm_tag, sizeof s->pm_tag);
  (void)sctp_add(c, SCTP_C_PAD, 0, size - c->n - 4);
  s->pm_size = size;
  sctp_flush(c);
}

static u16 sctp_pm_next(const sctp* s) {
  return s->pm_st == SCTP_PM_SEARCH ? sctp_pm_larger(s) : SCTP_MTU;
}

/* The PMTU_RAISE_TIMER is over: what had ended begins again. */
static void sctp_pm_resume(sctp* s) {
  s->pm_st = s->pm_st == SCTP_PM_DONE ? SCTP_PM_SEARCH : s->pm_st;
  s->pm_st = s->pm_st == SCTP_PM_ERROR ? SCTP_PM_BASE : s->pm_st;
}

static void sctp_pm_go(sctp_call* c) {
  u16 size;
  sctp_pm_resume(c->s);
  size = sctp_pm_next(c->s);
  if (size) {
    sctp_pm_probe(c, size);
  } else {
    sctp_pm_enter(c->s, SCTP_PM_DONE);
    sctp_arm(c, SCTP_TPMTU, SCTP_PM_RAISE_MS);
  }
}

/* MAX_PROBES of one size were lost (RFC 8899 5.2). There is no smaller size
 * to fall back on than the base: ERROR goes on with it, and asks again
 * later. */
static void sctp_pm_failed(sctp_call* c) {
  sctp_pm_enter(
      c->s, c->s->pm_st == SCTP_PM_SEARCH ? SCTP_PM_DONE : SCTP_PM_ERROR);
  sctp_arm(c, SCTP_TPMTU, SCTP_PM_RAISE_MS);
}

/* The PROBE_TIMER with a probe out, else the PMTU_RAISE_TIMER or a
 * start. */
static int sctp_pm_gives_up(sctp* s) {
  s->pm_count += s->pm_size != 0;
  return s->pm_count >= SCTP_PM_PROBES;
}

static void sctp_pm_step(sctp_call* c) {
  if (sctp_pm_gives_up(c->s)) {
    sctp_pm_failed(c);
  } else {
    sctp_pm_go(c);
  }
}

void sctp_tpmtu(sctp_call* c) {
  if (sctp_in(c->s, SCTP_IN_SENDS)) {
    sctp_pm_step(c);
  }
}

static int sctp_pm_ours(const sctp* s, wired_span info) {
  return s->pm_size && info.n == SCTP_PM_INFO &&
         bytes_span_eq(
             wired_span_of(s->pm_tag, sizeof s->pm_tag),
             bytes_sub(info, 4, info.n));
}

/* The next probe goes at the next tick: a round trip after this one. */
int sctp_pm_ack(sctp_call* c, wired_span info) {
  sctp* s = c->s;
  if (!sctp_pm_ours(s, info)) {
    return 0;
  }
  s->plpmtu = s->pm_size;
  sctp_pm_enter(s, SCTP_PM_SEARCH);
  sctp_arm(c, SCTP_TPMTU, 0);
  s->errors = 0;
  return 1;
}

/* ---- black holes ---- */

/* RFC 8899 4.3: losses of large packets one after the other, with none
 * acknowledged between them. Retransmissions are never in large ones. */
void sctp_pm_look(sctp* s) {
  s->pm_big = (u8)(s->pm_big + s->pm_hit);
  s->pm_hit = 0;
  if (s->pm_big >= SCTP_PM_PROBES) {
    sctp_pm_base(s);
  }
}
