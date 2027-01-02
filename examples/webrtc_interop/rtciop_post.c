/* webrtc_interop: the runner's commands, each one a POST to /rtc.
 *
 *   /rtc             body: an offer.        "<peer>\n" and the answer
 *   /rtc?reoffer=N   body: an offer of N's. "<peer>\n" and the answer
 *   /rtc?close=N     end peer N
 *   /rtc?stats       "name=value ..." of everything counted
 *
 * 503 when the peer layer refuses, 404 for another query. Nobody is asked
 * who they are: this endpoint is for tests only. */

#include "common/platform/clock/mono.h"
#include "webrtc_interop/rtciop.h"

static u64 rtciop_digits(wired_span s) {
  u64 v = 0;
  for (usz i = 0; i < s.n; i++) {
    v = v * 10 + (u64)(s.p[i] - '0');
  }
  return v;
}

/* "<peer>\n" before the answer appended to out from at on. */
static u16 rtciop_answer(wired_obuf* out, int ok, usz peer, wired_obuf* sdp) {
  if (!ok) {
    return 503;
  }
  wired_obuf_printf(out, "%llu\n", (u64)peer);
  return wired_obuf_put(out, wired_span_of(sdp->p, sdp->len)) ? 200 : 503;
}

static u8 rtciop_sdp[RTCSDP_ANSWER_MAX];

static u16 rtciop_offer(wired_span arg, wired_span body, wired_obuf* out) {
  wired_obuf sdp = obuf_of(rtciop_sdp, sizeof rtciop_sdp);
  int        p   = wired_rtc_accept(&rtciop_rtc, clock_mono_ms(), body, &sdp);
  (void)arg;
  return rtciop_answer(out, p >= 0, (usz)p, &sdp);
}

static u16 rtciop_reoffer(wired_span arg, wired_span body, wired_obuf* out) {
  wired_obuf sdp = obuf_of(rtciop_sdp, sizeof rtciop_sdp);
  usz        p   = (usz)rtciop_digits(arg);
  int ok = wired_rtc_reoffer(&rtciop_rtc, clock_mono_ms(), p, body, &sdp);
  return rtciop_answer(out, ok, p, &sdp);
}

static u16 rtciop_close(wired_span arg, wired_span body, wired_obuf* out) {
  (void)body;
  (void)out;
  wired_rtc_close(&rtciop_rtc, (usz)rtciop_digits(arg));
  return 200;
}

static u16 rtciop_stats(wired_span arg, wired_span body, wired_obuf* out) {
  const wired_rtc_counts* c = &rtciop_rtc.counts;
  const rtciop_counts*    n = &rtciop_n;
  (void)arg;
  (void)body;
  wired_obuf_printf(
      out,
      "up=%llu gone=%llu rtp=%llu frames=%llu keys=%llu msgs=%llu keyreqs=%llu "
      "unsent=%llu "
      "dg_in=%llu dg_out=%llu ",
      n->up, n->gone, n->rtp, n->frames, n->keys, n->msgs, n->keyreqs,
      n->unsent, n->dg_in, n->dg_out);
  wired_obuf_printf(
      out,
      "refused=%llu stray=%llu stun_muted=%llu handshakes=%llu timeouts=%llu "
      "lapsed=%llu srtp_bad=%llu replayed=%llu unrouted=%llu breakers=%llu\n",
      c->refused, c->stray, c->stun_muted, c->handshakes, c->timeouts,
      c->lapsed, c->srtp_bad, c->replayed, c->unrouted, c->breakers);
  return 200;
}

static const struct {
  const char* head;
  u16 (*run)(wired_span arg, wired_span body, wired_obuf* out);
} rtciop_cmds[] = {
    {"/rtc?reoffer=", rtciop_reoffer},
    {"/rtc?close=", rtciop_close},
    {"/rtc?stats", rtciop_stats},
    {"/rtc", rtciop_offer}};

static int rtciop_starts(wired_span s, wired_span head) {
  return s.n >= head.n && bytes_span_eq(wired_span_of(s.p, head.n), head);
}

u16 rtciop_post(
    void* ctx, const wired_post_req* rq, wired_obuf* out, const char** ctype) {
  (void)ctx;
  *ctype = "text/plain";
  for (usz i = 0; i < sizeof rtciop_cmds / sizeof rtciop_cmds[0]; i++) {
    wired_span h = wired_span_cstr(rtciop_cmds[i].head);
    if (rtciop_starts(rq->target, h)) {
      return rtciop_cmds[i].run(
          wired_span_of(rq->target.p + h.n, rq->target.n - h.n), rq->body, out);
    }
  }
  return 404;
}
