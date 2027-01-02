#include "app/webrtc/sdp/rtcsdp_impl.h"
#include "common/bytes/util/lines.h"

/* The numbers a browser gives about what it wants to receive: a=fmtp of Opus
 * (RFC 7587 6.1) and VP8 (RFC 7741 6.1), and a=ptime (RFC 8866 6.4). */

wired_span rtcsdp_next_param(wired_span* params) {
  wired_span one = rtcsdp_before(*params, ';');
  *params        = rtcsdp_after(*params, ';');
  while (one.n && one.p[0] == ' ') {
    one = bytes_sub(one, 1, one.n);
  }
  return one;
}

typedef struct {
  const char* name;
  u8          kind;
  void (*set)(rtcsdp_media* m, u32 v);
} rtcsdp_known;

/* RFC 7587 6.1: a value out of the range is ignored. */
#define RTCSDP_OPUS_MIN 6000
#define RTCSDP_OPUS_MAX 510000

static void rtcsdp_set_opus_bps(rtcsdp_media* m, u32 v) {
  int ok      = v >= RTCSDP_OPUS_MIN && v <= RTCSDP_OPUS_MAX;
  m->opus_bps = ok ? v : m->opus_bps;
}
static void rtcsdp_set_opus_hz(rtcsdp_media* m, u32 v) { m->opus_hz = v; }
static void rtcsdp_set_stereo(rtcsdp_media* m, u32 v) {
  m->opus_stereo = v == 1;
}
static void rtcsdp_set_max_fs(rtcsdp_media* m, u32 v) { m->max_fs = v; }
static void rtcsdp_set_max_fr(rtcsdp_media* m, u32 v) {
  m->max_fr = (u16)u64_min(v, 65535);
}

static const rtcsdp_known rtcsdp_knowns[] = {
    {"maxaveragebitrate", RTCSDP_AUDIO, rtcsdp_set_opus_bps},
    {"maxplaybackrate", RTCSDP_AUDIO, rtcsdp_set_opus_hz},
    {"stereo", RTCSDP_AUDIO, rtcsdp_set_stereo},
    {"max-fs", RTCSDP_VIDEO, rtcsdp_set_max_fs},
    {"max-fr", RTCSDP_VIDEO, rtcsdp_set_max_fr},
};
#define RTCSDP_KNOWNS (sizeof rtcsdp_knowns / sizeof *rtcsdp_knowns)

static int rtcsdp_is_known(
    const rtcsdp_known* k, const rtcsdp_media* m, wired_span name) {
  return k->kind == m->kind && ascii_dns_eq(name, wired_span_cstr(k->name));
}

static void rtcsdp_param_set(rtcsdp_media* m, wired_span name, u32 v) {
  for (usz i = 0; i < RTCSDP_KNOWNS; i++) {
    if (rtcsdp_is_known(&rtcsdp_knowns[i], m, name)) {
      rtcsdp_knowns[i].set(m, v);
    }
  }
}

/* A value that is no number leaves the parameter as if it were absent. */
static void rtcsdp_param(rtcsdp_media* m, wired_span one) {
  u64 v = 0;
  if (rtcsdp_num(rtcsdp_after(one, '='), 0xffffffffu, &v)) {
    rtcsdp_param_set(m, rtcsdp_before(one, '='), (u32)v);
  }
}

void rtcsdp_params(rtcsdp_media* m) {
  wired_span params = m->fmtp;
  while (params.n) {
    rtcsdp_param(m, rtcsdp_next_param(&params));
  }
}

/* Milliseconds, maybe with a fraction, which is dropped. */
int rtcsdp_take_ptime(rtcsdp_parse* p, wired_span v) {
  u64 ms                     = 0;
  int ok                     = rtcsdp_num(rtcsdp_before(v, '.'), (u64)-1, &ms);
  rtcsdp_cur_media(p)->ptime = (u16)u64_min(ms, 65535);
  return ok;
}
